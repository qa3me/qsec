<?php
declare(strict_types=1);

namespace Qsec\Security {
	function in_recovery(): bool {
		return $GLOBALS['qm_recovery'] ?? false;
	}
}

namespace {
	use Qsec\Security\Query_Monitor;

	if ( PHP_SAPI !== 'cli' ) {
		exit( 1 );
	}

	function check_query_monitor( bool $pass, string $label ): void {
		if ( ! $pass ) {
			throw new RuntimeException( $label );
		}
		echo "PASS $label\n";
	}

	$source = dirname( __DIR__ ) . '/includes/class-query-monitor.php';
	check_query_monitor( is_file( $source ), 'query monitor class exists' );
	define( 'ABSPATH', dirname( __DIR__ ) . '/' );
	require $source;

	function add_action( string $hook, mixed $callback, int $priority = 10 ): void {
		$GLOBALS['qm_actions'][ $hook ] = $callback;
	}

	function add_filter( string $hook, mixed $callback, int $priority = 10, int $args = 1 ): void {
		$GLOBALS['qm_filters'][ $hook ] = $callback;
	}

	function remove_filter( string $hook, mixed $callback ): void {
		unset( $GLOBALS['qm_filters'][ $hook ] );
	}

	function wp_unslash( mixed $input ): mixed {
		return $input;
	}

	function sanitize_key( mixed $input ): string {
		return is_string( $input ) ? (string) preg_replace( '/[^a-z0-9_-]/', '', strtolower( $input ) ) : '';
	}

	function sanitize_text_field( mixed $input ): string {
		return is_string( $input ) ? trim( $input ) : '';
	}

	function wp_get_session_token(): string {
		return 'local-session-opaque-value';
	}

	function wp_salt( string $scheme ): string {
		return 'fixture-salt';
	}

	function current_user_can( string $capability ): bool {
		return 'manage_options' === $capability && $GLOBALS['qm_admin_capability'];
	}

	function wp_verify_nonce( string $nonce, string $action ): bool {
		return 'valid-' . $action === $nonce;
	}

	function is_admin(): bool {
		return $GLOBALS['qm_in_admin'];
	}

	function wp_doing_ajax(): bool {
		return false;
	}

	function wp_parse_url( string $url, int $part ): mixed {
		return parse_url( $url, $part );
	}

	function wp_sanitize_redirect( string $url ): string {
		return $url;
	}

	function untrailingslashit( string $path ): string {
		return rtrim( $path, '/\\' );
	}

	function home_url( string $path ): string {
		return 'http://localhost/example' . $path;
	}

	function nocache_headers(): void {
		$GLOBALS['qm_nocache'] = true;
	}

	function set_transient( string $key, mixed $value, int $expiry ): void {
		$GLOBALS['qm_saved'] = array( $key, $value, $expiry );
	}

	const MINUTE_IN_SECONDS = 60;
	$variant = $argv[1] ?? 'ordinary';
	if ( 'host-owned' === $variant ) {
		define( 'SAVEQUERIES', true );
	} elseif ( 'disabled' === $variant ) {
		define( 'SAVEQUERIES', false );
	}
	$GLOBALS['qm_admin_capability'] = true;
	$GLOBALS['qm_in_admin'] = false;
	$GLOBALS['qm_actions'] = array();
	$GLOBALS['qm_filters'] = array();
	$GLOBALS['wpdb'] = (object) array( 'queries' => array( 'pre-existing log' ) );
	$_SERVER['REQUEST_METHOD'] = 'GET';
	$_SERVER['REQUEST_URI'] = '/example/';
	$_GET = array();

	Query_Monitor::register();
	Query_Monitor::begin();
	check_query_monitor( ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ) && ! isset( $GLOBALS['qm_saved'] ), 'ordinary requests add no database instrumentation or report' );

	$_GET = array( 'qsec_query_capture' => 'home', 'qsec_query_nonce' => 'bad' );
	Query_Monitor::begin();
	check_query_monitor( ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ), 'invalid nonce leaves query monitoring off' );

	$_GET['qsec_query_nonce'] = 'valid-qsec_query_capture_home';
	$GLOBALS['qm_admin_capability'] = false;
	Query_Monitor::begin();
	check_query_monitor( ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ), 'capability is required even with the fixture nonce' );

	$GLOBALS['qm_admin_capability'] = true;
	$_GET['rest_route'] = '/wp/v2/posts';
	Query_Monitor::begin();
	check_query_monitor( ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ), 'the homepage action cannot instrument the REST API' );
	unset( $_GET['rest_route'] );

	$_SERVER['REQUEST_METHOD'] = 'POST';
	Query_Monitor::begin();
	check_query_monitor( ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ), 'POST forms never turn on instrumentation' );
	$_SERVER['REQUEST_METHOD'] = 'GET';

	Query_Monitor::begin();
	if ( 'disabled' === $variant ) {
		check_query_monitor( ! SAVEQUERIES && ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ), 'the monitor respects a host setting that disables timings' );
		exit( 0 );
	}
	check_query_monitor( SAVEQUERIES && isset( $GLOBALS['qm_nocache'] ), 'authorized homepage request enables database timing and disables caching' );
	$record = $GLOBALS['qm_filters']['log_query_custom_data'];
	$data = array( 'fixture' => 7 );
	check_query_monitor( $data === $record( $data, "/* private-note */ SELECT 'private-value'", .06 ), 'monitor retains other instrumentation metadata unchanged' );
	check_query_monitor( ( 'host-owned' === $variant ? array( 'pre-existing log' ) : array() ) === $GLOBALS['wpdb']->queries, 'monitor bounds only its own WordPress raw query log' );
	$record( array(), 'INSERT INTO private_table VALUES (123456789)', .012 );
	$record( array(), 'NOT_AN_ALLOWED_KIND private-value', .009 );
	$record( array(), 'UPDATE invalid-timing', NAN );
	for ( $i = 0; $i < 5010; ++$i ) {
		$record( array(), 'SELECT 1', 0 );
	}
	$GLOBALS['qm_actions']['shutdown']();
	list( $key, $report, $expiry ) = $GLOBALS['qm_saved'];
	check_query_monitor( 'qsec_query_report' === $key && 600 === $expiry, 'only one short-lived report is saved' );
	check_query_monitor( 'home' === $report['target'] && 5000 === $report['count'] && true === $report['truncated'], 'query reporting is capped at 5,000 entries' );
	check_query_monitor( 4998 === $report['groups']['SELECT']['count'] && 1 === $report['groups']['SELECT']['slow'] && .06 === $report['groups']['SELECT']['peak'], 'read timings and slow counts are grouped accurately' );
	check_query_monitor( 1 === $report['groups']['INSERT']['count'] && 1 === $report['groups']['other']['count'] && ! isset( $report['groups']['UPDATE'] ), 'write and unknown types are grouped and invalid time is ignored' );
	$serialized = serialize( $report );
	check_query_monitor( ! str_contains( $serialized, 'private' ) && ! str_contains( $serialized, '123456789' ) && ! str_contains( $serialized, 'local-session-opaque-value' ), 'saved report never contains raw SQL, literals, names or the session token' );
	if ( 'host-owned' === $variant ) {
		check_query_monitor( ! isset( $GLOBALS['qm_filters']['log_query_custom_data'] ), 'host-owned logging retains its normal lifecycle' );
	} else {
		$GLOBALS['wpdb']->queries[] = 'late shutdown query';
		$GLOBALS['qm_filters']['log_query_custom_data']( array(), 'SELECT 1', .001 );
		check_query_monitor( array() === $GLOBALS['wpdb']->queries && $report === $GLOBALS['qm_saved'][1], 'late shutdown queries keep the Qsec-owned log bounded without changing the stored report' );
	}
}
