<?php
declare(strict_types=1);

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

$root = dirname( __DIR__ );

function verify_social_removal( bool $condition, string $label ): void {
	if ( ! $condition ) {
		fwrite( STDERR, "FAIL $label\n" );
		exit( 1 );
	}
	echo "PASS $label\n";
}

verify_social_removal( ! is_file( $root . '/includes/class-oauth.php' ), 'The retired provider integration is no longer shipped' );
define( 'ABSPATH', $root . '/' );
require $root . '/includes/class-legacy-social-data.php';

function current_user_can( string $capability ): bool {
	return 'manage_options' === $capability && $GLOBALS['social_admin'];
}

function wp_doing_ajax(): bool {
	return $GLOBALS['social_ajax'];
}

function get_option( string $name, mixed $default = false ): mixed {
	return $GLOBALS['social_options'][ $name ] ?? $default;
}

function add_option( string $name, mixed $value, string $deprecated = '', bool $autoload = true ): bool {
	$GLOBALS['social_options'][ $name ] = $value;
	return true;
}

function delete_option( string $name ): bool {
	$exists = array_key_exists( $name, $GLOBALS['social_options'] );
	unset( $GLOBALS['social_options'][ $name ] );
	return $exists;
}

function delete_transient( string $name ): void {
	unset( $GLOBALS['social_transients'][ $name ] );
}

function is_multisite(): bool {
	return false;
}

$GLOBALS['wpdb'] = new class() {
	public string $options = 'fixture_options';
	public string $last_error = '';
	public int $reads = 0;

	public function esc_like( string $prefix ): string {
		return addcslashes( $prefix, '_%\\' );
	}

	public function prepare( string $sql, mixed ...$arguments ): array {
		return $arguments;
	}

	public function get_col( array $query ): array {
		++$this->reads;
		list( $table, $used, $password, $limit ) = $query;
		$prefixes = array( stripslashes( rtrim( $used, '%' ) ), stripslashes( rtrim( $password, '%' ) ) );
		$names = array_keys( $GLOBALS['social_options'] );
		return array_slice( array_values( array_filter( $names, static fn ( string $name ): bool => str_starts_with( $name, $prefixes[0] ) || str_starts_with( $name, $prefixes[1] ) ) ), 0, $limit );
	}
};

$cleanup = Qsec\Security\Legacy_Social_Data::class;
$GLOBALS['social_admin'] = false;
$GLOBALS['social_ajax'] = false;
$GLOBALS['social_options'] = array(
	'qsec_oauth_settings' => array( 'google' => 'private test fixture' ),
	'qsec_oauth_link_google' => array( 'fixture-account' => 17 ),
	'qsec_oauth_link_github' => array( 'fixture-account' => 17 ),
	'qsec_oauth_password_17' => 'fixture throttle',
	'qa3_wp_security_login' => array( 'theme' => 'dark' ),
	'qsec_login_path' => 'members',
	'qsec_firewall_mode' => 'report',
);
$GLOBALS['social_transients'] = array( 'qsec_oauth_google_keys' => 'fixture provider metadata' );
for ( $i = 0; $i < 130; ++$i ) {
	$GLOBALS['social_options'][ 'qsec_oauth_used_' . $i ] = 'fixture marker';
}
$cleanup::upgrade();
verify_social_removal( $GLOBALS['wpdb']->reads === 0 && isset( $GLOBALS['social_options']['qsec_oauth_settings'] ), 'An unprivileged request does not migrate credentials' );

$GLOBALS['social_admin'] = true;
$GLOBALS['social_ajax'] = true;
$cleanup::upgrade();
verify_social_removal( $GLOBALS['wpdb']->reads === 0, 'Admin AJAX leaves cleanup to the dashboard' );

$GLOBALS['social_ajax'] = false;
$cleanup::upgrade();
verify_social_removal( $GLOBALS['wpdb']->reads === 1 && ! isset( $GLOBALS['social_options']['qsec_oauth_settings'] ) && isset( $GLOBALS['social_options']['qsec_oauth_used_129'] ), 'Provider credentials are cleared and old markers are removed in bounded batches' );
$cleanup::upgrade();
$reads = $GLOBALS['wpdb']->reads;
$cleanup::upgrade();
verify_social_removal( $reads === 2 && $GLOBALS['wpdb']->reads === $reads, 'A completed upgrade does not keep querying the options table' );
verify_social_removal( empty( array_filter( array_keys( $GLOBALS['social_options'] ), static fn ( string $key ): bool => str_starts_with( $key, 'qsec_oauth_' ) ) ) && empty( $GLOBALS['social_transients'] ), 'The retired provider links, cooldowns and cache are removed' );
verify_social_removal( array( 'theme' => 'dark' ) === get_option( 'qa3_wp_security_login' ) && 'members' === get_option( 'qsec_login_path' ) && 'report' === get_option( 'qsec_firewall_mode' ), 'Appearance, login address and firewall settings survive the cleanup' );

$GLOBALS['social_options']['qsec_oauth_used_uninstall_fixture'] = 'fixture marker';
$cleanup::uninstall();
verify_social_removal( false === get_option( 'qsec_oauth_used_uninstall_fixture' ) && 'report' === get_option( 'qsec_firewall_mode' ), 'Uninstall cleanup is scoped to retired sign-in data' );
