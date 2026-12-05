<?php
declare(strict_types=1);

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

define( 'ABSPATH', dirname( __DIR__ ) . '/' );
define( 'DAY_IN_SECONDS', 86400 );
require ABSPATH . 'includes/class-firewall-rules.php';
require ABSPATH . 'includes/class-firewall.php';
require ABSPATH . 'includes/class-locale.php';

use Qsec\Security\Firewall;

function get_option( string $name ): array {
	if ( 'qsec_firewall_report' !== $name ) {
		throw new RuntimeException( 'The live refresh may only read the existing firewall aggregates.' );
	}
	++$GLOBALS['report_reads'];
	return $GLOBALS['report'];
}

function current_user_can( string $capability ): bool {
	return 'manage_options' === $capability && $GLOBALS['is_administrator'];
}

function wp_unslash( string $value ): string {
	return $value;
}

function sanitize_text_field( string $value ): string {
	return $value;
}

function wp_verify_nonce( string $nonce, string $action ): bool {
	return 'valid' === $nonce && 'qsec_firewall_activity' === $action;
}

function determine_locale(): string {
	return $GLOBALS['dashboard_locale'];
}

function wp_date( string $format, int $stamp, DateTimeZone $timezone ): string {
	return ( new DateTimeImmutable( '@' . $stamp ) )->setTimezone( $timezone )->format( $format );
}

function number_format_i18n( int $value ): string {
	return number_format( $value );
}

function esc_html( string $value ): string {
	return htmlspecialchars( $value, ENT_QUOTES, 'UTF-8' );
}

function esc_attr( string $value ): string {
	return esc_html( $value );
}

function __( string $value, string $domain ): string {
	return $value;
}

function esc_html_e( string $value, string $domain ): void {
	echo esc_html( $value );
}

final class Firewall_Json extends RuntimeException {
	public function __construct( public int $status, public mixed $data ) {}
}

function wp_send_json_success( array $data ): never {
	throw new Firewall_Json( 200, $data );
}

function wp_send_json_error( mixed $data, int $status ): never {
	throw new Firewall_Json( $status, $data );
}

function refresh_firewall( string $method, bool $admin, string $nonce ): Firewall_Json {
	$_SERVER['REQUEST_METHOD'] = $method;
	$_SERVER['HTTP_X_QSEC_NONCE'] = $nonce;
	$GLOBALS['is_administrator'] = $admin;
	try {
		Firewall::ajax_activity();
	} catch ( Firewall_Json $response ) {
		return $response;
	}
	throw new RuntimeException( 'Missing JSON refresh response.' );
}

function check_firewall_chart( bool $pass, string $label ): void {
	if ( ! $pass ) {
		throw new RuntimeException( $label );
	}
	echo "PASS $label\n";
}

function chart_elements( string $markup, string $query ): DOMNodeList {
	$dom = new DOMDocument();
	$dom->loadHTML( '<?xml encoding="UTF-8"?>' . $markup, LIBXML_NOERROR | LIBXML_NOWARNING );
	return ( new DOMXPath( $dom ) )->query( $query );
}

$GLOBALS['report_reads'] = 0;
$GLOBALS['dashboard_locale'] = 'en_US';
$today = strtotime( gmdate( 'Y-m-d' ) . 'T00:00:00Z' );
$GLOBALS['report'] = array(
	$today - 7 * 86400 => array( 'config' => array( 'report' => 333, 'block' => 0 ) ),
	$today - 2 * 86400 => array( 'config' => array( 'report' => 1000, 'block' => 4 ), 'repository' => array( 'report' => 1, 'block' => 5 ) ),
	$today => array( 'repository' => array( 'report' => 0, 'block' => 6 ) ),
);

check_firewall_chart( is_callable( array( Firewall::class, 'ajax_activity' ) ), 'live data has a WordPress refresh handler' );
check_firewall_chart( 405 === refresh_firewall( 'POST', true, 'valid' )->status, 'refresh accepts only GET' );
check_firewall_chart( 403 === refresh_firewall( 'GET', false, 'valid' )->status && 403 === refresh_firewall( 'GET', true, 'invalid' )->status, 'refresh requires administrator capability and a valid nonce' );
check_firewall_chart( 0 === $GLOBALS['report_reads'], 'rejected requests never read the report' );

$activity = refresh_firewall( 'GET', true, 'valid' )->data;
check_firewall_chart( $activity['hasActivity'] && 1 === $GLOBALS['report_reads'], 'authorized refresh reads the existing report once' );
check_firewall_chart( 7 === chart_elements( $activity['chart'], '//svg//text[@class="qsec-firewall-date"]' )->length, 'chart includes gaps as zero-count UTC days' );
check_firewall_chart( 1 === chart_elements( $activity['chart'], '//svg//rect[@class="qsec-firewall-reported"]' )->length && 2 === chart_elements( $activity['chart'], '//svg//rect[@class="qsec-firewall-blocked"]' )->length, 'report-only and blocked bars track separate daily totals' );
check_firewall_chart( 7 === chart_elements( $activity['daily'], '//tr' )->length && str_contains( $activity['daily'], '>1,001+<' ) && str_contains( $activity['daily'], '>9<' ), 'daily table exposes the exact reported and blocked series, including saturation' );
check_firewall_chart( 3 === chart_elements( $activity['rules'], '//tr' )->length && str_contains( $activity['rules'], '>1,000+<' ), 'detailed table retains only active in-window rules and marks capped counts' );

$GLOBALS['dashboard_locale'] = 'fa_IR';
$persian = refresh_firewall( 'GET', true, 'valid' )->data;
check_firewall_chart( 1 === preg_match( '/[۰-۹]/u', $persian['chart'] ) && 1 === preg_match( '/[۰-۹]/u', $persian['daily'] ) && 1 === preg_match( '/[۰-۹]/u', $persian['rules'] ), 'Persian chart and tables use the existing localized UTC calendar' );

$GLOBALS['report'] = array( $today => array( 'config' => array( 'report' => 0, 'block' => 0 ) ) );
$empty = refresh_firewall( 'GET', true, 'valid' )->data;
check_firewall_chart( ! $empty['hasActivity'] && '' === trim( $empty['rules'] ) && 0 === chart_elements( $empty['chart'], '//svg//rect' )->length, 'zero-only report remains empty' );
