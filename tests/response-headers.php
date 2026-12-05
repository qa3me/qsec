<?php
declare(strict_types=1);

if ( 'cli' !== PHP_SAPI ) {
	exit( 1 );
}

$module = dirname( __DIR__ ) . '/includes/class-response-headers.php';
if ( ! is_file( $module ) ) {
	fwrite( STDERR, "The front-end header policy is missing.\n" );
	exit( 1 );
}
define( 'ABSPATH', __DIR__ . '/' );
require $module;

use Qsec\Security\Response_Headers;

function check( bool $condition, string $test ): void {
	if ( ! $condition ) {
		throw new RuntimeException( $test );
	}
	echo "PASS $test\n";
}

$html = array( 'Content-Type: text/html; charset=UTF-8' );
$all = Response_Headers::sanitize( array( 'nosniff' => '1', 'referrer' => true, 'framing' => '1' ) );
$baseline = array(
	'X-Content-Type-Options' => 'nosniff',
	'Referrer-Policy'        => 'strict-origin-when-cross-origin',
);
$full = $baseline + array( 'X-Frame-Options' => 'SAMEORIGIN' );

check( array() === Response_Headers::for_response( array(), 'GET', 200, $html ), 'new installs and upgrades leave headers off' );
check( array() === Response_Headers::for_response(
	Response_Headers::sanitize( array( 'nosniff' => 1, 'referrer' => 'on', 'framing' => array( '1' ), 'csp' => '1' ) ),
	'GET',
	200,
	$html
), 'only allowed checkboxes and exact values can enable policies' );
check( $full === Response_Headers::for_response( $all, 'GET', 200, $html ), 'adds the selected fixed header values to a normal HTML response' );
foreach ( $all as $key => $value ) {
	check( 1 === count( Response_Headers::for_response( array( $key => $value ), 'HEAD', 200, $html ) ), "allows $key to be enabled independently on HTML HEAD" );
}
check( $baseline === Response_Headers::for_response( $all, 'HEAD', 200, array_merge( $html, array( 'x-frame-options: DENY' ) ) ), 'preserves existing headers independent of field casing' );
check( $baseline === Response_Headers::for_response( $all, 'GET', 200, array_merge( $html, array( "Content-Security-Policy: default-src 'self', FRAME-ANCESTORS https://portal.example" ) ) ), 'respects existing enforced framing directives and multiple policy values' );
check( $full === Response_Headers::for_response( $all, 'GET', 200, array_merge( $html, array( "Content-Security-Policy-Report-Only: frame-ancestors 'none'" ) ) ), 'keeps a report-only policy separate from active framing' );
check( array() === Response_Headers::for_response( $all, 'GET', 200, array_merge( $html, array( 'x-content-type-options: nosniff', 'REFERRER-POLICY: no-referrer', 'X-Frame-Options: DENY' ) ) ), 'never duplicates or replaces a queued policy' );
foreach ( array( 'Location: /next/', 'Content-Disposition: attachment', 'Refresh: 0; url=/next/', 'Content-Type: application/json', 'Content-Type: text/html-extra' ) as $line ) {
	check( array() === Response_Headers::for_response( $all, 'GET', 200, array_merge( $html, array( $line ) ) ), "skips special or ambiguous responses with $line" );
}
check( array() === Response_Headers::for_response( $all, 'GET', 200, array() ), 'requires an explicit HTML content type' );
foreach ( array( array( 'POST', 200 ), array( 'OPTIONS', 200 ), array( 'GET', 302 ), array( 'HEAD', 304 ), array( 'GET', 404 ) ) as list( $method, $status ) ) {
	check( array() === Response_Headers::for_response( $all, $method, $status, $html ), "leaves $method $status untouched" );
}
