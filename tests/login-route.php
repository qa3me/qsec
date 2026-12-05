<?php
declare(strict_types=1);

if ( PHP_SAPI !== 'cli' ) {
	exit( 1 );
}

use Qsec\Security\Login_Route;

define( 'ABSPATH', __DIR__ . '/' );

function wp_parse_url( string $value, int $component ): mixed {
	return parse_url( $value, $component );
}

function site_url( string $path = '', string $scheme = 'http' ): string {
	if ( 'relative' === $scheme ) {
		return '/wordpress' . ( '' === $path ? '' : '/' . $path );
	}
	if ( 'login' === $scheme && '' !== $path ) {
		throw new RuntimeException( 'The native URL must use the configured login origin without the alias-filtered path.' );
	}
	return 'https://example.test:8443/wordpress' . ( '' === $path ? '' : '/' . $path );
}

function trailingslashit( string $value ): string {
	return rtrim( $value, '/' ) . '/';
}

function home_url( string $path, string $scheme ): string {
	return '/public/' . $path;
}

function untrailingslashit( string $value ): string {
	return rtrim( $value, '/' );
}

function get_option( string $name, mixed $default = false ): mixed {
	return $GLOBALS['route_options'][ $name ] ?? $default;
}

function add_action( string $name, mixed $callback, int $priority = 10 ): void {}

function add_filter( string $name, mixed $callback, int $priority = 10, int $args = 1 ): void {}

function remove_action( string $name, mixed $callback, int $priority ): void {
	$GLOBALS['route_removed'][] = array( $name, $callback, $priority );
}

function is_multisite(): bool {
	return false;
}

function wp_is_recovery_mode(): bool {
	return false;
}

function in_recovery(): bool {
	return false;
}

function wp_unslash( string $value ): string {
	return stripslashes( $value );
}

function esc_url_raw( string $value, array $schemes ): string {
	return $value;
}

function route_check( bool $pass, string $message ): void {
	if ( ! $pass ) {
		fwrite( STDERR, 'FAIL ' . $message . PHP_EOL );
		exit( 1 );
	}
	echo 'PASS ' . $message . PHP_EOL;
}

$file = dirname( __DIR__ ) . '/includes/class-login-route.php';
route_check( is_file( $file ), 'optional login route is implemented' );
require $file;

route_check( 'member-entry' === Login_Route::parse_slug( ' Member-Entry ' ), 'normalizes a single valid slug' );
route_check( '' === Login_Route::parse_slug( '' ), 'blank disables the route' );
foreach ( array( 'wp-login.php', 'wp-admin', 'feed', 'index', '/', 'a/b', 'entry?foo=bar', '../entry', "entry\ncheck", 'https://outside.example/', 'a%2fb', 'a--b', str_repeat( 'a', 65 ), array( 'entry' ) ) as $invalid ) {
	route_check( null === Login_Route::parse_slug( $invalid ), 'rejects slugs that cannot name a safe standalone route' );
}

$url = 'https://example.test:8443/wordpress/wp-login.php?action=lostpassword&redirect_to=%2Fcheckout%2F%3Fstep%3D1&wp_lang=fa_IR#top';
route_check( 'https://example.test:8443/wordpress/member-entry/?action=lostpassword&redirect_to=%2Fcheckout%2F%3Fstep%3D1&wp_lang=fa_IR#top' === Login_Route::rewrite_url( $url, 'member-entry', true ), 'pretty alias preserves origin, subdirectory, recovery query and fragment' );
route_check( 'https://example.test:8443/wordpress/index.php?qsec_login=member-entry&action=lostpassword&redirect_to=%2Fcheckout%2F%3Fstep%3D1&wp_lang=fa_IR#top' === Login_Route::rewrite_url( $url, 'member-entry', false ), 'plain permalink alias preserves original query and fragment' );
$reset = 'https://example.test:8443/wordpress/wp-login.php?key=abcdefgh&login=one%40example.test&action=rp&wp_lang=fa_IR';
route_check( $reset === Login_Route::rewrite_url( $reset, 'member-entry', true ), 'email password reset links survive alias changes' );
$recovery = 'https://example.test:8443/wordpress/wp-login.php?action=enter_recovery_mode&rm_token=example&rm_key=example';
route_check( $recovery === Login_Route::rewrite_url( $recovery, 'member-entry', false ), 'core recovery links remain reachable with the alias disabled' );
route_check( '/wordpress/index.php?qsec_login=member-entry#top' === Login_Route::rewrite_url( '/wordpress/wp-login.php#top', 'member-entry', false ), 'supports relative WordPress login URLs' );
route_check( 'https://example.test/admin-post.php?action=example' === Login_Route::rewrite_url( 'https://example.test/admin-post.php?action=example', 'member-entry', true ), 'keeps unrelated administrative URLs unchanged' );
route_check( 'https://example.test/?next=/wp-login.php' === Login_Route::rewrite_url( 'https://example.test/?next=/wp-login.php', 'member-entry', true ), 'only the actual URL path is rewritten' );
route_check( 'https://example.test:8443/wordpress/wp-login.php' === Login_Route::native_url(), 'native recovery URL preserves the login origin, port and installed path' );

route_check( Login_Route::matches_request( '/wordpress/member-entry/', null, 'member-entry', '/wordpress/', true ), 'recognizes pretty paths only inside the WordPress subdirectory' );
route_check( Login_Route::matches_request( '/wordpress/member-entry', null, 'member-entry', '/wordpress/', true ), 'accepts canonical alias with or without trailing slash' );
route_check( ! Login_Route::matches_request( '/member-entry/', null, 'member-entry', '/wordpress/', true ), 'does not take over paths outside the WordPress subdirectory' );
route_check( ! Login_Route::matches_request( '/wordpress/member-entry/extra', null, 'member-entry', '/wordpress/', true ), 'does not take over nested routes' );
route_check( ! Login_Route::matches_request( '/wordpress/member-entry/', null, 'member-entry', '/wordpress/', false ), 'does not use a front-controller path with plain permalinks' );
route_check( Login_Route::matches_request( '/wordpress/index.php', 'member-entry', 'member-entry', '/wordpress/', false ), 'handles direct index.php on plain permalinks' );
route_check( ! Login_Route::matches_request( '/wordpress/index.php', array( 'member-entry' ), 'member-entry', '/wordpress/', false ), 'does not treat an array marker as a login route' );
route_check( ! Login_Route::matches_request( '/wordpress/index.php', 'another-entry', 'member-entry', '/wordpress/', false ), 'does not treat arbitrary query values as login routes' );
route_check( ! Login_Route::matches_request( '/wordpress/wp-login.php', 'member-entry', 'member-entry', '/wordpress/', false ), 'a custom alias never matches the core recovery URL' );

$GLOBALS['route_options'] = array(
	'siteurl'             => 'https://example.test:8443/wordpress',
	'home'                => 'https://example.test:8443/public',
	'permalink_structure' => '/%postname%/',
);
$configuration = hash( 'sha256', serialize( array_values( $GLOBALS['route_options'] ) ) );
$GLOBALS['route_options']['qsec_login_path'] = array( 'active' => 'member-entry', 'verified' => $configuration );
foreach ( array( '/wordpress/login', '/public/login/', '/public/login.php', '/public/wp-login.php' ) as $shortcut ) {
	$GLOBALS['route_removed'] = array();
	$_SERVER['REQUEST_URI'] = $shortcut;
	Login_Route::register();
	route_check( array( array( 'template_redirect', 'wp_redirect_admin_locations', 1000 ) ) === $GLOBALS['route_removed'], 'suppresses the retired Core shortcut at ' . $shortcut );
}
foreach ( array( '/wordpress/wp-admin/', '/public/dashboard/', '/public/login/information' ) as $other ) {
	$GLOBALS['route_removed'] = array();
	$_SERVER['REQUEST_URI'] = $other;
	Login_Route::register();
	route_check( array() === $GLOBALS['route_removed'], 'preserves Core routing for ' . $other );
}
$GLOBALS['route_options']['qsec_login_path'] = array( 'active' => 'login', 'verified' => $configuration );
$_SERVER['REQUEST_URI'] = '/wordpress/login/';
Login_Route::register();
route_check( array() === $GLOBALS['route_removed'], 'preserves the selected login slug when it is the current address' );
