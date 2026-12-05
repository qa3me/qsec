<?php
/**
 * Plugin Name: QA3 Site Security
 * Plugin URI: https://qsec.qa3.me
 * Description: Local security dashboard, file integrity, header preview and WordPress hardening.
 * Version: 1.5.1
 * Requires at least: 6.6
 * Requires PHP: 8.3
 * Author: Behzad Qasemi (QA3)
 * Author URI: https://qa3.me/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: qa3-site-security
 * Domain Path: /languages
 *
 * @package QA3WPSecurity
 * @copyright 2026 Behzad Qasemi (QA3)
 */

namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// A new directory installation shares its settings with the previous ZIP.
if ( 'qa3-site-security/qa3-site-security.php' === plugin_basename( __FILE__ ) &&
	( in_array( 'qsec-security/qsec-security.php', (array) get_option( 'active_plugins', array() ), true ) ||
	( is_multisite() && isset( get_site_option( 'active_sitewide_plugins', array() )['qsec-security/qsec-security.php'] ) ) ) ) {
	register_activation_hook( __FILE__, static function (): void {
		wp_die( esc_html__( 'Deactivate the previous Qsec Security installation before activating QA3. Your settings will be preserved.', 'qa3-site-security' ), '', array( 'back_link' => true ) );
	} );
	return;
}

const VERSION = '1.5.1';
const OPTION = 'qa3_wp_security_login';
const PROJECT_URL = 'https://github.com/qa3me/qsec';

if ( ! function_exists( __NAMESPACE__ . '\\in_recovery' ) ) {
	function in_recovery(): bool {
		return defined( 'QA3_SECURITY_RECOVERY_MODE' ) && true === QA3_SECURITY_RECOVERY_MODE;
	}
}

add_action(
	'init',
	static function (): void {
		// phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- WordPress 6.6 and direct installs use the bundled locale.
		load_plugin_textdomain( 'qa3-site-security', false, dirname( plugin_basename( __FILE__ ) ) . '/languages' );
	},
	0
);

require_once __DIR__ . '/includes/class-preview.php';
require_once __DIR__ . '/includes/class-response-headers.php';
require_once __DIR__ . '/includes/class-locale.php';
require_once __DIR__ . '/includes/class-login.php';
require_once __DIR__ . '/includes/class-login-route.php';
require_once __DIR__ . '/includes/class-query-monitor.php';
require_once __DIR__ . '/includes/class-option-state.php';
require_once __DIR__ . '/includes/class-login-attempts.php';
require_once __DIR__ . '/includes/class-login-guard.php';
require_once __DIR__ . '/includes/class-firewall-rules.php';
require_once __DIR__ . '/includes/class-firewall.php';
require_once __DIR__ . '/includes/class-hardening.php';

Preview::register( __FILE__ );
Response_Headers::register();
Login::register( __FILE__ );
Login_Route::register();
Query_Monitor::register();
Login_Guard::register();
Firewall::register();
Hardening::register();

if ( is_admin() ) {
	require_once __DIR__ . '/includes/class-legacy-social-data.php';
	add_action( 'admin_init', array( Legacy_Social_Data::class, 'upgrade' ) );
	require_once __DIR__ . '/includes/class-uploads-scanner.php';
	require_once __DIR__ . '/includes/class-integrity.php';
	require_once __DIR__ . '/includes/class-scan-history.php';
	require_once __DIR__ . '/includes/class-core-job.php';
	require_once __DIR__ . '/includes/class-core-scan.php';
	require_once __DIR__ . '/includes/class-malware.php';
	require_once __DIR__ . '/includes/class-two-factor.php';
	require_once __DIR__ . '/includes/class-dashboard.php';
	require_once __DIR__ . '/includes/class-review.php';
	require_once __DIR__ . '/includes/class-typography.php';
	require_once __DIR__ . '/includes/class-header-audit.php';
	require_once __DIR__ . '/includes/class-admin.php';
	Core_Scan::register();
	Review::register();
	Admin::register( __FILE__ );
}
