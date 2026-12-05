<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Typography {
	private const PERSIAN_FONT = 'assets/vazirmatn-variable.woff2';

	public static function dashboard( string $plugin_file ): void {
		if ( ! Locale::persian() ) {
			return;
		}
		self::face( 'qa3-dashboard', 'Qsec Vazirmatn', '100 900', plugins_url( self::PERSIAN_FONT, $plugin_file ), admin_url() );
	}

	public static function login( string $plugin_file ): void {
		$page_url     = wp_login_url();
		$has_michroma = self::face( 'qa3-login', 'Qsec Michroma', '400', plugins_url( 'assets/michroma-latin.woff2', $plugin_file ), $page_url );
		if ( $has_michroma ) {
			wp_add_inline_style( 'qa3-login', '.login.qsec-login--preset .qsec-login-credit:lang(en){font-family:"Qsec Michroma",system-ui,sans-serif;font-weight:400}' );
		}

		if ( Locale::persian() ) {
			if ( self::face( 'qa3-login', 'Qsec Vazirmatn', '100 900', plugins_url( self::PERSIAN_FONT, $plugin_file ), $page_url ) ) {
				wp_add_inline_style( 'qa3-login', '.login.qsec-login--preset{font-family:"Qsec Vazirmatn",Tahoma,system-ui,sans-serif}' );
			}
		} elseif ( $has_michroma && Locale::english() ) {
			wp_add_inline_style( 'qa3-login', '.login.qsec-login--preset .qsec-login-title{font-family:"Qsec Michroma",system-ui,sans-serif;font-weight:400}' );
		}
	}

	private static function face( string $handle, string $family, string $weight, string $url, string $page_url ): bool {
		if ( '' === self::origin( $url ) || self::origin( $url ) !== self::origin( $page_url ) ) {
			return false;
		}
		$font_url = esc_url_raw( $url, array( 'http', 'https' ) );
		return wp_add_inline_style( $handle, '@font-face{font-family:"' . $family . '";src:url("' . $font_url . '") format("woff2");font-weight:' . $weight . ';font-style:normal;font-display:swap}' );
	}

	private static function origin( string $url ): string {
		$parts = wp_parse_url( $url );
		$scheme = strtolower( $parts['scheme'] ?? '' );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return '';
		}
		$port = $parts['port'] ?? ( 'https' === $scheme ? 443 : 80 );
		return $scheme . '://' . strtolower( $parts['host'] ) . ':' . $port;
	}
}
