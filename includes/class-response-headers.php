<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Response_Headers {
	public const OPTION = 'qsec_response_headers';
	public const SETTINGS_GROUP = 'qsec_response_header_policy';
	public const POLICIES = array(
		'nosniff'  => array( 'X-Content-Type-Options', 'nosniff' ),
		'referrer' => array( 'Referrer-Policy', 'strict-origin-when-cross-origin' ),
		'framing'  => array( 'X-Frame-Options', 'SAMEORIGIN' ),
	);

	public static function register(): void {
		if ( in_recovery() ) {
			return;
		}
		// Wait for canonical redirects and the headers queued by other WordPress hooks.
		add_filter( 'template_include', array( self::class, 'before_template' ), PHP_INT_MAX );
		add_filter( 'exit_on_http_head', array( self::class, 'before_head_exit' ), PHP_INT_MAX );
	}

	public static function settings(): array {
		return self::sanitize( get_option( self::OPTION, array() ) );
	}

	public static function sanitize( mixed $raw ): array {
		$raw = is_array( $raw ) ? $raw : array();
		$settings = array();
		foreach ( array_keys( self::POLICIES ) as $key ) {
			$settings[ $key ] = in_array( $raw[ $key ] ?? false, array( true, '1' ), true );
		}
		return $settings;
	}

	public static function before_template( mixed $template ): mixed {
		if ( $template ) {
			self::send();
		}
		return $template;
	}

	public static function before_head_exit( mixed $exit ): mixed {
		if ( $exit && wp_using_themes() ) {
			self::send();
		}
		return $exit;
	}

	private static function send(): void {
		if ( headers_sent() || is_admin() || wp_doing_ajax() || wp_is_serving_rest_request() || wp_is_json_request()
			|| is_404() || is_feed() || is_embed() || is_robots() || is_favicon() || is_trackback()
			|| is_attachment() || is_preview() || is_customize_preview() ) {
			return;
		}

		$settings = self::settings();
		if ( ! in_array( true, $settings, true ) ) {
			return;
		}
		/**
		 * Filters whether Qsec may add its headers to the current front-end response.
		 *
		 * @param bool $enabled Whether Qsec may add headers. Default true.
		 */
		if ( ! apply_filters( 'qsec_response_headers_enabled', true ) ) {
			return;
		}

		$method = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) );
		foreach ( self::for_response( $settings, $method, (int) http_response_code(), headers_list() ) as $name => $value ) {
			header( $name . ': ' . $value, false );
		}
	}

	public static function for_response( array $settings, string $method, int $status, array $lines ): array {
		if ( 200 !== $status || ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			return array();
		}

		$existing = array();
		$csp_framing = false;
		foreach ( $lines as $line ) {
			$parts = explode( ':', $line, 2 );
			if ( 2 !== count( $parts ) ) {
				continue;
			}
			$name = strtolower( trim( $parts[0] ) );
			$value = trim( $parts[1] );
			if ( in_array( $name, array( 'location', 'content-disposition', 'refresh' ), true )
				|| ( 'content-type' === $name && ! preg_match( '~^text/html\s*(?:;|$)~i', $value ) ) ) {
				return array();
			}
			if ( 'content-security-policy' === $name && preg_match( '~(?:^|[;,])\s*frame-ancestors(?:\s|[;,]|$)~i', $value ) ) {
				$csp_framing = true;
			}
			$existing[ $name ] = true;
		}
		if ( ! isset( $existing['content-type'] ) ) {
			return array();
		}

		$additions = array();
		foreach ( self::POLICIES as $key => list( $name, $value ) ) {
			if ( true === ( $settings[ $key ] ?? false ) && ! isset( $existing[ strtolower( $name ) ] )
				&& ( 'framing' !== $key || ! $csp_framing ) ) {
				$additions[ $name ] = $value;
			}
		}
		return $additions;
	}
}
