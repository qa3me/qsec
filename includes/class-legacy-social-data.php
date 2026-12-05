<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Legacy_Social_Data {
	private const COMPLETE = 'qsec_social_cleanup_done';
	private const BATCH = 100;

	public static function upgrade(): void {
		if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) || get_option( self::COMPLETE ) ) {
			return;
		}
		if ( true === self::remove_batch() ) {
			add_option( self::COMPLETE, true, '', false );
		}
	}

	private static function remove_batch(): ?bool {
		global $wpdb;
		delete_option( 'qsec_oauth_settings' );
		delete_option( 'qsec_oauth_link_google' );
		delete_option( 'qsec_oauth_link_github' );
		delete_transient( 'qsec_oauth_google_keys' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- WordPress does not expose an option-name enumeration API.
		$names = $wpdb->get_col( $wpdb->prepare( 'SELECT option_name FROM %i WHERE option_name LIKE %s OR option_name LIKE %s ORDER BY option_name LIMIT %d', $wpdb->options, $wpdb->esc_like( 'qsec_oauth_used_' ) . '%', $wpdb->esc_like( 'qsec_oauth_password_' ) . '%', self::BATCH ) );
		if ( ! is_array( $names ) || '' !== $wpdb->last_error ) {
			return null;
		}
		foreach ( $names as $name ) {
			if ( ! delete_option( $name ) && null !== get_option( $name, null ) ) {
				return null;
			}
		}
		return count( $names ) < self::BATCH;
	}

	public static function uninstall(): void {
		if ( ! is_multisite() ) {
			self::uninstall_site();
			return;
		}
		$offset = 0;
		do {
			$sites = get_sites( array( 'fields' => 'ids', 'number' => self::BATCH, 'offset' => $offset ) );
			foreach ( $sites as $site ) {
				switch_to_blog( (int) $site );
				try {
					self::uninstall_site();
				} finally {
					restore_current_blog();
				}
			}
			$offset += count( $sites );
		} while ( count( $sites ) === self::BATCH );
	}

	private static function uninstall_site(): void {
		do {
			$finished = self::remove_batch();
		} while ( false === $finished );
		delete_option( self::COMPLETE );
	}
}
