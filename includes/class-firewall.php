<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Firewall {
	private const OPTION = 'qsec_firewall_mode';
	private const REPORT = 'qsec_firewall_report';
	private const SETTINGS_GROUP = 'qsec_firewall';
	private const CLEAR_ACTION = 'qsec_clear_firewall_report';
	private const ACTIVITY_ACTION = 'qsec_firewall_activity';

	public static function register(): void {
		if ( ! in_recovery() ) {
			add_action( 'template_redirect', array( self::class, 'inspect' ), 0 );
		}
	}

	public static function inspect(): void {
		$method = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) );
		if ( ! isset( $_SERVER['REQUEST_URI'] ) || ! is_string( $_SERVER['REQUEST_URI'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Isolate the encoded path before URL sanitization; query values are never inspected.
		$request = wp_unslash( $_SERVER['REQUEST_URI'] );
		$encoded_path = substr( $request, 0, strcspn( $request, '?', 0, 2049 ) );
		$sanitized_path = esc_url_raw( $encoded_path, array( 'http', 'https' ) );
		if ( $encoded_path !== $sanitized_path ) {
			return;
		}
		$path = Firewall_Rules::path( $method, $sanitized_path );
		if ( '' === $path ) {
			return;
		}
		$type = Firewall_Rules::match( $path, array( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), (string) wp_parse_url( site_url( '/' ), PHP_URL_PATH ) ) );
		if ( '' === $type ) {
			return;
		}
		$mode = Firewall_Rules::mode( get_option( self::OPTION ) );
		if ( 'off' === $mode ) {
			return;
		}
		$now = time();
		Option_State::change( self::REPORT, static fn ( mixed $before ): array => Firewall_Rules::record( $before, $type, $mode, $now ) );
		if ( 'block' !== $mode ) {
			return;
		}
		nocache_headers();
		if ( 'HEAD' === $method ) {
			status_header( 403 );
			exit;
		}
		wp_die( esc_html__( 'This request was blocked.', 'qa3-site-security' ), '', array( 'response' => 403 ) );
	}

	public static function register_admin(): void {
		add_action( 'admin_post_' . self::CLEAR_ACTION, array( self::class, 'clear' ) );
		add_action( 'wp_ajax_' . self::ACTIVITY_ACTION, array( self::class, 'ajax_activity' ) );
		register_setting(
			self::SETTINGS_GROUP,
			self::OPTION,
			array(
				'type'              => 'string',
				'sanitize_callback' => array( Firewall_Rules::class, 'mode' ),
				'show_in_rest'      => false,
				'default'           => 'report',
			)
		);
	}

	public static function clear(): void {
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have permission to clear firewall reports.', 'qa3-site-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::CLEAR_ACTION );
		delete_option( self::REPORT );
		wp_safe_redirect( admin_url( 'options-general.php?page=qa3-wp-security#qsec-firewall' ) );
		exit;
	}

	public static function ajax_activity(): void {
		if ( 'GET' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_send_json_error( null, 405 );
		}
		$nonce = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_QSEC_NONCE'] ?? '' ) );
		if ( ! current_user_can( 'manage_options' ) || ! wp_verify_nonce( $nonce, self::ACTIVITY_ACTION ) ) {
			wp_send_json_error( null, 403 );
		}

		$now = time();
		$days = Firewall_Rules::read( get_option( self::REPORT ), $now );
		$daily = self::daily( $days, $now );
		$peak = self::peak( $daily );
		ob_start();
		self::chart( $daily, $peak );
		$chart = ob_get_clean();
		ob_start();
		self::daily_rows( $daily );
		$daily_rows = ob_get_clean();
		ob_start();
		self::rule_rows( $days );
		$rule_rows = ob_get_clean();

		wp_send_json_success(
			array(
				'hasActivity' => $peak > 0,
				'chart'       => $chart,
				'daily'       => $daily_rows,
				'rules'       => $rule_rows,
			)
		);
	}

	public static function panel( int $now ): void {
		$mode = Firewall_Rules::mode( get_option( self::OPTION ) );
		$days = Firewall_Rules::read( get_option( self::REPORT ), $now );
		$daily = self::daily( $days, $now );
		$peak = self::peak( $daily );
		?>
		<section class="qa3-panel qa3-panel--wide" id="qsec-firewall" aria-labelledby="qsec-firewall-title">
			<h2 id="qsec-firewall-title"><?php esc_html_e( 'Local firewall', 'qa3-site-security' ); ?></h2>
			<div class="qa3-card-columns">
				<div>
					<p><?php esc_html_e( 'Inspects public GET and HEAD page paths that reach WordPress for configuration files, their backups and version-control metadata. Form submissions, login and the WordPress REST API follow their normal routes.', 'qa3-site-security' ); ?></p>
					<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>">
						<?php settings_fields( self::SETTINGS_GROUP ); ?>
						<p><label for="qsec-firewall-mode"><?php esc_html_e( 'Firewall mode', 'qa3-site-security' ); ?></label></p>
						<select id="qsec-firewall-mode" name="<?php echo esc_attr( self::OPTION ); ?>">
							<option value="report" <?php selected( $mode, 'report' ); ?>><?php esc_html_e( 'Report only (default)', 'qa3-site-security' ); ?></option>
							<option value="block" <?php selected( $mode, 'block' ); ?>><?php esc_html_e( 'Block and report', 'qa3-site-security' ); ?></option>
							<option value="off" <?php selected( $mode, 'off' ); ?>><?php esc_html_e( 'Off', 'qa3-site-security' ); ?></option>
						</select>
						<?php submit_button( __( 'Save firewall mode', 'qa3-site-security' ), 'secondary', 'submit', false ); ?>
					</form>
					<p><?php esc_html_e( 'Reports contain only rule totals for the last seven UTC days. The counter for each rule and mode stops at 1,000 per day.', 'qa3-site-security' ); ?></p>
				</div>
				<div class="qsec-firewall-activity"
					data-qsec-firewall-live
					data-ajax="<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>"
					data-action="<?php echo esc_attr( self::ACTIVITY_ACTION ); ?>"
					data-nonce="<?php echo esc_attr( wp_create_nonce( self::ACTIVITY_ACTION ) ); ?>"
					data-error="<?php esc_attr_e( 'Firewall activity could not refresh. Reload this page to reconnect.', 'qa3-site-security' ); ?>">
					<h3><?php esc_html_e( 'Firewall activity', 'qa3-site-security' ); ?></h3>
					<div data-firewall-chart><?php self::chart( $daily, $peak ); ?></div>
					<ul class="qa3-legend">
						<li><span class="qsec-firewall-key qsec-firewall-key--reported" aria-hidden="true"></span><?php esc_html_e( 'Reported only', 'qa3-site-security' ); ?></li>
						<li><span class="qsec-firewall-key qsec-firewall-key--blocked" aria-hidden="true"></span><?php esc_html_e( 'Blocked', 'qa3-site-security' ); ?></li>
					</ul>
					<p class="qa3-note" data-firewall-status role="status" hidden></p>
					<details class="qa3-chart-data">
						<summary><?php esc_html_e( 'View chart data', 'qa3-site-security' ); ?></summary>
						<table>
							<caption class="screen-reader-text"><?php esc_html_e( 'Firewall activity', 'qa3-site-security' ); ?></caption>
							<thead><tr>
								<th scope="col"><?php esc_html_e( 'Date (UTC)', 'qa3-site-security' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Reported only', 'qa3-site-security' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Blocked', 'qa3-site-security' ); ?></th>
							</tr></thead>
							<tbody data-firewall-daily><?php self::daily_rows( $daily ); ?></tbody>
						</table>
					</details>
					<details class="qa3-chart-data" data-firewall-details <?php echo $peak > 0 ? '' : 'hidden'; ?>>
						<summary><?php esc_html_e( 'View rule totals', 'qa3-site-security' ); ?></summary>
						<table class="widefat striped qa3-data-table" id="qsec-firewall-report">
							<caption class="screen-reader-text"><?php esc_html_e( 'Firewall report', 'qa3-site-security' ); ?></caption>
							<thead><tr>
								<th scope="col"><?php esc_html_e( 'Date (UTC)', 'qa3-site-security' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Rule', 'qa3-site-security' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Reported only', 'qa3-site-security' ); ?></th>
								<th scope="col"><?php esc_html_e( 'Blocked', 'qa3-site-security' ); ?></th>
							</tr></thead>
							<tbody data-firewall-rules><?php self::rule_rows( $days ); ?></tbody>
						</table>
					</details>
					<form class="qa3-note" data-firewall-clear method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" <?php echo $peak > 0 ? '' : 'hidden'; ?>>
						<input type="hidden" name="action" value="<?php echo esc_attr( self::CLEAR_ACTION ); ?>">
						<?php wp_nonce_field( self::CLEAR_ACTION ); ?>
						<?php submit_button( __( 'Clear firewall report', 'qa3-site-security' ), 'secondary', 'submit', false ); ?>
					</form>
				</div>
			</div>
		</section>
		<?php
	}

	private static function daily( array $days, int $now ): array {
		$daily = array();
		$today = $now - $now % DAY_IN_SECONDS;
		for ( $date = $today - 6 * DAY_IN_SECONDS; $date <= $today; $date += DAY_IN_SECONDS ) {
			$counts = $days[ $date ] ?? array();
			foreach ( array( 'report', 'block' ) as $mode ) {
				$values = array_column( $counts, $mode );
				$daily[ $date ][ $mode ] = array_sum( $values );
				$daily[ $date ][ $mode . '_capped' ] = in_array( Firewall_Rules::COUNT_LIMIT, $values, true );
			}
		}
		return $daily;
	}

	private static function peak( array $daily ): int {
		return max( max( array_column( $daily, 'report' ) ), max( array_column( $daily, 'block' ) ) );
	}

	private static function chart( array $daily, int $peak ): void {
		$tick = max( 1, intdiv( $peak + 1, 2 ) );
		$utc = new \DateTimeZone( 'UTC' );
		?>
		<?php if ( 0 === $peak ) : ?>
			<p class="qa3-empty"><?php esc_html_e( 'No firewall events in this period.', 'qa3-site-security' ); ?></p>
		<?php endif; ?>
		<svg class="qsec-firewall-svg" viewBox="0 0 460 130" role="img" aria-labelledby="qsec-firewall-chart-title" direction="ltr">
			<title id="qsec-firewall-chart-title"><?php esc_html_e( 'Seven-day firewall activity', 'qa3-site-security' ); ?></title>
			<?php for ( $line = 0; $line <= 2; ++$line ) : ?>
				<?php $y = 98 - 42 * $line; ?>
				<line x1="47" x2="454" y1="<?php echo (int) $y; ?>" y2="<?php echo (int) $y; ?>" class="qa3-grid-line"/>
				<text x="40" y="<?php echo (int) ( $y + 4 ); ?>" text-anchor="end"><?php echo esc_html( number_format_i18n( $line * $tick ) ); ?></text>
			<?php endfor; ?>
			<?php $x = 76; ?>
			<?php foreach ( $daily as $date => $counts ) : ?>
				<text x="<?php echo (int) $x; ?>" y="119" direction="<?php echo Locale::persian() ? 'rtl' : 'ltr'; ?>" text-anchor="middle" class="qsec-firewall-date"><?php echo esc_html( Locale::date( 'short', $date, $utc ) ); ?></text>
				<?php foreach ( array( 'report' => 'reported', 'block' => 'blocked' ) as $mode => $style ) : ?>
					<?php if ( $counts[ $mode ] > 0 ) : ?>
						<?php $height = 42 * $counts[ $mode ] / $tick; ?>
						<rect x="<?php echo (int) ( $x + ( 'report' === $mode ? -16 : 3 ) ); ?>" y="<?php echo esc_attr( number_format( 98 - $height, 2, '.', '' ) ); ?>" width="13" height="<?php echo esc_attr( number_format( $height, 2, '.', '' ) ); ?>" rx="1.5" class="qsec-firewall-<?php echo esc_attr( $style ); ?>"/>
					<?php endif; ?>
				<?php endforeach; ?>
				<?php $x += 58; ?>
			<?php endforeach; ?>
		</svg>
		<?php
	}

	private static function daily_rows( array $daily ): void {
		$utc = new \DateTimeZone( 'UTC' );
		foreach ( $daily as $date => $counts ) :
			?>
			<tr>
				<th scope="row"><?php echo esc_html( Locale::date( 'report', $date, $utc ) ); ?></th>
				<td><?php echo esc_html( self::formatted_count( $counts['report'], $counts['report_capped'] ) ); ?></td>
				<td><?php echo esc_html( self::formatted_count( $counts['block'], $counts['block_capped'] ) ); ?></td>
			</tr>
			<?php
		endforeach;
	}

	private static function rule_rows( array $days ): void {
		$utc = new \DateTimeZone( 'UTC' );
		foreach ( array_reverse( $days, true ) as $date => $counts ) :
			foreach ( $counts as $type => $count ) :
				if ( ! $count['report'] && ! $count['block'] ) {
					continue;
				}
				?>
				<tr>
					<td><?php echo esc_html( Locale::date( 'report', $date, $utc ) ); ?></td>
					<th scope="row"><?php echo esc_html( 'config' === $type ? __( 'Configuration file', 'qa3-site-security' ) : __( 'Repository metadata', 'qa3-site-security' ) ); ?></th>
					<td><?php echo esc_html( self::formatted_count( $count['report'], Firewall_Rules::COUNT_LIMIT === $count['report'] ) ); ?></td>
					<td><?php echo esc_html( self::formatted_count( $count['block'], Firewall_Rules::COUNT_LIMIT === $count['block'] ) ); ?></td>
				</tr>
				<?php
			endforeach;
		endforeach;
	}

	private static function formatted_count( int $value, bool $capped ): string {
		return number_format_i18n( $value ) . ( $capped ? '+' : '' );
	}
}
