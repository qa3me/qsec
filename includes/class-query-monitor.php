<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Query_Monitor {
	private const CAPTURE = 'qsec_query_capture';
	private const NONCE = 'qsec_query_nonce';
	private const REPORT = 'qsec_query_report';
	private const DASHBOARD = 'options-general.php?page=qa3-wp-security';
	private const LIMIT = 5000;
	private const SLOW = 0.05;
	private static ?array $sample = null;
	private static bool $owns_query_log = false;

	public static function register(): void {
		if ( ! in_recovery() ) {
			add_action( 'init', array( self::class, 'begin' ), 0 );
		}
	}

	public static function begin(): void {
		if ( null !== self::$sample || ! isset( $_GET[ self::CAPTURE ], $_GET[ self::NONCE ] ) || ! current_user_can( 'manage_options' ) ||
			'GET' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || wp_doing_ajax() || ( defined( 'SAVEQUERIES' ) && ! SAVEQUERIES ) ) {
			return;
		}
		$target = sanitize_key( wp_unslash( $_GET[ self::CAPTURE ] ) );
		$nonce  = sanitize_text_field( wp_unslash( $_GET[ self::NONCE ] ) );
		if ( ! wp_verify_nonce( $nonce, self::CAPTURE . '_' . $target ) || ! self::matches_request( $target ) ) {
			return;
		}
		$owner = self::session_owner();
		if ( '' === $owner ) {
			return;
		}

		if ( ! defined( 'SAVEQUERIES' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- wpdb reads this core constant for native query timings in this request.
			define( 'SAVEQUERIES', true );
			self::$owns_query_log = true;
		}
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Cache plugins recognise this request-scoped flag for private responses.
			define( 'DONOTCACHEPAGE', true );
		}
		nocache_headers();
		if ( ! headers_sent() ) {
			header( 'Referrer-Policy: no-referrer' );
		}
		self::$sample = array( 'owner' => $owner, 'target' => $target, 'count' => 0, 'seconds' => 0.0, 'truncated' => false, 'groups' => array() );
		add_filter( 'log_query_custom_data', array( self::class, 'record' ), 10, 3 );
		add_action( 'shutdown', array( self::class, 'finish' ), PHP_INT_MAX );
	}

	private static function matches_request( string $target ): bool {
		global $pagenow;
		if ( 'dashboard' === $target ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- begin() verified the nonce before checking this request's page.
			return is_admin() && 'options-general.php' === $pagenow && 'qa3-wp-security' === sanitize_key( wp_unslash( $_GET['page'] ?? '' ) );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- begin() verified the nonce; require only the two generated query keys.
		if ( 'home' !== $target || is_admin() || 2 !== count( $_GET ) ) {
			return false;
		}
		$request = wp_sanitize_redirect( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) );
		$path    = (string) wp_parse_url( $request, PHP_URL_PATH );
		$home    = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		return '' !== $path && untrailingslashit( $path ) === untrailingslashit( $home );
	}

	public static function record( array $data, string $query, float $seconds ): array {
		self::trim_database_log();
		if ( null === self::$sample || ! is_finite( $seconds ) || $seconds < 0 ) {
			return $data;
		}
		if ( self::$sample['count'] >= self::LIMIT ) {
			self::$sample['truncated'] = true;
			return $data;
		}

		$kind  = self::kind( $query );
		$group = self::$sample['groups'][ $kind ] ?? array( 'count' => 0, 'seconds' => 0.0, 'slow' => 0, 'peak' => 0.0 );
		++$group['count'];
		$group['seconds'] += $seconds;
		$group['slow']    += $seconds >= self::SLOW ? 1 : 0;
		$group['peak']     = max( $group['peak'], $seconds );
		self::$sample['groups'][ $kind ] = $group;
		++self::$sample['count'];
		self::$sample['seconds'] += $seconds;
		return $data;
	}

	private static function kind( string $query ): string {
		if ( ! preg_match( '~\A\s*(?:/\*.*?\*/\s*)*([A-Z]+)\b~is', substr( $query, 0, 256 ), $matches ) ) {
			return 'other';
		}
		$keyword = strtoupper( $matches[1] );
		return match ( $keyword ) {
			'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'WITH' => $keyword,
			'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'PRAGMA' => 'metadata',
			default => 'other',
		};
	}

	private static function trim_database_log(): void {
		global $wpdb;
		// wpdb appends the current query after this filter. Keep at most one entry in logging enabled by Qsec.
		if ( self::$owns_query_log && isset( $wpdb->queries ) ) {
			$wpdb->queries = array();
		}
	}

	private static function session_owner(): string {
		$session = wp_get_session_token();
		return '' === $session ? '' : hash_hmac( 'sha256', $session, wp_salt( 'nonce' ) );
	}

	public static function finish(): void {
		$report = self::$sample;
		self::$sample = null;
		try {
			if ( null !== $report ) {
				set_transient( self::REPORT, $report, 10 * MINUTE_IN_SECONDS );
			}
		} finally {
			if ( ! self::$owns_query_log ) {
				remove_filter( 'log_query_custom_data', array( self::class, 'record' ) );
			}
			self::trim_database_log();
		}
	}

	public static function panel(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$dashboard = admin_url( self::DASHBOARD );
		$available = ! in_recovery() && ( ! defined( 'SAVEQUERIES' ) || SAVEQUERIES );
		$report    = get_transient( self::REPORT );
		?>
		<section class="qa3-panel" id="qsec-query-monitor" aria-labelledby="qsec-query-monitor-heading">
			<h2 id="qsec-query-monitor-heading"><?php esc_html_e( 'Database query monitor', 'qa3-site-security' ); ?></h2>
			<p><?php esc_html_e( 'Measure one request after WordPress checks your account. Qsec keeps a summary of counts and timings for 10 minutes and displays it in this session.', 'qa3-site-security' ); ?></p>
			<?php if ( $available ) : ?>
				<p>
					<a class="button" href="<?php echo esc_url( self::capture_url( $dashboard, 'dashboard' ) . '#qsec-query-monitor' ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Measure Qsec dashboard', 'qa3-site-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( self::capture_url( home_url( '/' ), 'home' ) ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Measure homepage', 'qa3-site-security' ); ?></a>
					<a href="<?php echo esc_url( $dashboard . '#qsec-query-monitor' ); ?>"><?php esc_html_e( 'Refresh report', 'qa3-site-security' ); ?></a>
				</p>
				<?php if ( null !== self::$sample ) : ?>
					<p role="status"><?php esc_html_e( 'Measuring this request. Refresh the report after the page finishes loading.', 'qa3-site-security' ); ?></p>
				<?php endif; ?>
			<?php else : ?>
				<p><?php esc_html_e( 'Query timing is unavailable with the current site settings.', 'qa3-site-security' ); ?></p>
			<?php endif; ?>
			<?php if ( is_array( $report ) && isset( $report['owner'] ) && is_string( $report['owner'] ) && hash_equals( $report['owner'], self::session_owner() ) ) : ?>
				<?php self::report( $report ); ?>
			<?php endif; ?>
		</section>
		<?php
	}

	private static function capture_url( string $url, string $target ): string {
		return wp_nonce_url( add_query_arg( self::CAPTURE, $target, $url ), self::CAPTURE . '_' . $target, self::NONCE );
	}

	private static function report( array $report ): void {
		$target = 'home' === $report['target'] ? __( 'Homepage', 'qa3-site-security' ) : __( 'Qsec dashboard', 'qa3-site-security' );
		?>
		<p id="qsec-query-summary">
			<?php
			printf(
				/* translators: 1: page name, 2: number of measured queries, 3: database time in milliseconds. */
				esc_html__( '%1$s · %2$s queries · %3$s ms database time', 'qa3-site-security' ),
				esc_html( $target ),
				esc_html( number_format_i18n( (int) $report['count'] ) ),
				esc_html( self::milliseconds( (float) $report['seconds'] ) )
			);
			?>
		</p>
		<?php if ( ! empty( $report['truncated'] ) ) : ?>
			<p><?php esc_html_e( 'Measurement limit reached. Results cover the first 5,000 queries.', 'qa3-site-security' ); ?></p>
		<?php endif; ?>
		<?php if ( empty( $report['groups'] ) ) : ?>
			<p><?php esc_html_e( 'No database queries were reported for this request.', 'qa3-site-security' ); ?></p>
			<?php return; ?>
		<?php endif; ?>
		<table class="widefat striped qa3-data-table" aria-describedby="qsec-query-summary">
			<caption class="screen-reader-text"><?php esc_html_e( 'Database queries by type', 'qa3-site-security' ); ?></caption>
			<thead><tr>
				<th scope="col"><?php esc_html_e( 'Query type', 'qa3-site-security' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Queries', 'qa3-site-security' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Total (ms)', 'qa3-site-security' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Slow (50 ms or more)', 'qa3-site-security' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Slowest (ms)', 'qa3-site-security' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $report['groups'] as $kind => $data ) : ?>
				<?php
				$label = match ( $kind ) {
					'metadata' => __( 'Metadata', 'qa3-site-security' ),
					'other' => __( 'Other', 'qa3-site-security' ),
					default => $kind,
				};
				?>
				<tr>
					<th scope="row"><?php echo esc_html( $label ); ?></th>
					<td><?php echo esc_html( number_format_i18n( (int) $data['count'] ) ); ?></td>
					<td><?php echo esc_html( self::milliseconds( (float) $data['seconds'] ) ); ?></td>
					<td><?php echo esc_html( number_format_i18n( (int) $data['slow'] ) ); ?></td>
					<td><?php echo esc_html( self::milliseconds( (float) $data['peak'] ) ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php
	}

	private static function milliseconds( float $seconds ): string {
		return number_format_i18n( 1000 * $seconds, 2 );
	}
}
