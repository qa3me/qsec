<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Admin {
	private const SCAN_ACTION = 'qa3_wp_security_scan';
	private const SETTINGS_PAGE = 'options-general.php?page=qa3-wp-security';
	public static function register( string $plugin_file ): void {
		add_action( 'admin_menu', array( self::class, 'menu' ) );
		add_action( 'admin_init', array( self::class, 'settings' ) );
		add_action(
			'admin_enqueue_scripts',
			static function ( string $hook ) use ( $plugin_file ): void {
				if ( 'settings_page_qa3-wp-security' === $hook ) {
					wp_enqueue_style( 'qa3-dashboard', plugins_url( 'assets/dashboard.css', $plugin_file ), array(), VERSION );
					Typography::dashboard( $plugin_file );
					Header_Audit::enqueue( $plugin_file );
					wp_enqueue_style( 'qsec-firewall-chart', plugins_url( 'assets/firewall-chart.css', $plugin_file ), array( 'qa3-dashboard' ), VERSION );
					wp_enqueue_script( 'qsec-firewall-chart', plugins_url( 'assets/firewall-chart.js', $plugin_file ), array(), VERSION, array( 'strategy' => 'defer', 'in_footer' => true ) );
					wp_enqueue_script( 'qa3-core-scan', plugins_url( 'assets/core-scan.js', $plugin_file ), array(), VERSION, true );
					wp_enqueue_media();
					wp_enqueue_script( 'qa3-login-logo', plugins_url( 'assets/login-logo.js', $plugin_file ), array( 'media-editor' ), VERSION, true );
				}
			}
		);
	}

	public static function settings(): void {
		Login_Guard::register_admin();
		Firewall::register_admin();
		register_setting(
			'qa3_wp_security',
			OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Login::class, 'sanitize' ),
				'show_in_rest'      => false,
			)
		);
		register_setting(
			'qa3_wp_security_policy',
			Hardening::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Hardening::class, 'sanitize' ),
				'show_in_rest'      => false,
			)
		);
		register_setting(
			Response_Headers::SETTINGS_GROUP,
			Response_Headers::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Response_Headers::class, 'sanitize' ),
				'show_in_rest'      => false,
			)
		);
	}

	public static function menu(): void {
		$name = __( 'Qsec', 'qa3-site-security' );
		add_options_page( $name, $name, 'manage_options', 'qa3-wp-security', array( self::class, 'page' ) );
	}

	public static function page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$now = time();
		$summary = get_option( Scan_History::OPTION, array() );
		$result = self::handle_post( $summary, $now );
		$core = Core_Scan::get();
		if ( null !== $core && $core['done'] ) {
			$core_report = $core;
			$core_report['reference'] = $core['total'];
		}
		$history = Scan_History::read( $summary, $now );
		?>
		<div class="wrap qa3-dashboard<?php echo Locale::persian() ? ' qa3-dashboard--fa' : ''; ?>">
			<hr class="wp-header-end">
			<?php Dashboard::overview( Hardening::checks(), $history, $now ); ?>
			<?php if ( in_recovery() ) : ?>
				<p class="notice notice-warning inline"><?php esc_html_e( 'Recovery mode is active. Qsec previews, sign-in protection, firewall and hardening are paused.', 'qa3-site-security' ); ?></p>
			<?php endif; ?>
			<?php self::report( isset( $result['review'] ) ? null : $result ); ?>
			<?php self::report( $core_report ?? null, 'qa3-core-report-title' ); ?>
			<div class="qa3-tools">
				<?php Header_Audit::panel(); ?>
				<?php self::scans( $core ); ?>
				<?php self::policies(); ?>
				<?php Firewall::panel( $now ); ?>
				<?php self::branding(); ?>
				<div class="qa3-tool-stack">
					<?php Login_Route::panel(); ?>
					<?php Login_Guard::panel( $now ); ?>
				</div>
				<div class="qa3-tool-row qa3-panel--wide">
					<?php Two_Factor::panel(); ?>
					<?php Query_Monitor::panel(); ?>
					<?php Review::panel( $result['review'] ?? null, admin_url( self::SETTINGS_PAGE ), self::SCAN_ACTION ); ?>
				</div>
				<?php self::security_request(); ?>
			</div>
			<?php if ( $history ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( self::SETTINGS_PAGE ) ); ?>" class="qa3-note">
					<?php wp_nonce_field( self::SCAN_ACTION ); ?>
					<?php submit_button( __( 'Clear scan history', 'qa3-site-security' ), 'secondary', 'qa3_clear_history', false ); ?>
				</form>
			<?php endif; ?>
			<p class="qa3-note"><a href="<?php echo esc_url( PROJECT_URL ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Source code on GitHub', 'qa3-site-security' ); ?></a></p>
		</div>
		<?php
	}

	private static function security_request(): void {
		?>
		<section class="qa3-panel qa3-panel--wide qa3-panel--support" aria-labelledby="qsec-security-request-title">
			<div class="qa3-support-copy">
				<p class="qa3-support-brand" dir="ltr">QA3</p>
				<h2 id="qsec-security-request-title"><?php esc_html_e( 'QA3 project and support', 'qa3-site-security' ); ?></h2>
				<p><?php esc_html_e( 'Visit the developer website for project information and WordPress security support.', 'qa3-site-security' ); ?></p>
				<a class="button qa3-support-link" href="https://qa3.me/" target="_blank" rel="noopener noreferrer">
					<?php esc_html_e( 'Visit the QA3 website', 'qa3-site-security' ); ?>
					<svg viewBox="0 0 20 20" width="16" height="16" aria-hidden="true" focusable="false"><path d="M4 10h11m-4-4 4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>
				</a>
			</div>
			<svg class="qa3-support-art" viewBox="0 0 360 146" aria-hidden="true" focusable="false">
				<g fill="none" stroke="currentColor" opacity=".19">
					<path d="M8 25h344M8 56h344M8 88h344M8 120h344M42 9v128m60-128v128m60-128v128m60-128v128m60-128v128m60-128v128"/>
					<circle cx="222" cy="72" r="60"/><circle cx="222" cy="72" r="51" stroke-dasharray="1 5"/>
				</g>
				<path d="M16 111h28l24-32h38l21-26h49m88 20h40l21-30h19" fill="none" stroke="currentColor" stroke-width="1.5" stroke-dasharray="5 6" opacity=".7"/>
				<g fill="#102733" stroke="currentColor" stroke-width="1.5">
					<circle cx="16" cy="111" r="5"/><circle cx="68" cy="79" r="7"/><circle cx="127" cy="53" r="5"/><circle cx="344" cy="43" r="5"/>
				</g>
				<path d="M222 30c-14 9-23 12-37 15v25c0 24 14 39 37 49 23-10 37-25 37-49V45c-14-3-23-6-37-15Z" fill="#153c3c" stroke="currentColor" stroke-width="2"/>
				<path d="m208 72 9 9 19-20" fill="none" stroke="currentColor" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>
			</svg>
		</section>
		<?php
	}

	private static function handle_post( mixed &$history, int $now ): ?array {
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ||
			! ( isset( $_POST['qa3_scan'] ) || isset( $_POST['qa3_core_scan'] ) || isset( $_POST['qa3_core_step'] ) || isset( $_POST['qa3_core_discard'] ) || isset( $_POST['qa3_malware_scan'] ) || isset( $_POST['qa3_clear_history'] ) || isset( $_POST['qa3_site_review'] ) ) ) {
			return null;
		}
		check_admin_referer( self::SCAN_ACTION );
		if ( isset( $_POST['qa3_site_review'] ) ) {
			return array( 'review' => Review::on_demand( $now ) );
		}
		if ( isset( $_POST['qa3_clear_history'] ) ) {
			delete_option( Scan_History::OPTION );
			$history = array();
			return array( 'notice' => __( 'Scan history cleared.', 'qa3-site-security' ) );
		}

		if ( isset( $_POST['qa3_core_scan'] ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The reference parser validates the unslashed JSON and its schema.
			$input = $_POST['qa3_reference'] ?? null;
			try {
				$started = Core_Scan::start( is_string( $input ) ? wp_unslash( $input ) : '' );
				return $started ? null : array( 'notice' => __( 'A core scan is already in progress. Resume it or discard it first.', 'qa3-site-security' ) );
			} catch ( \InvalidArgumentException ) {
				return array( 'notice' => __( 'Could not read the reference. Paste the complete JSON for this WordPress version and locale.', 'qa3-site-security' ) );
			}
		}
		if ( isset( $_POST['qa3_core_step'] ) || isset( $_POST['qa3_core_discard'] ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The exact hexadecimal format is validated below.
			$id = $_POST['qa3_job'] ?? '';
			if ( ! is_string( $id ) || ! preg_match( '/^[a-f0-9]{32}$/D', $id ) ) {
				return null;
			}
			if ( isset( $_POST['qa3_core_discard'] ) ) {
				Core_Scan::dismiss( $id );
				return null;
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The exact numeric format is validated below.
			$cursor = $_POST['qa3_cursor'] ?? '';
			if ( is_string( $cursor ) && preg_match( '/^[0-9]{1,4}$/D', $cursor ) && null !== Core_Scan::step( $id, (int) $cursor ) ) {
				$history = get_option( Scan_History::OPTION, array() );
				return null;
			}
			return array( 'notice' => __( 'The scan changed or expired. Use the current progress below.', 'qa3-site-security' ) );
		}
		$uploads = wp_get_upload_dir();
		$uploads_dir = empty( $uploads['error'] ) ? $uploads['basedir'] : '';
		if ( isset( $_POST['qa3_malware_scan'] ) ) {
			$kind = 'malware';
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Only the three fixed strings below match.
			$scope = $_POST['qa3_malware_scope'] ?? '';
			$root = match ( $scope ) {
				'uploads' => $uploads_dir,
				'plugins' => WP_PLUGIN_DIR,
				'themes' => get_theme_root(),
				default => null,
			};
			if ( null === $root ) {
				return array( 'notice' => __( 'Choose a valid malware inspection scope.', 'qa3-site-security' ) );
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The digest parser validates each unslashed line.
			$hashes = $_POST['qa3_malware_hashes'] ?? '';
			try {
				$report = ( new Malware() )->scan( $root, Malware::digests( is_string( $hashes ) ? wp_unslash( $hashes ) : '' ), 'uploads' === $scope );
			} catch ( \InvalidArgumentException ) {
				return array( 'notice' => __( 'Enter at most 200 SHA-256 digests, one 64-character hexadecimal value per line.', 'qa3-site-security' ) );
			}
		} else {
			$kind = 'uploads';
			$report = ( new Uploads_Scanner() )->scan( $uploads_dir );
			$report['checked'] = $report['files'];
			$report['issues'] = count( $report['findings'] );
		}
		$history = Scan_History::record( $history, $kind, $report['checked'], $report['issues'], $report['complete'], $now );
		update_option( Scan_History::OPTION, $history, false );
		$report['kind'] = $kind;
		return $report;
	}

	private static function scans( ?array $core ): void {
		$reference_url = add_query_arg(
			array( 'version' => get_bloginfo( 'version' ), 'locale' => get_locale() ),
			'https://api.wordpress.org/core/checksums/1.0/'
		);
		?>
		<section class="qa3-panel" aria-labelledby="qa3-inspections">
			<h2 id="qa3-inspections"><?php esc_html_e( 'File inspections', 'qa3-site-security' ); ?></h2>
			<p><?php esc_html_e( 'Scans read local files and report findings for review. Qsec stores counts and coverage, and leaves the files in place.', 'qa3-site-security' ); ?></p>
			<form method="post" action="<?php echo esc_url( admin_url( self::SETTINGS_PAGE ) ); ?>">
				<?php wp_nonce_field( self::SCAN_ACTION ); ?>
				<?php submit_button( __( 'Inspect uploads', 'qa3-site-security' ), 'primary', 'qa3_scan', false ); ?>
			</form>
			<details class="qa3-note" <?php echo null !== $core ? 'open' : ''; ?>>
				<summary><?php esc_html_e( 'Compare WordPress core files', 'qa3-site-security' ); ?></summary>
				<?php if ( null !== $core ) : ?>
					<?php self::core_progress( $core ); ?>
				<?php endif; ?>
				<?php if ( null === $core || $core['done'] ) : ?>
				<p><?php esc_html_e( 'Paste the official checksum JSON for the installed version and locale. Qsec compares the reference locally.', 'qa3-site-security' ); ?> <a href="<?php echo esc_url( $reference_url ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open WordPress.org reference', 'qa3-site-security' ); ?></a></p>
				<form method="post" action="<?php echo esc_url( admin_url( self::SETTINGS_PAGE ) ); ?>">
					<?php wp_nonce_field( self::SCAN_ACTION ); ?>
					<label for="qa3-reference"><?php esc_html_e( 'Core checksum JSON', 'qa3-site-security' ); ?></label>
					<textarea id="qa3-reference" name="qa3_reference" rows="4" maxlength="650000" spellcheck="false" required></textarea>
					<?php submit_button( __( 'Start core scan', 'qa3-site-security' ), 'secondary', 'qa3_core_scan', false ); ?>
				</form>
				<?php endif; ?>
			</details>
			<details class="qa3-note">
				<summary><?php esc_html_e( 'Inspect for malware indicators', 'qa3-site-security' ); ?></summary>
				<p><?php esc_html_e( 'A bounded, read-only inspection for suspicious PHP and embedded code. Optional SHA-256 digests match a trusted list you provide.', 'qa3-site-security' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( self::SETTINGS_PAGE ) ); ?>">
					<?php wp_nonce_field( self::SCAN_ACTION ); ?>
					<label for="qa3-malware-scope"><?php esc_html_e( 'Directory to inspect', 'qa3-site-security' ); ?></label>
					<select id="qa3-malware-scope" name="qa3_malware_scope">
						<option value="uploads"><?php esc_html_e( 'Uploads', 'qa3-site-security' ); ?></option>
						<option value="plugins"><?php esc_html_e( 'Plugins', 'qa3-site-security' ); ?></option>
						<option value="themes"><?php esc_html_e( 'Themes', 'qa3-site-security' ); ?></option>
					</select>
					<p><label for="qa3-malware-hashes"><?php esc_html_e( 'Trusted SHA-256 digests (optional)', 'qa3-site-security' ); ?></label></p>
					<textarea id="qa3-malware-hashes" name="qa3_malware_hashes" rows="3" maxlength="15000" spellcheck="false"></textarea>
					<?php submit_button( __( 'Run malware inspection', 'qa3-site-security' ), 'secondary', 'qa3_malware_scan', false ); ?>
				</form>
			</details>
		</section>
		<?php
	}

	private static function core_progress( array $core ): void {
		?>
		<div id="qa3-core-progress">
			<p>
				<label for="qa3-core-bar"><?php esc_html_e( 'Core scan progress', 'qa3-site-security' ); ?></label>
				<progress id="qa3-core-bar" value="<?php echo (int) $core['cursor']; ?>" max="<?php echo (int) $core['total']; ?>"></progress>
				<span id="qa3-core-count" aria-live="polite"><?php echo esc_html( $core['cursor'] . ' / ' . $core['total'] ); ?></span>
			</p>
			<?php if ( ! $core['done'] ) : ?>
				<p><?php esc_html_e( 'Each request processes a small batch. You can close this page and resume within 24 hours of the last step.', 'qa3-site-security' ); ?></p>
				<form id="qa3-core-continue" method="post" action="<?php echo esc_url( admin_url( self::SETTINGS_PAGE ) ); ?>"
					data-ajax="<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>"
					data-nonce="<?php echo esc_attr( wp_create_nonce( Core_Scan::NONCE ) ); ?>"
					data-action="<?php echo esc_attr( Core_Scan::AJAX ); ?>"
					data-resume="<?php esc_attr_e( 'Continue automatically', 'qa3-site-security' ); ?>"
					data-pause="<?php esc_attr_e( 'Pause after this batch', 'qa3-site-security' ); ?>"
					data-error="<?php esc_attr_e( 'Scan paused. Reload this page to resume from the latest saved batch.', 'qa3-site-security' ); ?>">
					<?php wp_nonce_field( self::SCAN_ACTION ); ?>
					<input type="hidden" name="qa3_job" value="<?php echo esc_attr( $core['id'] ); ?>">
					<input type="hidden" name="qa3_cursor" value="<?php echo (int) $core['cursor']; ?>">
					<?php submit_button( __( 'Run next batch', 'qa3-site-security' ), 'secondary', 'qa3_core_step', false ); ?>
					<button type="button" class="button" id="qa3-core-auto" hidden><?php esc_html_e( 'Continue automatically', 'qa3-site-security' ); ?></button>
				</form>
				<p id="qa3-core-message" role="status"></p>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( self::SETTINGS_PAGE ) ); ?>">
				<?php wp_nonce_field( self::SCAN_ACTION ); ?>
				<input type="hidden" name="qa3_job" value="<?php echo esc_attr( $core['id'] ); ?>">
				<?php submit_button( $core['done'] ? __( 'Clear core report', 'qa3-site-security' ) : __( 'Discard core scan', 'qa3-site-security' ), 'secondary', 'qa3_core_discard', false ); ?>
			</form>
		</div>
		<?php
	}

	private static function policies(): void {
		$values = Hardening::settings();
		?>
		<section class="qa3-panel" id="qa3-hardening" aria-labelledby="qa3-hardening-title">
			<h2 id="qa3-hardening-title"><?php esc_html_e( 'Hardening controls', 'qa3-site-security' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>">
				<?php settings_fields( 'qa3_wp_security_policy' ); ?>
				<label>
					<input type="checkbox" name="<?php echo esc_attr( Hardening::OPTION ); ?>[editor]" value="1" <?php checked( true, $values['editor'] ?? false ); ?> aria-describedby="qa3-editor-detail">
					<?php esc_html_e( 'Disable the dashboard file editor', 'qa3-site-security' ); ?>
				</label>
				<p id="qa3-editor-detail"><?php esc_html_e( 'Applies to the built-in theme and plugin code editors. Core updates and plugin management remain available.', 'qa3-site-security' ); ?></p>
				<label>
					<input type="checkbox" name="<?php echo esc_attr( Hardening::OPTION ); ?>[pingbacks]" value="1" <?php checked( true, $values['pingbacks'] ?? false ); ?> aria-describedby="qa3-pingbacks-detail">
					<?php esc_html_e( 'Disable XML-RPC pingback methods', 'qa3-site-security' ); ?>
				</label>
				<p id="qa3-pingbacks-detail"><?php esc_html_e( 'Stops pingback requests and leaves the other XML-RPC methods available.', 'qa3-site-security' ); ?></p>
				<?php submit_button( __( 'Save hardening controls', 'qa3-site-security' ), 'primary', 'submit', false ); ?>
			</form>
		</section>
		<?php
	}

	private static function branding(): void {
		$options  = Login::settings();
		$logo     = Login::logo_url( $options );
		$wordmark = Login::default_logo();
		?>
		<section class="qa3-panel" aria-labelledby="qa3-branding-title">
			<h2 id="qa3-branding-title"><?php esc_html_e( 'Login branding', 'qa3-site-security' ); ?></h2>
			<p><?php esc_html_e( 'Choose a design for the WordPress login and recovery screens.', 'qa3-site-security' ); ?></p>
			<?php if ( ! in_recovery() ) : ?>
				<p class="qa3-actions">
					<a class="button" href="<?php echo esc_url( Login::preview_url( 'dark' ) ); ?>"><?php esc_html_e( 'Preview dark green', 'qa3-site-security' ); ?></a>
					<a class="button" href="<?php echo esc_url( Login::preview_url( 'light' ) ); ?>"><?php esc_html_e( 'Preview light', 'qa3-site-security' ); ?></a>
				</p>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>">
				<?php settings_fields( 'qa3_wp_security' ); ?>
				<p>
					<label for="qa3-login-theme"><?php esc_html_e( 'Login appearance', 'qa3-site-security' ); ?></label>
					<select id="qa3-login-theme" name="<?php echo esc_attr( OPTION ); ?>[theme]">
						<?php $theme = Login::theme( $options ); ?>
						<option value="wordpress" <?php selected( $theme, 'wordpress' ); ?>><?php esc_html_e( 'Standard WordPress', 'qa3-site-security' ); ?></option>
						<option value="dark" <?php selected( $theme, 'dark' ); ?>><?php esc_html_e( 'Dark green', 'qa3-site-security' ); ?></option>
						<option value="light" <?php selected( $theme, 'light' ); ?>><?php esc_html_e( 'Light', 'qa3-site-security' ); ?></option>
						<option value="system" <?php selected( $theme, 'system' ); ?>><?php esc_html_e( 'Match device appearance', 'qa3-site-security' ); ?></option>
						<option value="classic" <?php selected( $theme, 'classic' ); ?>><?php esc_html_e( 'Classic branding', 'qa3-site-security' ); ?></option>
					</select>
				</p>
				<p>
					<label for="qa3-login-title"><?php esc_html_e( 'Title', 'qa3-site-security' ); ?></label>
					<input class="regular-text" id="qa3-login-title" type="text" name="<?php echo esc_attr( OPTION ); ?>[title]" maxlength="120" value="<?php echo esc_attr( is_string( $options['title'] ?? null ) ? $options['title'] : '' ); ?>">
				</p>
				<div class="qa3-login-logo-control" id="qa3-login-logo-control" data-default-src="<?php echo esc_url( $wordmark ); ?>" data-dialog-title="<?php esc_attr_e( 'Select a logo for the login screen', 'qa3-site-security' ); ?>" data-dialog-button="<?php esc_attr_e( 'Use this logo', 'qa3-site-security' ); ?>">
					<p><strong><?php esc_html_e( 'Login logo', 'qa3-site-security' ); ?></strong></p>
					<img id="qa3-login-logo-preview" src="<?php echo esc_url( $logo ?: $wordmark ); ?>" width="140" alt="<?php esc_attr_e( 'Login logo preview', 'qa3-site-security' ); ?>">
					<input id="qa3-login-logo-id" name="<?php echo esc_attr( OPTION ); ?>[logo_id]" type="hidden" value="<?php echo esc_attr( $logo ? (string) $options['logo_id'] : '0' ); ?>">
					<p class="qa3-actions">
						<button type="button" class="button" id="qa3-login-logo-choose"><?php esc_html_e( 'Choose an image', 'qa3-site-security' ); ?></button>
						<button type="button" class="button" id="qa3-login-logo-reset"<?php echo $logo ? '' : ' disabled'; ?>><?php esc_html_e( 'Use the WordPress logo', 'qa3-site-security' ); ?></button>
					</p>
					<p class="description"><?php esc_html_e( 'Use a PNG, JPEG, WebP or AVIF from this site for the dark, light and device-matched designs.', 'qa3-site-security' ); ?></p>
				</div>
				<p>
					<label for="qa3-login-color"><?php esc_html_e( 'Classic accent (optional, e.g. #1a5e79)', 'qa3-site-security' ); ?></label>
					<input id="qa3-login-color" type="text" name="<?php echo esc_attr( OPTION ); ?>[color]" maxlength="7" pattern="#[0-9a-fA-F]{6}" placeholder="#1a5e79" value="<?php echo esc_attr( Login::color( $options['color'] ?? '' ) ); ?>">
				</p>
				<p>
					<label>
						<input type="checkbox" name="<?php echo esc_attr( OPTION ); ?>[public_credit]" value="1" aria-describedby="qa3-login-credit-help" <?php checked( true, $options['public_credit'] ?? false ); ?>>
						<?php esc_html_e( 'Show the QA3 credit on the public login page', 'qa3-site-security' ); ?>
					</label>
				</p>
				<p id="qa3-login-credit-help"><?php esc_html_e( 'Displays “Secured by QA3” with a link to qsec.qa3.me on the styled login and recovery screens.', 'qa3-site-security' ); ?></p>
				<?php submit_button( __( 'Save login branding', 'qa3-site-security' ), 'secondary', 'submit', false ); ?>
			</form>
		</section>
		<?php
	}

	private static function report( ?array $report, string $title_id = 'qa3-report-title' ): void {
		if ( null === $report ) {
			return;
		}
		?>
		<section class="qa3-panel qa3-panel--results" aria-labelledby="<?php echo esc_attr( $title_id ); ?>">
			<h2 id="<?php echo esc_attr( $title_id ); ?>"><?php echo esc_html( isset( $report['reference'] ) ? __( 'Core scan result', 'qa3-site-security' ) : __( 'Latest inspection result', 'qa3-site-security' ) ); ?></h2>
			<?php if ( isset( $report['notice'] ) ) : ?>
				<p role="status"><?php echo esc_html( $report['notice'] ); ?></p>
			<?php else : ?>
				<?php /* translators: 1: Files checked; 2: Findings. */ ?>
				<p><?php echo esc_html( sprintf( __( 'Files checked: %1$s · Findings: %2$s', 'qa3-site-security' ), number_format_i18n( $report['checked'] ), number_format_i18n( $report['issues'] ) ) ); ?></p>
				<?php if ( isset( $report['reference'] ) ) : ?>
					<?php /* translators: %s: Number of files listed in the reference. */ ?>
					<p><?php echo esc_html( sprintf( __( 'Core reference entries: %s', 'qa3-site-security' ), number_format_i18n( $report['reference'] ) ) ); ?></p>
				<?php endif; ?>
				<?php if ( ! $report['complete'] ) : ?>
					<p><strong><?php esc_html_e( 'Partial coverage. A limit was reached or some locations could not be inspected.', 'qa3-site-security' ); ?></strong></p>
				<?php endif; ?>
				<?php if ( ! $report['findings'] ) : ?>
					<p><?php esc_html_e( 'No findings in the inspected portion.', 'qa3-site-security' ); ?></p>
				<?php else : ?>
					<ul>
						<?php foreach ( $report['findings'] as $finding ) : ?>
							<li><code><?php echo esc_html( $finding['path'] ); ?></code> <?php echo esc_html( self::signal_label( $finding['signal'] ) ); ?></li>
						<?php endforeach; ?>
					</ul>
					<?php if ( $report['issues'] > count( $report['findings'] ) ) : ?>
						<p><?php esc_html_e( 'The first 60 findings are listed.', 'qa3-site-security' ); ?></p>
					<?php endif; ?>
				<?php endif; ?>
			<?php endif; ?>
		</section>
		<?php
	}

	private static function signal_label( string $signal ): string {
		return match ( $signal ) {
			'changed' => __( 'Differs from reference', 'qa3-site-security' ),
			'missing' => __( 'Missing from this installation', 'qa3-site-security' ),
			'php_marker' => __( 'PHP marker in a media file', 'qa3-site-security' ),
			'php_in_media' => __( 'Suspicious: PHP marker in a media file', 'qa3-site-security' ),
			'encoded_execution' => __( 'Suspicious: code execution and decoding in the same PHP sample', 'qa3-site-security' ),
			'script_in_uploads' => __( 'Suspicious: executable extension in uploads', 'qa3-site-security' ),
			'known_digest' => __( 'Exact SHA-256 match to your reference list', 'qa3-site-security' ),
			default => __( 'Potentially executable file extension', 'qa3-site-security' ),
		};
	}
}
