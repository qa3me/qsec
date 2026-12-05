<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Header_Audit {
	public static function enqueue( string $plugin_file ): void {
		wp_enqueue_style( 'qa3-header-audit', plugins_url( 'assets/header-audit.css', $plugin_file ), array( 'qa3-dashboard' ), VERSION );
		wp_enqueue_script( 'qa3-header-audit', plugins_url( 'assets/header-audit.js', $plugin_file ), array(), VERSION, true );
	}

	public static function panel(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$home = home_url( '/' );
		$checks = array(
			'https'       => array( 'HTTPS', __( 'Checks whether the home page was served over an encrypted connection.', 'qa3-site-security' ) ),
			'hsts'        => array( 'Strict-Transport-Security', __( 'Looks for an HSTS lifetime of at least one year on HTTPS.', 'qa3-site-security' ) ),
			'csp'         => array( 'Content-Security-Policy', __( 'Looks for an enforced policy that restricts scripts.', 'qa3-site-security' ) ),
			'frame'       => array( __( 'Framing protection', 'qa3-site-security' ), __( 'Checks CSP frame-ancestors or X-Frame-Options for restrictions on embedding.', 'qa3-site-security' ) ),
			'nosniff'     => array( 'X-Content-Type-Options', __( 'Looks for the nosniff directive to block MIME type guessing.', 'qa3-site-security' ) ),
			'referrer'    => array( 'Referrer-Policy', __( 'Looks for a policy that limits what browsers share with other origins.', 'qa3-site-security' ) ),
			'permissions' => array( 'Permissions-Policy', __( 'Looks for a restriction on a sensitive browser feature, such as the camera or microphone.', 'qa3-site-security' ) ),
		);
		?>
		<section class="qa3-panel qa3-panel--wide qa3-header-panel" aria-labelledby="qa3-headers-title">
			<h2 id="qa3-headers-title"><?php esc_html_e( 'Security headers', 'qa3-site-security' ); ?></h2>
			<div class="qa3-card-columns">
				<div id="qa3-header-audit">
					<p id="qa3-header-audit-scope"><?php esc_html_e( 'Qsec grades the public home page from A+ to F using one anonymous HEAD response. Other pages and GET responses may send different headers.', 'qa3-site-security' ); ?></p>
					<button type="button" class="button button-primary" aria-describedby="qa3-header-audit-scope" data-audit-target="<?php echo esc_url( $home ); ?>" hidden><?php esc_html_e( 'Check home page headers', 'qa3-site-security' ); ?></button>
					<noscript><p><?php esc_html_e( 'Enable JavaScript to check the home page headers.', 'qa3-site-security' ); ?></p></noscript>
					<p class="qa3-header-audit-status" role="status" aria-atomic="true"
						data-loading="<?php esc_attr_e( 'Reading response headers…', 'qa3-site-security' ); ?>"
						data-origin="<?php esc_attr_e( 'The home page must share the admin page’s protocol, host, and port.', 'qa3-site-security' ); ?>"
						data-redirect="<?php esc_attr_e( 'The home page redirected. The check needs a direct response from the configured home address.', 'qa3-site-security' ); ?>"
						data-response="<?php esc_attr_e( 'The home page did not return a successful HTML response to the header check.', 'qa3-site-security' ); ?>"
						data-error="<?php esc_attr_e( 'Qsec could not read the home page headers. Try again in a moment.', 'qa3-site-security' ); ?>"
						<?php /* translators: %s: The letter grade for the security header check. */ ?>
						data-complete="<?php esc_attr_e( 'Header check complete. Grade %s.', 'qa3-site-security' ); ?>"></p>
					<div class="qa3-header-audit-result" data-audit-result hidden
						data-pass="<?php esc_attr_e( 'Pass', 'qa3-site-security' ); ?>"
						data-review="<?php esc_attr_e( 'Review', 'qa3-site-security' ); ?>"
						data-missing="<?php esc_attr_e( 'Missing', 'qa3-site-security' ); ?>"
						data-report-only="<?php esc_attr_e( 'Report only', 'qa3-site-security' ); ?>"
						data-na="<?php esc_attr_e( 'Not applicable', 'qa3-site-security' ); ?>">
						<div class="qa3-header-audit-summary">
							<strong class="qa3-header-audit-score" data-audit-score dir="ltr"></strong>
							<div>
								<h3><?php esc_html_e( 'Local header grade', 'qa3-site-security' ); ?></h3>
								<p <?php /* translators: 1: Number of checks that passed. 2: Number of applicable checks. */ ?> data-audit-count="<?php esc_attr_e( '%1$d of %2$d checks passed', 'qa3-site-security' ); ?>"></p>
							</div>
							<bdi class="qa3-header-audit-http" data-audit-http dir="ltr"></bdi>
						</div>
						<ul class="qa3-header-audit-checks" role="list">
						<?php foreach ( $checks as $id => list( $name, $help ) ) : ?>
								<li>
									<details>
										<summary>
											<span class="qa3-header-audit-row">
												<strong><bdi><?php echo esc_html( $name ); ?></bdi></strong>
												<span class="qa3-chip qa3-header-audit-badge" data-audit-check="<?php echo esc_attr( $id ); ?>"></span>
											</span>
										</summary>
										<p class="qa3-header-audit-help"><?php echo esc_html( $help ); ?></p>
									</details>
								</li>
							<?php endforeach; ?>
						</ul>
						<details class="qa3-header-audit-scale">
							<summary><?php esc_html_e( 'How Qsec grades headers', 'qa3-site-security' ); ?></summary>
							<p><?php esc_html_e( 'Each applicable check carries equal weight. A+ requires every check to pass on HTTPS. A, B, C and D start at 85%, 70%, 55% and 40%. E means at least one check passed and F means none passed.', 'qa3-site-security' ); ?></p>
							<p><?php esc_html_e( 'HSTS applies to HTTPS. Loopback HTTP also excludes the HTTPS check. The grade covers the checks above for this single response.', 'qa3-site-security' ); ?></p>
						</details>
					</div>
					<?php if ( ! in_recovery() ) : ?>
						<details class="qa3-header-audit-preview">
							<summary><?php esc_html_e( 'Content Security Policy preview', 'qa3-site-security' ); ?></summary>
							<p><?php esc_html_e( 'Choose Qsec CSP preview in the front-end admin bar on other pages. The preview reports violations without blocking resources.', 'qa3-site-security' ); ?></p>
							<a class="button" href="<?php echo esc_url( Preview::url( $home ) ); ?>"><?php esc_html_e( 'Preview on the home page', 'qa3-site-security' ); ?></a>
						</details>
					<?php endif; ?>
				</div>
				<?php if ( ! in_recovery() ) : ?>
					<?php self::policy(); ?>
				<?php endif; ?>
			</div>
		</section>
		<?php
	}

	private static function policy(): void {
		$values = Response_Headers::settings();
		$labels = array(
			'nosniff' => array(
				__( 'Respect the declared document type', 'qa3-site-security' ),
				__( 'Helps prevent browsers from guessing a different type for the HTML page.', 'qa3-site-security' ),
			),
			'referrer' => array(
				__( 'Limit cross-site referrer details', 'qa3-site-security' ),
				__( 'Shares the origin with other HTTPS sites and preserves the normal referrer within your site.', 'qa3-site-security' ),
			),
			'framing' => array(
				__( 'Restrict who can embed your pages', 'qa3-site-security' ),
				__( 'Enable only if other sites do not need to embed your pages in an iframe. Same-origin embeds still work.', 'qa3-site-security' ),
			),
		);
		?>
		<form class="qa3-header-policy" method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>" aria-labelledby="qa3-header-policy-title">
			<?php settings_fields( Response_Headers::SETTINGS_GROUP ); ?>
			<h3 id="qa3-header-policy-title"><?php esc_html_e( 'Apply security headers', 'qa3-site-security' ); ?></h3>
			<p><?php esc_html_e( 'Choose which headers Qsec may add to public HTML pages served by WordPress. Headers already set by WordPress or another plugin are preserved.', 'qa3-site-security' ); ?></p>
			<div class="qa3-header-policy-options" role="group" aria-labelledby="qa3-header-policy-title">
				<?php foreach ( Response_Headers::POLICIES as $key => list( $name, $value ) ) : ?>
					<div class="qa3-header-policy-option">
						<label>
							<input type="checkbox" name="<?php echo esc_attr( Response_Headers::OPTION . '[' . $key . ']' ); ?>" value="1" <?php checked( $values[ $key ] ); ?> aria-describedby="<?php echo esc_attr( 'qa3-header-policy-' . $key ); ?>">
							<span>
								<?php echo esc_html( $labels[ $key ][0] ); ?>
								<code dir="ltr"><?php echo esc_html( $name . ': ' . $value ); ?></code>
							</span>
						</label>
						<p id="<?php echo esc_attr( 'qa3-header-policy-' . $key ); ?>"><?php echo esc_html( $labels[ $key ][1] ); ?></p>
					</div>
				<?php endforeach; ?>
			</div>
			<p class="qa3-note"><?php esc_html_e( 'Check the public response before and after saving. Cached pages and headers added by your host or CDN may differ. Clear affected caches to see changes after enabling or disabling a header.', 'qa3-site-security' ); ?></p>
			<?php submit_button( __( 'Save header settings', 'qa3-site-security' ), 'primary', 'qsec_save_headers', false ); ?>
		</form>
		<?php
	}
}
