<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Login {
	private const THEMES = array( 'wordpress', 'classic', 'light', 'dark', 'system' );
	private const PREVIEW_THEMES = array( 'light', 'dark' );
	private const BRANDING_ACTIONS = array( 'login', 'register', 'lostpassword', 'retrievepassword', 'rp', 'resetpass' );
	private const LOGO_TYPES = array( 'image/png', 'image/jpeg', 'image/webp', 'image/avif' );

	public static function register( string $plugin_file ): void {
		if ( in_recovery() ) {
			return;
		}
		add_action( 'login_init', array( self::class, 'persian_fallback' ) );
		add_action(
			'login_enqueue_scripts',
			static function () use ( $plugin_file ): void {
				$options = self::settings();
				$theme   = self::preview_theme() ?? self::theme( $options );
				$title   = is_string( $options['title'] ?? null ) ? $options['title'] : '';
				$action  = $GLOBALS['action'] ?? 'login';
				if ( 'wordpress' === $theme || ( 'classic' === $theme && '' === $title ) || self::interim() || 'confirm_admin_email' === $action ) {
					return;
				}
				wp_enqueue_style( 'qa3-login', plugins_url( 'assets/login.css', $plugin_file ), array( 'login' ), VERSION );
				add_filter(
					'login_body_class',
					static function ( array $classes ) use ( $theme ): array {
						$classes[] = 'qa3-branded';
						$classes[] = 'qsec-login--' . $theme;
						if ( 'classic' !== $theme ) {
							$classes[] = 'qsec-login--preset';
						}
						return $classes;
					}
				);
				$color = self::color( $options['color'] ?? '' );
				if ( 'classic' === $theme ) {
					add_filter( 'login_message', static fn ( mixed $message ): mixed => self::message( $message, $title, $color ) );
					return;
				}
				require_once __DIR__ . '/class-typography.php';
				Typography::login( $plugin_file );
				wp_enqueue_script( 'qsec-glassify', plugins_url( 'assets/vendor/glassify.js', $plugin_file ), array(), '2.1.2603', array( 'strategy' => 'defer', 'in_footer' => true ) );
				wp_enqueue_script( 'qsec-login-motion', plugins_url( 'assets/login-motion.js', $plugin_file ), array(), VERSION, array( 'strategy' => 'defer', 'in_footer' => true ) );

				add_filter( 'login_display_language_dropdown', '__return_false' );
				add_filter( 'login_message', static fn ( mixed $message ): string => self::masthead( $theme, $action, $title, $options ) . ( is_string( $message ) ? $message : '' ) );
				add_action( 'login_header', array( self::class, 'frame_start' ) );
				add_action( 'login_footer', static function () use ( $options ): void {
					if ( true === ( $options['public_credit'] ?? false ) ) {
						self::credit();
					}
					echo '</main>';
				}, 11 );
			}
		);
	}

	private static function interim(): bool {
		// Core uses these flags solely for the login popup, which must keep its original navigation.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing -- Presentation only.
		return isset( $_REQUEST['interim-login'] ) || isset( $_REQUEST['customize-login'] );
	}

	public static function persian_fallback(): void {
		$theme = self::preview_theme() ?? self::theme( self::settings() );
		if ( self::interim() || ! in_array( $theme, array( 'dark', 'light', 'system' ), true ) || ! Locale::persian() || in_array( 'fa_IR', get_available_languages(), true ) ) {
			return;
		}
		// Core's login templates still render the form when its Persian pack is absent.
		add_filter( 'language_attributes', static function ( string $attributes ): string {
			$remaining = preg_replace( '/(?:^|\s)(?:dir|lang|xml:lang)="[^"]*"/', '', $attributes );
			return trim( $remaining . ' lang="fa-IR" dir="rtl"' );
		} );
		add_filter( 'login_body_class', static fn ( array $classes ): array => array_unique( array_merge( $classes, array( 'rtl' ) ) ) );
		add_filter( 'gettext_default', static function ( string $translation, string $source ): string {
			if ( $source !== $translation ) {
				return $translation;
			}
			return match ( $source ) {
				'Username or Email Address' => __( 'Username or Email Address', 'qa3-site-security' ),
				'Username' => __( 'Username', 'qa3-site-security' ),
				'Email' => __( 'Email', 'qa3-site-security' ),
				'Password' => __( 'Password', 'qa3-site-security' ),
				'Show password' => __( 'Show password', 'qa3-site-security' ),
				'Hide password' => __( 'Hide password', 'qa3-site-security' ),
				'Remember Me' => __( 'Remember Me', 'qa3-site-security' ),
				'Log In' => __( 'Sign in', 'qa3-site-security' ),
				'Register' => __( 'Sign up', 'qa3-site-security' ),
				'Get New Password' => __( 'Get New Password', 'qa3-site-security' ),
				'New password' => __( 'New password', 'qa3-site-security' ),
				'Generate Password' => __( 'Generate Password', 'qa3-site-security' ),
				'Save Password' => __( 'Save Password', 'qa3-site-security' ),
				default => $translation,
			};
		}, 10, 2 );
	}

	public static function theme( array $options ): string {
		if ( ! array_key_exists( 'theme', $options ) ) {
			return is_string( $options['title'] ?? null ) && '' !== $options['title'] ? 'classic' : 'wordpress';
		}
		return in_array( $options['theme'], self::THEMES, true ) ? $options['theme'] : 'wordpress';
	}

	public static function preview_url( string $theme ): string {
		return add_query_arg( array( 'qsec_login_preview' => $theme, '_qsec_preview_token' => wp_create_nonce( 'qsec_login_preview_' . $theme ) ), wp_login_url() );
	}

	private static function preview_theme(): ?string {
		if ( ! is_string( $_GET['qsec_login_preview'] ?? null ) || ! is_string( $_GET['_qsec_preview_token'] ?? null ) ||
			'GET' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) || ! current_user_can( 'manage_options' ) ) {
			return null;
		}
		$theme = sanitize_text_field( wp_unslash( $_GET['qsec_login_preview'] ) );
		$nonce = sanitize_text_field( wp_unslash( $_GET['_qsec_preview_token'] ) );
		return in_array( $theme, self::PREVIEW_THEMES, true ) && wp_verify_nonce( $nonce, 'qsec_login_preview_' . $theme ) ? $theme : null;
	}

	public static function color( mixed $value ): string {
		return is_string( $value ) && preg_match( '/^#[0-9a-f]{6}$/iD', $value ) ? strtolower( $value ) : '';
	}

	public static function sanitize( mixed $raw ): array {
		$raw   = is_array( $raw ) ? $raw : array();
		$title = isset( $raw['title'] ) && is_string( $raw['title'] ) ? sanitize_text_field( $raw['title'] ) : '';
		return array(
			'title'         => wp_html_excerpt( $title, 120 ),
			'color'         => self::color( $raw['color'] ?? '' ),
			'theme'         => self::theme( $raw ),
			'logo_id'       => self::logo_id( $raw['logo_id'] ?? 0 ),
			'public_credit' => in_array( $raw['public_credit'] ?? false, array( true, '1' ), true ),
		);
	}

	private static function logo_id( mixed $value ): int {
		if ( ( ! is_int( $value ) && ! is_string( $value ) ) || ! ctype_digit( (string) $value ) ) {
			return 0;
		}
		$id = (int) $value;
		return $id > 0 && 'attachment' === get_post_type( $id ) && in_array( get_post_mime_type( $id ), self::LOGO_TYPES, true ) ? $id : 0;
	}

	public static function logo_url( array $options ): string {
		$id  = self::logo_id( $options['logo_id'] ?? 0 );
		$url = $id ? wp_get_attachment_image_url( $id, 'medium' ) : false;
		if ( ! $url ) {
			return '';
		}
		$parts = wp_parse_url( $url );
		$login = wp_parse_url( wp_login_url() );
		if ( empty( $parts['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || strtolower( $parts['host'] ) !== strtolower( $login['host'] ?? '' ) || ! in_array( $parts['scheme'] ?? '', array( 'https', 'http' ), true ) ) {
			return '';
		}
		$scheme = $login['scheme'] ?? 'https';
		$standard_port = 'https' === $scheme ? 443 : 80;
		return ( $parts['port'] ?? $standard_port ) === ( $login['port'] ?? $standard_port ) ? set_url_scheme( $url, $scheme ) : '';
	}

	public static function default_logo( bool $on_dark = false ): string {
		return admin_url( 'images/wordpress-logo' . ( $on_dark ? '-white' : '' ) . '.svg' );
	}

	public static function settings(): array {
		$raw = get_option( OPTION, array() );
		return is_array( $raw ) ? $raw : array();
	}

	private static function message( mixed $message, string $title, string $color ): mixed {
		if ( ! is_string( $message ) ) {
			return $message;
		}
		$style = '' === $color ? '' : ' style="' . esc_attr( 'border-color:' . $color ) . '"';
		return '<p class="message qa3-login-brand"' . $style . '><strong>' . esc_html( $title ) . '</strong></p>' . $message;
	}

	private static function masthead( string $theme, string $action, string $title, array $options ): string {
		$custom = self::logo_url( $options );
		$mark   = $custom ?: self::default_logo( 'dark' === $theme );
		$alt    = $custom ? trim( (string) get_post_meta( self::logo_id( $options['logo_id'] ), '_wp_attachment_image_alt', true ) ) : '';
		$heading = match ( $action ) {
			'login' => self::login_title( $title ),
			'register' => __( 'Create an account', 'qa3-site-security' ),
			'lostpassword', 'retrievepassword' => __( 'Recover your password', 'qa3-site-security' ),
			'rp', 'resetpass' => __( 'Set a new password', 'qa3-site-security' ),
			default => '',
		};
		ob_start();
		?>
		<header class="qsec-login-masthead">
			<div class="qsec-login-topline">
				<a class="qsec-login-brand-link" href="<?php echo esc_url( home_url( '/' ) ); ?>" aria-label="<?php esc_attr_e( 'Back to site', 'qa3-site-security' ); ?>">
					<picture<?php echo $custom ? '' : ' class="qsec-login-default-brand"'; ?>>
						<?php if ( ! $custom && 'system' === $theme ) : ?>
							<source media="(prefers-color-scheme: dark)" srcset="<?php echo esc_url( self::default_logo( true ) ); ?>">
						<?php endif; ?>
						<img class="qsec-login-mark<?php echo $custom ? ' qsec-login-mark--custom' : ''; ?>" src="<?php echo esc_url( $mark ); ?>" alt="<?php echo esc_attr( $alt ?: ( $custom ? get_bloginfo( 'name' ) : '' ) ); ?>">
					</picture>
					<?php if ( ! $custom ) : ?>
						<span class="qsec-login-default-brand-text" lang="en" dir="ltr">WordPress</span>
					<?php endif; ?>
				</a>
				<?php if ( in_array( $action, self::BRANDING_ACTIONS, true ) ) : ?>
					<?php self::languages( $action ); ?>
				<?php endif; ?>
			</div>
			<?php if ( '' !== $heading ) : ?>
				<h2 class="qsec-login-title"><?php echo esc_html( $heading ); ?></h2>
			<?php endif; ?>
			<?php if ( in_array( $action, array( 'login', 'register', 'lostpassword', 'retrievepassword' ), true ) ) : ?>
				<?php self::tabs( $action ); ?>
			<?php endif; ?>
		</header>
		<?php
		return (string) ob_get_clean();
	}

	private static function login_title( string $title ): string {
		// Older local installations may have stored the Persian Qsec wordmark as the title.
		if ( Locale::english() && in_array( strtolower( $title ), array( 'qsec', 'کیوسک', 'کیوسِک' ), true ) ) {
			return 'QSEC';
		}
		return $title ?: __( 'Welcome back', 'qa3-site-security' );
	}

	private static function redirect_to(): string {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing -- This read-only form preserves the native login destination after local URL validation.
		$redirect = isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] )
			? wp_sanitize_redirect( wp_unslash( $_REQUEST['redirect_to'] ) )
			: '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing
		return wp_validate_redirect( $redirect, '' );
	}

	private static function languages( string $action ): void {
		$locale = str_replace( '_', '-', determine_locale() );
		$url    = wp_login_url( self::redirect_to() );
		$theme  = self::preview_theme();
		if ( 'login' !== $action ) {
			$url = add_query_arg( 'action', $action, $url );
		} elseif ( null !== $theme ) {
			$url = self::preview_url( $theme );
		}
		?>
		<nav class="qsec-login-languages" aria-label="<?php esc_attr_e( 'Login language', 'qa3-site-security' ); ?>">
			<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a16 16 0 0 1 0 18 16 16 0 0 1 0-18Z"/></svg>
			<a href="<?php echo esc_url( add_query_arg( 'wp_lang', 'en_US', $url ) ); ?>" lang="en" hreflang="en-US" aria-label="English"<?php echo str_starts_with( $locale, 'en-' ) ? ' aria-current="true"' : ''; ?>>EN</a>
			<a href="<?php echo esc_url( add_query_arg( 'wp_lang', 'fa_IR', $url ) ); ?>" lang="fa" hreflang="fa-IR" aria-label="فارسی"<?php echo Locale::persian() ? ' aria-current="true"' : ''; ?>>فا</a>
		</nav>
		<?php
	}

	private static function tabs( string $action ): void {
		$redirect = self::redirect_to();
		$locale   = determine_locale();
		$tabs     = array( 'login' => array( __( 'Sign in', 'qa3-site-security' ), wp_login_url( $redirect ) ) );
		$open     = is_multisite() ? in_array( get_site_option( 'registration' ), array( 'all', 'user' ), true ) : get_option( 'users_can_register' );
		if ( $open ) {
			$tabs['register'] = array( __( 'Sign up', 'qa3-site-security' ), wp_registration_url() );
		}
		$tabs['lostpassword'] = array( __( 'Forgot?', 'qa3-site-security' ), wp_lostpassword_url( $redirect ) );
		?>
		<nav class="qsec-login-tabs" aria-label="<?php esc_attr_e( 'Account access', 'qa3-site-security' ); ?>">
			<?php foreach ( $tabs as $key => list( $label, $url ) ) : ?>
				<a href="<?php echo esc_url( add_query_arg( 'wp_lang', $locale, $url ) ); ?>"<?php if ( 'lostpassword' === $key ) : ?> aria-label="<?php esc_attr_e( 'Forgot password?', 'qa3-site-security' ); ?>"<?php endif; ?><?php echo $key === $action || ( 'lostpassword' === $key && 'retrievepassword' === $action ) ? ' aria-current="page"' : ''; ?>><?php echo esc_html( $label ); ?></a>
			<?php endforeach; ?>
		</nav>
		<?php
	}

	public static function frame_start(): void {
		echo '<div class="qsec-login-art" aria-hidden="true"><div class="qsec-login-ambient"></div></div>';
		echo '<qsec-glassi-fy hidden blur="16" scale="5" aria-hidden="true"></qsec-glassi-fy><main class="qsec-login-frame qsec-glassify-surface">';
	}

	private static function credit(): void {
		$persian = Locale::persian();
		?>
		<p class="qsec-login-credit" lang="<?php echo $persian ? 'fa' : 'en'; ?>" dir="<?php echo $persian ? 'rtl' : 'ltr'; ?>"><a href="https://qsec.qa3.me" rel="noreferrer"><span>©</span> <span><?php esc_html_e( 'Secured by QA3', 'qa3-site-security' ); ?></span></a></p>
		<?php
	}
}
