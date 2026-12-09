<?php
namespace Qsec\Security;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Login_Route {
	public const OPTION = 'qsec_login_path';
	private const SAVE = 'qsec_login_route';
	private const ACTIVATE = 'qsec_login_route_activate';
	private const QUERY = 'qsec_login';
	private const VERIFY = 'qsec_verify_login';
	private const RESERVED = array( 'index', 'admin', 'dashboard', 'feed', 'trackback', 'embed', 'wp-admin', 'wp-content', 'wp-includes', 'wp-json', 'wp-sitemap' );

	public static function register(): void {
		if ( is_multisite() ) {
			return;
		}
		add_action( 'admin_post_' . self::SAVE, array( self::class, 'save' ) );
		add_action( 'admin_post_' . self::ACTIVATE, array( self::class, 'activate' ) );

		$state = self::state();
		if ( self::paused() || ( '' === $state['active'] && '' === $state['pending'] ) ) {
			return;
		}

		$path = self::request_path();
		$native = self::native_url();
		$native_path = (string) wp_parse_url( $native, PHP_URL_PATH );
		$is_native = 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) || $path === $native_path;
		$strict = self::verified( $state );
		$slug = $state['active'];
		$pretty = self::pretty_permalinks();

		if ( $is_native ) {
			if ( $strict ) {
				self::filter_login_urls( $native, $slug, $pretty, true );
				add_action( 'wp_loaded', static function () use ( $path, $native_path ): void {
					if ( $path !== $native_path || ! self::allows_native_reset() ) {
						nocache_headers();
						wp_die( esc_html__( 'Not Found', 'qa3-site-security' ), '', array( 'response' => 404 ) );
					}
				}, 0 );
			}
			return;
		}

		if ( '' !== $slug ) {
			self::filter_login_urls( $native, $slug, $pretty );
		}
		// An explicit REST request takes precedence even when its path looks like the login address.
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Presence only determines whether to leave the request to Core's REST handler.
		if ( isset( $_GET['rest_route'] ) ) {
			return;
		}
		$base_path = substr( $native_path, 0, -strlen( 'wp-login.php' ) );
		$marker = self::request_marker();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- preview() verifies the nonce before rendering the proposed route.
		if ( self::matches_request( $path, $marker, $state['pending'], $base_path, $pretty ) && isset( $_GET[ self::VERIFY ] ) ) {
			add_action( 'wp_loaded', static function () use ( $state, $native, $pretty ) {
				self::preview( $state, $native, $pretty );
			}, PHP_INT_MAX - 1 );
		}
		if ( self::matches_request( $path, $marker, $slug, $base_path, $pretty ) ) {
			self::mark_as_login( $path );
			add_action( 'wp_loaded', array( self::class, 'dispatch' ), PHP_INT_MAX );
			return;
		}

		// Prevent Core's 404 login shortcuts from revealing the current address. Leave its admin shortcuts intact.
		if ( $strict && in_array( untrailingslashit( $path ), array( home_url( 'login', 'relative' ), home_url( 'login.php', 'relative' ), home_url( 'wp-login.php', 'relative' ), site_url( 'login', 'relative' ) ), true ) ) {
			remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
		}
	}

	private static function mark_as_login( string $path ): void {
		// WordPress selects the login locale before init, then handles the normal login actions after bootstrap.
		$GLOBALS['pagenow'] = 'wp-login.php';
		$_SERVER['SCRIPT_NAME'] = $path;
	}

	private static function filter_login_urls( string $native, string $slug, bool $pretty, bool $native_reset = false, int $priority = 10 ): void {
		add_filter( 'site_url', static function ( string $url, mixed $path ) use ( $slug, $pretty, $native_reset ): string {
			if ( ! is_string( $path ) || ! preg_match( '~\A/?wp-login\.php(?=[?#]|\z)~', $path ) ||
				( $native_reset && 'wp-login.php?action=resetpass' === $path ) ) {
				return $url;
			}
			return self::rewrite_url( $url, $slug, $pretty );
		}, $priority, 2 );
		add_filter( 'recovery_mode_begin_url', static function ( string $url, string $token, string $key ) use ( $native ): string {
			return add_query_arg( array( 'action' => 'enter_recovery_mode', 'rm_token' => $token, 'rm_key' => $key ), $native );
		}, 10, 3 );
		if ( $native_reset ) {
			return;
		}
		add_filter( 'wp_redirect', static function ( mixed $target ) use ( $native, $slug, $pretty ): mixed {
			// Core builds these two confirmation redirects with a relative wp-login.php location.
			if ( is_string( $target ) && preg_match( '~\A(?:/(?:[^?]*/)?)?wp-login\.php\?checkemail=(confirm|registered)\z~', $target, $match ) ) {
				return self::rewrite_url( $native . '?checkemail=' . $match[1], $slug, $pretty );
			}
			return $target;
		}, $priority );
	}

	public static function dispatch(): never {
		// wp-login.php normally executes at file scope. Its helpers and Qsec read these shared variables.
		global $action, $error, $interim_login, $login_link_separator, $user_login;
		require_once ABSPATH . 'wp-login.php';
		exit;
	}

	public static function parse_slug( mixed $candidate ): ?string {
		if ( ! is_string( $candidate ) ) {
			return null;
		}
		$slug = strtolower( trim( $candidate ) );
		if ( '' === $slug ) {
			return '';
		}
		return strlen( $slug ) <= 64 && preg_match( '/\A[a-z0-9]+(?:-[a-z0-9]+)*\z/', $slug ) && ! in_array( $slug, self::RESERVED, true ) ? $slug : null;
	}

	public static function rewrite_url( string $url, string $slug, bool $pretty ): string {
		$path = wp_parse_url( $url, PHP_URL_PATH );
		if ( ! is_string( $path ) || ! str_ends_with( $path, '/wp-login.php' ) ) {
			return $url;
		}
		// The recovery links already delivered by email must work after the login slug changes or is disabled.
		$query = wp_parse_url( $url, PHP_URL_QUERY );
		if ( is_string( $query ) && preg_match( '/(?:\A|&)action=(?:rp|enter_recovery_mode)(?=&|\z)/', $query ) ) {
			return $url;
		}
		// Keep the origin, subdirectory, original query encoding and fragment supplied by WordPress.
		list( $entry, $suffix ) = preg_split( '/(?=[?#])/', $url, 2 ) + array( 1 => '' );
		$base = substr( $entry, 0, -strlen( 'wp-login.php' ) );
		if ( $pretty ) {
			return $base . $slug . '/' . $suffix;
		}
		return $base . 'index.php?' . self::QUERY . '=' . $slug . ( str_starts_with( $suffix, '?' ) ? '&' . substr( $suffix, 1 ) : $suffix );
	}

	public static function matches_request( string $path, mixed $marker, string $slug, string $base_path, bool $pretty ): bool {
		if ( '' === $slug ) {
			return false;
		}
		$prefix = rtrim( $base_path, '/' ) . '/';
		if ( $pretty ) {
			return $path === $prefix . $slug || $path === $prefix . $slug . '/';
		}
		return $path === $prefix . 'index.php' && $marker === $slug;
	}

	private static function allows_native_reset(): bool {
		// Core gives checkemail precedence over password reset and may otherwise render the login form.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Core validates the password-reset key in place of a nonce.
		if ( isset( $_GET['checkemail'] ) || ! in_array( $_REQUEST['action'] ?? '', array( 'rp', 'resetpass' ), true ) ) {
			return false;
		}
		if ( isset( $_GET['key'] ) || isset( $_GET['login'] ) ) {
			if ( 'GET' !== self::request_method() || ! is_string( $_GET['key'] ?? null ) || ! is_string( $_GET['login'] ?? null ) ) {
				return false;
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- valid_reset_key() validates the key and sanitizes the username before calling Core.
			return self::valid_reset_key( wp_unslash( $_GET['key'] ), wp_unslash( $_GET['login'] ) );
		}
		if ( ! is_string( $_COOKIE[ 'wp-resetpass-' . COOKIEHASH ] ?? null ) ) {
			return false;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Split the structured cookie before validating the two fields independently.
		$cookie = wp_unslash( $_COOKIE[ 'wp-resetpass-' . COOKIEHASH ] );
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		list( $login, $key ) = explode( ':', $cookie, 2 ) + array( 1 => '' );
		return self::valid_reset_key( $key, $login );
	}

	private static function valid_reset_key( string $key, string $login ): bool {
		if ( ! ctype_alnum( $key ) ) {
			return false;
		}
		$sanitized_login = sanitize_user( $login );
		// Reject changes rather than allowing the original request to reach Core under a different username.
		return '' !== $sanitized_login && $sanitized_login === $login && ! is_wp_error( check_password_reset_key( $key, $sanitized_login ) );
	}

	public static function save(): never {
		self::require_admin_post();
		check_admin_referer( self::SAVE );
		$state = self::state();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- parse_slug() validates the unslashed slug.
		$slug = self::parse_slug( isset( $_POST[ self::OPTION ] ) && is_string( $_POST[ self::OPTION ] ) ? wp_unslash( $_POST[ self::OPTION ] ) : null );
		if ( null === $slug ) {
			self::finish( 'invalid' );
		}
		if ( '' === $slug ) {
			self::save_state( '' );
		}
		if ( self::path_is_used( $slug ) ) {
			self::finish( 'conflict' );
		}
		$state['pending'] = $slug;
		$state['challenge'] = wp_generate_uuid4();
		self::save_state( $state );
	}

	public static function activate(): never {
		self::require_admin_post();
		$state = self::state();
		check_admin_referer( self::challenge( self::ACTIVATE, $state ) );
		if ( '' === $state['pending'] || self::paused() ) {
			self::finish( 'unverified' );
		}
		if ( self::path_is_used( $state['pending'] ) ) {
			self::finish( 'conflict' );
		}
		self::save_state( array( 'active' => $state['pending'], 'verified' => self::configuration(), 'pending' => '', 'challenge' => '' ) );
	}

	private static function require_admin_post(): void {
		if ( 'POST' !== self::request_method() || ! current_user_can( 'manage_options' ) ) {
			// phpcs:ignore WordPress.WP.I18n.MissingArgDomain -- Use the WordPress core translation for this standard permissions error.
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.' ), '', array( 'response' => 403 ) );
		}
	}

	private static function save_state( string|array $state ): never {
		$before = get_option( self::OPTION, '' );
		if ( $before !== $state && ! update_option( self::OPTION, $state ) ) {
			self::finish( 'failed' );
		}
		self::finish();
	}

	private static function finish( string $failure = '' ): never {
		$url = admin_url( 'options-general.php?page=qa3-wp-security' );
		wp_safe_redirect( '' === $failure ? $url : add_query_arg( 'qsec_login_notice', $failure, $url ), 303 );
		exit;
	}

	private static function challenge( string $action, array $state ): string {
		return $action . '|' . $state['pending'] . '|' . $state['challenge'] . '|' . self::configuration();
	}

	private static function preview( array $state, string $native, bool $pretty ): void {
		if ( 'GET' !== self::request_method() || ! current_user_can( 'manage_options' ) ||
			! wp_verify_nonce( self::query_text( self::VERIFY ), self::challenge( self::VERIFY, $state ) ) ) {
			return;
		}
		$slug = $state['pending'];
		if ( self::path_is_used( $slug ) ) {
			self::finish( 'conflict' );
		}

		self::mark_as_login( self::request_path() );
		self::filter_login_urls( $native, $slug, $pretty, false, 9 );
		add_filter( 'login_message', static function ( string $message ) use ( $state ): string {
			ob_start();
			?>
			<form id="qsec-login-route-confirm" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::ACTIVATE ); ?>">
				<?php wp_nonce_field( self::challenge( self::ACTIVATE, $state ), '_wpnonce', false ); ?>
				<p><?php esc_html_e( 'This address opened successfully. Activate it to retire the original WordPress login address and any previous custom login address.', 'qa3-site-security' ); ?></p>
				<button type="submit" class="button button-primary"><?php esc_html_e( 'Activate verified login address', 'qa3-site-security' ); ?></button>
			</form>
			<?php
			return $message . ob_get_clean();
		} );
		self::dispatch();
	}

	private static function query_text( string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Callers use a fixed notice or verify the nonce supplied in this query field.
		return isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ? sanitize_text_field( wp_unslash( $_GET[ $key ] ) ) : '';
	}

	public static function panel(): void {
		if ( is_multisite() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$state = self::state();
		$slug = $state['active'];
		$pending = $state['pending'];
		$native = self::native_url();
		$pretty = self::pretty_permalinks();
		$paused = self::paused();
		$preferred = '' === $slug || $paused ? $native : self::rewrite_url( $native, $slug, $pretty );
		$notice = match ( self::query_text( 'qsec_login_notice' ) ) {
			'invalid' => __( 'Enter a single login slug of up to 64 letters and numbers, with optional hyphens.', 'qa3-site-security' ),
			'conflict' => __( 'This address is already used on the site. Choose a different login slug.', 'qa3-site-security' ),
			'unverified' => __( 'Verify the proposed login address before activating it.', 'qa3-site-security' ),
			'failed' => __( 'Could not save the login address. Try again.', 'qa3-site-security' ),
			default => '',
		};
		?>
		<section class="qa3-panel" aria-labelledby="qsec-login-route-heading">
			<h2 id="qsec-login-route-heading"><?php esc_html_e( 'Login address', 'qa3-site-security' ); ?></h2>
			<p><?php esc_html_e( 'Save a proposed login slug, then verify the address in your browser before activating it.', 'qa3-site-security' ); ?></p>
			<?php if ( '' !== $notice ) : ?>
				<p class="notice notice-error inline"><?php echo esc_html( $notice ); ?></p>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr( self::SAVE ); ?>">
				<?php wp_nonce_field( self::SAVE ); ?>
				<p><label for="qsec-login-path"><?php esc_html_e( 'Login slug', 'qa3-site-security' ); ?></label></p>
				<input id="qsec-login-path" name="<?php echo esc_attr( self::OPTION ); ?>" type="text" dir="ltr" class="regular-text" maxlength="64" pattern="[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*" value="<?php echo esc_attr( '' === $pending ? $slug : $pending ); ?>" placeholder="member-entry" aria-describedby="qsec-login-path-help">
				<p id="qsec-login-path-help" class="description"><?php esc_html_e( 'Leave this field blank to use the original WordPress login address.', 'qa3-site-security' ); ?></p>
				<?php if ( ! $pretty ) : ?>
					<p class="description"><?php esc_html_e( 'This permalink configuration uses the login slug in a query parameter.', 'qa3-site-security' ); ?></p>
				<?php endif; ?>
				<?php submit_button( __( 'Save login address', 'qa3-site-security' ), 'secondary', 'submit', false ); ?>
			</form>
			<p><a href="<?php echo esc_url( $preferred ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open current login address', 'qa3-site-security' ); ?></a></p>
			<?php if ( '' !== $pending && ! $paused ) : ?>
				<?php $preview = add_query_arg( self::VERIFY, wp_create_nonce( self::challenge( self::VERIFY, $state ) ), self::rewrite_url( $native, $pending, $pretty ) ); ?>
				<p><a href="<?php echo esc_url( $preview ); ?>"><?php esc_html_e( 'Verify proposed login address', 'qa3-site-security' ); ?></a></p>
			<?php endif; ?>
			<?php if ( $preferred !== $native && ! self::verified( $state ) ) : ?>
				<p><?php esc_html_e( 'The original WordPress login address stays available until you verify and activate a custom address.', 'qa3-site-security' ); ?></p>
				<p><a href="<?php echo esc_url( $native ); ?>" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Open original WordPress login', 'qa3-site-security' ); ?></a></p>
			<?php endif; ?>
		</section>
		<?php
	}

	private static function state(): array {
		$saved = get_option( self::OPTION, '' );
		if ( ! is_array( $saved ) ) {
			// Existing scalar slugs remain live with the native fallback until verified.
			return array( 'active' => self::parse_slug( $saved ) ?? '', 'verified' => '', 'pending' => '', 'challenge' => '' );
		}
		return array(
			'active'    => self::parse_slug( $saved['active'] ?? '' ) ?? '',
			'verified'  => is_string( $saved['verified'] ?? null ) ? $saved['verified'] : '',
			'pending'   => self::parse_slug( $saved['pending'] ?? '' ) ?? '',
			'challenge' => is_string( $saved['challenge'] ?? null ) ? $saved['challenge'] : '',
		);
	}

	private static function verified( array $state ): bool {
		return '' !== $state['active'] && '' !== $state['verified'] && hash_equals( $state['verified'], self::configuration() );
	}

	private static function configuration(): string {
		return hash( 'sha256', serialize( array( get_option( 'siteurl' ), get_option( 'home' ), get_option( 'permalink_structure' ) ) ) );
	}

	private static function paused(): bool {
		return in_recovery() || wp_is_recovery_mode() || ( defined( 'RELOCATE' ) && RELOCATE );
	}

	private static function path_is_used( string $slug ): bool {
		if ( ! self::pretty_permalinks() ) {
			return false;
		}
		$url = site_url( $slug . '/' );
		$destination = untrailingslashit( $url );
		if ( file_exists( ABSPATH . $slug ) || url_to_postid( $url ) > 0 || untrailingslashit( rest_url() ) === $destination ) {
			return true;
		}
		foreach ( get_post_types( array( 'publicly_queryable' => true ), 'objects' ) as $type ) {
			if ( $type->has_archive ) {
				$archive = get_post_type_archive_link( $type->name );
				if ( is_string( $archive ) && untrailingslashit( $archive ) === $destination ) {
					return true;
				}
			}
		}
		$taxonomies = get_taxonomies( array( 'publicly_queryable' => true ) );
		$terms = $taxonomies ? get_terms( array( 'taxonomy' => array_values( $taxonomies ), 'slug' => $slug, 'hide_empty' => false ) ) : array();
		if ( ! is_wp_error( $terms ) ) {
			foreach ( $terms as $term ) {
				$link = get_term_link( $term );
				if ( is_string( $link ) && untrailingslashit( $link ) === $destination ) {
					return true;
				}
			}
		}
		return false;
	}

	private static function pretty_permalinks(): bool {
		$structure = ltrim( (string) get_option( 'permalink_structure', '' ), '/' );
		return '' !== $structure && ! str_starts_with( $structure, 'index.php' );
	}

	public static function native_url(): string {
		return trailingslashit( site_url( '', 'login' ) ) . 'wp-login.php';
	}

	private static function request_path(): string {
		$uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ), array( 'http', 'https' ) ) : '';
		if ( ! str_starts_with( $uri, '/' ) || str_starts_with( $uri, '//' ) ) {
			return '';
		}
		return (string) wp_parse_url( $uri, PHP_URL_PATH );
	}

	private static function request_method(): string {
		return sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) );
	}

	private static function request_marker(): string {
		return self::query_text( self::QUERY );
	}
}
