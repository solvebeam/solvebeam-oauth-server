<?php
/**
 * Plugin
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Plugin class
 *
 * Wires the OAuth endpoints, bearer token authentication and the admin together.
 */
final class Plugin {
	/**
	 * REST namespace for the OAuth endpoints, including discovery. This is
	 * also the issuer, see DiscoveryController::issuer().
	 */
	public const OAUTH_NAMESPACE = 'solvebeam-oauth/v1';

	/**
	 * Instance.
	 *
	 * @var self|null
	 */
	private static $instance = null;

	/**
	 * Return instance of this class.
	 *
	 * @return self A single instance of this class.
	 */
	public static function instance(): self {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	/**
	 * Construct.
	 */
	private function __construct() {
		$clients = new ClientRepository();
		$grants  = new GrantRepository();
		$tokens  = new TokenStore( $grants );

		( new Database() )->setup( $tokens, $grants );

		( new BearerTokenAuthentication( $tokens, $grants ) )->setup();

		( new DiscoveryController() )->setup();
		( new RegistrationController( $clients ) )->setup();
		( new AuthorizationController( $clients, $tokens ) )->setup();
		( new TokenController( $tokens, $grants ) )->setup();

		if ( \is_admin() ) {
			( new Admin\AdminPage( $clients, $grants ) )->setup();
		}

		// A deleted user's connections go with them.
		\add_action( 'deleted_user', fn( int $user_id ) => $grants->delete_user( $user_id ) );

		\add_action( 'init', $this->load_textdomain( ... ) );
	}

	/**
	 * Load translations from the plugin's languages folder.
	 *
	 * @return void
	 */
	private function load_textdomain(): void {
		\load_plugin_textdomain( 'solvebeam-oauth-server', false, \dirname( \plugin_basename( __DIR__ ) ) . '/languages' );
	}
}
