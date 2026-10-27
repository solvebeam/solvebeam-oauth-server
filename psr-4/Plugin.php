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
		$log     = new DatabaseLogger();
		$clients = new ClientRepository( $log );
		$grants  = new GrantRepository();
		$tokens  = new TokenStore( $grants );

		( new Database() )->setup( $tokens, $grants, $log );

		( new RequestLogger( $log ) )->setup();
		( new BearerTokenAuthentication( $tokens, $grants, $log ) )->setup();

		( new DiscoveryController() )->setup();
		( new RegistrationController( $clients, $log ) )->setup();
		( new AuthorizationController( $clients, $tokens, $log ) )->setup();
		( new TokenController( $clients, $tokens, $grants, $log ) )->setup();

		$self_check = new SelfCheck();

		( new SiteHealth( $self_check ) )->setup();

		if ( \is_admin() ) {
			( new Admin\AdminPage( $clients, $grants, $log, $self_check ) )->setup();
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
