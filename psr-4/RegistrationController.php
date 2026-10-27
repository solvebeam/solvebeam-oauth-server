<?php
/**
 * Registration controller
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use Psr\Log\LoggerInterface;
use WP_REST_Request;
use WP_REST_Response;

/**
 * Registration controller class
 *
 * Dynamic Client Registration (RFC 7591). Fallback for clients without Client
 * ID Metadata Document support; the MCP spec keeps DCR for backwards
 * compatibility only.
 */
final class RegistrationController {
	/**
	 * Construct.
	 *
	 * @param ClientRepository $clients Client repository.
	 * @param LoggerInterface  $logger  Logger.
	 */
	public function __construct(
		/**
		 * Client repository.
		 */
		private readonly ClientRepository $clients,
		/**
		 * Logger.
		 */
		private readonly LoggerInterface $logger
	) {
	}

	/**
	 * Setup.
	 *
	 * @return void
	 */
	public function setup(): void {
		\add_action( 'rest_api_init', $this->register_routes( ... ) );
	}

	/**
	 * Register routes.
	 *
	 * @return void
	 */
	private function register_routes(): void {
		\register_rest_route(
			'solvebeam-oauth/v1',
			'/register',
			array(
				'methods'             => 'POST',
				'callback'            => $this->register( ... ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Register a client.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	private function register( WP_REST_Request $request ): WP_REST_Response {
		$body          = (array) $request->get_json_params();
		$redirect_uris = \array_values( (array) ( $body['redirect_uris'] ?? array() ) );

		// The full request is stored as the client's metadata, so cap its size
		// like a Client ID Metadata Document.
		$reason = match ( true ) {
			empty( $redirect_uris ) => 'redirect_uris is missing',
			\count( $redirect_uris ) !== \count( \array_filter( $redirect_uris, RedirectUri::is_valid( ... ) ) ) => 'redirect_uris contains an invalid URI',
			\strlen( (string) \wp_json_encode( $body ) ) > 10 * \KB_IN_BYTES => 'the metadata is larger than 10 KB',
			default => null,
		};

		if ( null !== $reason ) {
			$this->logger->notice(
				'Client registration refused: {reason}.',
				array(
					'reason'        => $reason,
					'redirect_uris' => $redirect_uris,
				)
			);

			return new WP_REST_Response( array( 'error' => 'invalid_client_metadata' ), 400 );
		}

		$client_id = 'solvebeam_oauth_client_' . TokenStore::random_token( 12 );

		// client_name is optional (RFC 7591). Without one, use the host the user
		// will be redirected to, which the consent screen shows as well.
		$client_name = \is_string( $body['client_name'] ?? null ) ? \sanitize_text_field( $body['client_name'] ) : '';

		if ( '' === $client_name ) {
			$client_name = (string) \wp_parse_url( $redirect_uris[0], \PHP_URL_HOST );
		}

		$client = array(
			'client_name'   => $client_name,
			'redirect_uris' => $redirect_uris,
			'metadata'      => $body,
		);

		$this->clients->save( $client_id, $client, RegistrationType::Dcr );

		$this->logger->info(
			'Registered client {client_name} as {client_id}.',
			array(
				'client_id'     => $client_id,
				'client_name'   => $client_name,
				'redirect_uris' => $redirect_uris,
			)
		);

		return new WP_REST_Response(
			array(
				'client_id'                  => $client_id,
				'client_name'                => $client['client_name'],
				'redirect_uris'              => $client['redirect_uris'],
				'grant_types'                => array( 'authorization_code', 'refresh_token' ),
				'response_types'             => array( 'code' ),
				'token_endpoint_auth_method' => 'none',
			),
			201
		);
	}
}
