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
final readonly class RegistrationController {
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
		private ClientRepository $clients,
		/**
		 * Logger.
		 */
		private LoggerInterface $logger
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
			[
				'methods'             => 'POST',
				'callback'            => $this->register( ... ),
				'permission_callback' => '__return_true',
			]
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
		$redirect_uris = \array_values( (array) ( $body['redirect_uris'] ?? [] ) );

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
				[
					'reason'        => $reason,
					'redirect_uris' => $redirect_uris,
				]
			);

			return new WP_REST_Response( [ 'error' => 'invalid_client_metadata' ], 400 );
		}

		$client_id = 'solvebeam_oauth_client_' . TokenStore::random_token( 12 );

		// client_name is optional (RFC 7591). Without one, use the host the user
		// will be redirected to, which the consent screen shows as well.
		$client_name = \is_string( $body['client_name'] ?? null ) ? \sanitize_text_field( $body['client_name'] ) : '';

		if ( '' === $client_name ) {
			$client_name = (string) \wp_parse_url( $redirect_uris[0], \PHP_URL_HOST );
		}

		$client = [
			'client_name'   => $client_name,
			'redirect_uris' => $redirect_uris,
			'metadata'      => $body,
		];

		// A client that only redirects to https is a web app that can keep a
		// secret, so it gets one, whatever token_endpoint_auth_method it asked
		// for (the server may choose, RFC 7591 §3.2.1). Copilot Studio asks for
		// none, but only refreshes tokens with a secret. Loopback clients are
		// native apps (RFC 8252) and stay public.
		$is_confidential = [] === \array_filter( $redirect_uris, fn( string $uri ) => 'https' !== \wp_parse_url( $uri, \PHP_URL_SCHEME ) );
		$client_secret   = $is_confidential ? 'solvebeam_oauth_client_secret_' . TokenStore::random_token() : null;

		$this->clients->save( $client_id, $client, RegistrationType::Dcr, $client_secret );

		$this->logger->info(
			'Registered client {client_name} as {client_id}.',
			[
				'client_id'     => $client_id,
				'client_name'   => $client_name,
				'client_type'   => $is_confidential ? 'confidential' : 'public',
				'redirect_uris' => $redirect_uris,
			]
		);

		$response = [
			'client_id'                  => $client_id,
			'client_name'                => $client['client_name'],
			'redirect_uris'              => $client['redirect_uris'],
			'grant_types'                => [ 'authorization_code', 'refresh_token' ],
			'response_types'             => [ 'code' ],
			'token_endpoint_auth_method' => 'none',
		];

		// The token endpoint accepts the secret either way. Name the method the
		// client asked for; client_secret_basic is the default (RFC 7591 §2).
		if ( null !== $client_secret ) {
			$response['token_endpoint_auth_method'] = 'client_secret_basic' === ( $body['token_endpoint_auth_method'] ?? 'client_secret_basic' ) ? 'client_secret_basic' : 'client_secret_post';
			$response['client_secret']              = $client_secret;
			$response['client_secret_expires_at']   = 0;
		}

		$rest_response = new WP_REST_Response( $response, 201 );
		$rest_response->header( 'Cache-Control', 'no-store' );

		return $rest_response;
	}
}
