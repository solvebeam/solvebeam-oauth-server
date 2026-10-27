<?php
/**
 * Token controller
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
 * Token controller class
 *
 * Token endpoint: authorization code + PKCE verifier, and refresh token
 * rotation.
 */
final class TokenController {
	/**
	 * Construct.
	 *
	 * @param TokenStore      $tokens Token store.
	 * @param GrantRepository $grants Grant repository.
	 * @param LoggerInterface $logger Logger.
	 */
	public function __construct(
		/**
		 * Token store.
		 */
		private readonly TokenStore $tokens,
		/**
		 * Grant repository.
		 */
		private readonly GrantRepository $grants,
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
			'/token',
			array(
				'methods'             => 'POST',
				'callback'            => $this->token( ... ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Token.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	private function token( WP_REST_Request $request ): WP_REST_Response {
		$params     = $request->get_params();
		$grant_type = $params['grant_type'] ?? '';
		$client_id  = (string) ( $params['client_id'] ?? '' );

		if ( 'authorization_code' === $grant_type ) {
			$data = $this->tokens->consume_code( (string) ( $params['code'] ?? '' ) );

			if ( ! $data ) {
				return $this->error( 'invalid_grant', 'the authorization code is unknown, expired or already used', $client_id );
			}

			$verifier = (string) ( $params['code_verifier'] ?? '' );
			$expected = $this->base64url_encode( \hash( 'sha256', $verifier, true ) );

			$reason = match ( true ) {
				$client_id !== $data['client_id'] => 'client_id does not match the authorization request',
				( $params['redirect_uri'] ?? '' ) !== $data['redirect_uri'] => 'redirect_uri does not match the authorization request',
				! \hash_equals( $data['code_challenge'], $expected ) => 'the PKCE code_verifier does not match the code_challenge',
				default => null,
			};

			if ( null !== $reason ) {
				return $this->error( 'invalid_grant', $reason, $client_id );
			}

			// The resource sent here, if any, must match the one at /authorize (RFC 8707),
			// which may be empty: a token for the whole REST API.
			$resource = (string) ( $params['resource'] ?? '' );

			if ( '' !== $resource && \untrailingslashit( $resource ) !== \untrailingslashit( $data['resource'] ) ) {
				return $this->error( 'invalid_target', 'the resource does not match the authorization request', $client_id );
			}

			$grant_id = $this->grants->create( $data['user_id'], $data['client_id'], $data['resource'] );

			$this->logger->info(
				'Issued tokens to client {client_id} for user {user_id}.',
				array(
					'client_id' => $client_id,
					'user_id'   => $data['user_id'],
					'grant_id'  => $grant_id,
					'resource'  => $data['resource'],
				)
			);

			return $this->token_response( $this->tokens->issue( $grant_id ) );
		}

		if ( 'refresh_token' === $grant_type ) {
			$tokens = $this->tokens->refresh( (string) ( $params['refresh_token'] ?? '' ), $client_id );

			if ( null === $tokens ) {
				return $this->error( 'invalid_grant', 'the refresh token is unknown, expired, revoked or not issued to this client', $client_id );
			}

			return $this->token_response( $tokens );
		}

		return $this->error( 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token', $client_id );
	}

	/**
	 * Base64url encode, for PKCE (RFC 7636).
	 *
	 * @param string $data Data.
	 * @return string
	 */
	private function base64url_encode( string $data ): string {
		return \rtrim( \strtr( \base64_encode( $data ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- base64url for PKCE (RFC 7636).
	}

	/**
	 * Error response. The reason is only logged: the client gets the OAuth
	 * error code.
	 *
	 * @param string $error     OAuth error code.
	 * @param string $reason    Reason, for the log.
	 * @param string $client_id Client ID.
	 * @return WP_REST_Response
	 */
	private function error( string $error, string $reason, string $client_id ): WP_REST_Response {
		$this->logger->notice(
			'Token request refused with {error}: {reason}.',
			array(
				'error'     => $error,
				'reason'    => $reason,
				'client_id' => $client_id,
			)
		);

		return new WP_REST_Response( array( 'error' => $error ), 400 );
	}

	/**
	 * Token response.
	 *
	 * @param array<string, mixed> $tokens Tokens.
	 * @return WP_REST_Response
	 */
	private function token_response( array $tokens ): WP_REST_Response {
		$response = new WP_REST_Response( $tokens );
		$response->header( 'Cache-Control', 'no-store' );

		return $response;
	}
}
