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
	 * @param ClientRepository $clients Client repository.
	 * @param TokenStore       $tokens  Token store.
	 * @param GrantRepository  $grants  Grant repository.
	 * @param LoggerInterface  $logger  Logger.
	 */
	public function __construct(
		/**
		 * Client repository.
		 */
		private readonly ClientRepository $clients,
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

		// Before anything is used up, such as the authorization code. Only
		// client_secret_post: core's application passwords claim every Basic
		// Authorization header on REST requests, and refuse an unknown username.
		$client_secret = (string) ( $params['client_secret'] ?? '' );

		if ( ! $this->clients->authenticate( $client_id, $client_secret ) ) {
			return $this->error( 'invalid_client', '' === $client_secret ? 'the client is confidential, but client_secret is missing' : 'the client_secret is wrong', $client_id, 401 );
		}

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

			return $this->issue( $grant_id, $client_id, array( 'resource' => $data['resource'] ) );
		}

		if ( 'refresh_token' === $grant_type ) {
			$refresh_token = (string) ( $params['refresh_token'] ?? '' );
			$token         = $this->tokens->find_refresh_token( $refresh_token );
			$now           = \gmdate( 'Y-m-d H:i:s' );

			$reason = match ( true ) {
				null === $token => 'the refresh token is unknown: never issued by this site, or cleaned up after it expired',
				null !== $token['revoked_at'] => 'the grant of the refresh token was revoked',
				$client_id !== $token['client_id'] => 'the refresh token was issued to another client',
				$token['expires_at'] <= $now => 'the refresh token expired at ' . $token['expires_at'] . ' UTC',
				null !== $token['superseded_at'] => 'the refresh token was used at ' . $token['used_at'] . ' UTC, and a newer refresh token of its grant was used at ' . $token['superseded_at'] . ' UTC',
				default => null,
			};

			if ( null !== $reason ) {
				return $this->error( 'invalid_grant', $reason . ' (refresh token ' . $this->tokens->fingerprint( $refresh_token ) . ')', $client_id );
			}

			if ( ! $this->tokens->use_refresh_token( (int) $token['id'], (int) $token['grant_id'] ) ) {
				$this->logger->notice(
					'Client {client_id} used a refresh token again; no newer refresh token was used yet, so it still works.',
					array(
						'client_id' => $client_id,
						'grant_id'  => $token['grant_id'],
						'used_at'   => $token['used_at'],
					)
				);
			}

			return $this->issue( (int) $token['grant_id'], $client_id, array( 'refresh_token_used' => $this->tokens->fingerprint( $refresh_token ) ) );
		}

		return $this->error( 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token', $client_id );
	}

	/**
	 * Issue tokens, and log their fingerprints, so a token that is refused
	 * later can be traced back to this response.
	 *
	 * @param int                  $grant_id  Grant ID.
	 * @param string               $client_id Client ID.
	 * @param array<string, mixed> $context   Extra log context.
	 * @return WP_REST_Response
	 */
	private function issue( int $grant_id, string $client_id, array $context ): WP_REST_Response {
		$tokens = $this->tokens->issue( $grant_id );

		$this->logger->info(
			'Issued tokens to client {client_id} for grant {grant_id}.',
			array(
				'client_id'            => $client_id,
				'grant_id'             => $grant_id,
				'access_token_issued'  => $this->tokens->fingerprint( $tokens['access_token'] ),
				'refresh_token_issued' => $this->tokens->fingerprint( $tokens['refresh_token'] ),
			) + $context
		);

		return $this->token_response( $tokens );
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
	 * @param int    $status    HTTP status: 401 for invalid_client (RFC 6749 §5.2), otherwise 400.
	 * @return WP_REST_Response
	 */
	private function error( string $error, string $reason, string $client_id, int $status = 400 ): WP_REST_Response {
		$this->logger->notice(
			'Token request refused with {error}: {reason}.',
			array(
				'error'     => $error,
				'reason'    => $reason,
				'client_id' => $client_id,
			)
		);

		return new WP_REST_Response( array( 'error' => $error ), $status );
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
