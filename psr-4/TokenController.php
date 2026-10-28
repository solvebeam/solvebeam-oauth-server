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
final readonly class TokenController {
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
		private ClientRepository $clients,
		/**
		 * Token store.
		 */
		private TokenStore $tokens,
		/**
		 * Grant repository.
		 */
		private GrantRepository $grants,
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
		\add_filter( 'application_password_is_api_request', $this->is_application_password_request( ... ) );
	}

	/**
	 * Core's application passwords claim every Basic Authorization header on
	 * REST requests, and refuse a client ID as unknown username with a 401
	 * before this endpoint runs. At the token endpoint, that header holds
	 * client credentials (client_secret_basic), so leave it to us.
	 *
	 * @param bool $is_api_request Whether this is an API request.
	 * @return bool
	 */
	private function is_application_password_request( bool $is_api_request ): bool {
		$route = (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' );

		return '/solvebeam-oauth/v1/token' === \untrailingslashit( $route ) ? false : $is_api_request;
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
			[
				'methods'             => 'POST',
				'callback'            => $this->token( ... ),
				'permission_callback' => '__return_true',
			]
		);
	}

	/**
	 * Token request. Every refusal is an OAuthException, logged with its
	 * reason.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	private function token( WP_REST_Request $request ): WP_REST_Response {
		try {
			return $this->grant( $request );
		} catch ( OAuthException $e ) {
			$this->logger->notice(
				'Token request refused with {error}: {reason}.',
				[
					'error'     => $e->error,
					'reason'    => $e->getMessage(),
					'client_id' => $request->get_param( 'client_id' ),
				]
			);

			return $e->to_response();
		}
	}

	/**
	 * Hands the request to its grant type, with the client's credentials.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 * @throws OAuthException When the request is refused.
	 */
	private function grant( WP_REST_Request $request ): WP_REST_Response {
		$credentials = ClientCredentials::from_request( $request );

		return match ( $request->get_param( 'grant_type' ) ) {
			'authorization_code' => $this->authorization_code_grant( $request, $credentials ),
			'refresh_token'      => $this->refresh_token_grant( $request, $credentials ),
			default              => throw new OAuthException( 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token' ),
		};
	}

	/**
	 * Authorization code grant (RFC 6749 §4.1.3), with PKCE (RFC 7636).
	 *
	 * @param WP_REST_Request   $request     Request.
	 * @param ClientCredentials $credentials Client credentials.
	 * @return WP_REST_Response
	 * @throws OAuthException When the client or the code is refused.
	 */
	private function authorization_code_grant( WP_REST_Request $request, ClientCredentials $credentials ): WP_REST_Response {
		// Before the code is used up.
		$this->clients->authenticate( $credentials );

		$data = $this->tokens->consume_code( (string) $request->get_param( 'code' ) );

		if ( null === $data ) {
			throw new OAuthException( 'invalid_grant', 'the authorization code is unknown, expired or already used' );
		}

		$expected = $this->base64url_encode( \hash( 'sha256', (string) $request->get_param( 'code_verifier' ), true ) );

		$reason = match ( true ) {
			$credentials->client_id !== $data['client_id'] => 'client_id does not match the authorization request',
			(string) $request->get_param( 'redirect_uri' ) !== $data['redirect_uri'] => 'redirect_uri does not match the authorization request',
			! \hash_equals( $data['code_challenge'], $expected ) => 'the PKCE code_verifier does not match the code_challenge',
			default => null,
		};

		if ( null !== $reason ) {
			throw new OAuthException( 'invalid_grant', $reason );
		}

		// The resource sent here, if any, must match the one at /authorize (RFC 8707),
		// which may be empty: a token for the whole REST API.
		$resource = (string) $request->get_param( 'resource' );

		if ( '' !== $resource && \untrailingslashit( $resource ) !== \untrailingslashit( $data['resource'] ) ) {
			throw new OAuthException( 'invalid_target', 'the resource does not match the authorization request' );
		}

		$grant_id = $this->grants->create( $data['user_id'], $data['client_id'], $data['resource'] );

		return $this->issue( $grant_id, $data['client_id'], [ 'resource' => $data['resource'] ] );
	}

	/**
	 * Refresh token grant (RFC 6749 §6), with rotation.
	 *
	 * @param WP_REST_Request   $request     Request.
	 * @param ClientCredentials $credentials Client credentials.
	 * @return WP_REST_Response
	 * @throws OAuthException When the client or the refresh token is refused.
	 */
	private function refresh_token_grant( WP_REST_Request $request, ClientCredentials $credentials ): WP_REST_Response {
		$refresh_token = (string) $request->get_param( 'refresh_token' );
		$fingerprint   = $this->tokens->fingerprint( $refresh_token );
		$token         = $this->tokens->find_refresh_token( $refresh_token );

		if ( null === $token ) {
			throw new OAuthException( 'invalid_grant', 'the refresh token is unknown: never issued by this site, or cleaned up after it expired (refresh token ' . $fingerprint . ')' );
		}

		// A public client doesn't have to send its client_id here (RFC 6749 §6):
		// the refresh token tells which client it belongs to.
		if ( '' === $credentials->client_id ) {
			$credentials = $credentials->with_client_id( $token['client_id'] );
		}

		$this->clients->authenticate( $credentials );

		$reason = match ( true ) {
			$credentials->client_id !== $token['client_id'] => 'the refresh token was issued to client "' . $token['client_id'] . '", not to client "' . $credentials->client_id . '"',
			null !== $token['revoked_at'] => 'the grant of the refresh token was revoked',
			$token['expires_at'] <= \gmdate( 'Y-m-d H:i:s' ) => 'the refresh token expired at ' . $token['expires_at'] . ' UTC',
			null !== $token['superseded_at'] => 'the refresh token was used at ' . $token['used_at'] . ' UTC, and a newer refresh token of its grant was used at ' . $token['superseded_at'] . ' UTC',
			default => null,
		};

		if ( null !== $reason ) {
			throw new OAuthException( 'invalid_grant', $reason . ' (refresh token ' . $fingerprint . ')' );
		}

		if ( ! $this->tokens->use_refresh_token( (int) $token['id'], (int) $token['grant_id'] ) ) {
			$this->logger->notice(
				'Client {client_id} used a refresh token again; no newer refresh token was used yet, so it still works.',
				[
					'client_id' => $credentials->client_id,
					'grant_id'  => $token['grant_id'],
					'used_at'   => $token['used_at'],
				]
			);
		}

		return $this->issue( (int) $token['grant_id'], $credentials->client_id, [ 'refresh_token_used' => $fingerprint ] );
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
			[
				'client_id'            => $client_id,
				'grant_id'             => $grant_id,
				'access_token_issued'  => $this->tokens->fingerprint( $tokens['access_token'] ),
				'refresh_token_issued' => $this->tokens->fingerprint( $tokens['refresh_token'] ),
			] + $context
		);

		return new WP_REST_Response( $tokens, 200, [ 'Cache-Control' => 'no-store' ] );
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
}
