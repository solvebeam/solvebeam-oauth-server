<?php
/**
 * Client credentials
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use WP_REST_Request;

/**
 * Client credentials class
 *
 * What a client sent at the token endpoint to identify and authenticate
 * itself, and with which method (RFC 6749 §2.3). Whether they are valid is up
 * to ClientRepository::authenticate().
 *
 * @link https://www.rfc-editor.org/rfc/rfc6749#section-2.3
 */
final readonly class ClientCredentials {
	/**
	 * Construct.
	 *
	 * @param TokenEndpointAuthMethod $method        Authentication method.
	 * @param string                  $client_id     Client ID, empty if none was sent.
	 * @param string                  $client_secret Client secret, empty for the none method.
	 */
	public function __construct(
		/**
		 * Authentication method.
		 */
		public TokenEndpointAuthMethod $method,
		/**
		 * Client ID.
		 */
		public string $client_id,
		/**
		 * Client secret.
		 */
		public string $client_secret = ''
	) {
	}

	/**
	 * The credentials of a token request. A client must not use more than one
	 * method in a request (RFC 6749 §2.3).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return self
	 * @throws OAuthException When the credentials are malformed or sent in more than one way.
	 */
	public static function from_request( WP_REST_Request $request ): self {
		$client_id     = (string) $request->get_param( 'client_id' );
		$client_secret = (string) $request->get_param( 'client_secret' );

		// WP_REST_Server::get_headers() also finds the header in
		// REDIRECT_HTTP_AUTHORIZATION and PHP_AUTH_USER/PHP_AUTH_PW.
		if ( ! \preg_match( '/^Basic\s+(\S+)$/i', (string) $request->get_header( 'authorization' ), $matches ) ) {
			return '' === $client_secret
				? new self( TokenEndpointAuthMethod::None, $client_id )
				: new self( TokenEndpointAuthMethod::ClientSecretPost, $client_id, $client_secret );
		}

		$decoded = \base64_decode( $matches[1], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- HTTP Basic authentication.

		if ( false === $decoded || ! \str_contains( $decoded, ':' ) ) {
			throw OAuthException::invalid_client( 'the Basic Authorization header is malformed', TokenEndpointAuthMethod::ClientSecretBasic );
		}

		// Both parts are form-urlencoded before they're joined (RFC 6749 §2.3.1).
		[ $basic_client_id, $basic_client_secret ] = \array_map( urldecode( ... ), \explode( ':', $decoded, 2 ) );

		$reason = match ( true ) {
			'' !== $client_secret => 'the client sent a client_secret both in the Authorization header and in the body',
			'' !== $client_id && $client_id !== $basic_client_id => 'the client_id in the body differs from the one in the Authorization header',
			default => null,
		};

		if ( null !== $reason ) {
			throw new OAuthException( 'invalid_request', $reason );
		}

		return new self( TokenEndpointAuthMethod::ClientSecretBasic, $basic_client_id, $basic_client_secret );
	}

	/**
	 * The same credentials for another client ID.
	 *
	 * @param string $client_id Client ID.
	 * @return self
	 */
	public function with_client_id( string $client_id ): self {
		return new self( $this->method, $client_id, $this->client_secret );
	}
}
