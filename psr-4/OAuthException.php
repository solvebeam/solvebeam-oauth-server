<?php
/**
 * OAuth exception
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use RuntimeException;
use WP_REST_Response;

/**
 * OAuth exception class
 *
 * An OAuth error response (RFC 6749 §5.2). The message is the reason, for
 * the log only: the client gets just the error code.
 *
 * @link https://www.rfc-editor.org/rfc/rfc6749#section-5.2
 */
final class OAuthException extends RuntimeException {
	/**
	 * Construct.
	 *
	 * @param string                $error   OAuth error code, such as invalid_grant.
	 * @param string                $reason  Reason, for the log.
	 * @param int                   $status  HTTP status.
	 * @param array<string, string> $headers Response headers.
	 */
	public function __construct(
		/**
		 * OAuth error code.
		 */
		public readonly string $error,
		string $reason,
		/**
		 * HTTP status.
		 */
		public readonly int $status = 400,
		/**
		 * Response headers.
		 */
		public readonly array $headers = []
	) {
		parent::__construct( $reason );
	}

	/**
	 * Failed client authentication: a 401, with the challenge of the method
	 * the client tried, if it has one.
	 *
	 * @param string                  $reason Reason, for the log.
	 * @param TokenEndpointAuthMethod $method Authentication method the client used.
	 * @return self
	 */
	public static function invalid_client( string $reason, TokenEndpointAuthMethod $method ): self {
		$challenge = $method->challenge();

		return new self( 'invalid_client', $reason, 401, null === $challenge ? [] : [ 'WWW-Authenticate' => $challenge ] );
	}

	/**
	 * The error response.
	 *
	 * @return WP_REST_Response
	 */
	public function to_response(): WP_REST_Response {
		return new WP_REST_Response( [ 'error' => $this->error ], $this->status, $this->headers );
	}
}
