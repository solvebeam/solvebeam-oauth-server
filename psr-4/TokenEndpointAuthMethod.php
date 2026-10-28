<?php
/**
 * Token endpoint authentication method
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Token endpoint authentication method enum
 *
 * How a client authenticates at the token endpoint: `token_endpoint_auth_method`
 * in client registration (RFC 7591 §2) and `token_endpoint_auth_methods_supported`
 * in authorization server metadata (RFC 8414). The values come from the IANA
 * "OAuth Token Endpoint Authentication Methods" registry; these are the ones
 * this server supports.
 *
 * @link https://www.rfc-editor.org/rfc/rfc7591#section-2
 * @link https://www.iana.org/assignments/oauth-parameters/oauth-parameters.xhtml#token-endpoint-auth-method
 */
enum TokenEndpointAuthMethod: string {
	/**
	 * A public client: only a client_id, no secret.
	 */
	case None = 'none';

	/**
	 * Client ID and secret in an HTTP Basic Authorization header
	 * (RFC 6749 §2.3.1). Servers must support it; the default in RFC 7591.
	 */
	case ClientSecretBasic = 'client_secret_basic';

	/**
	 * Client ID and secret as client_id and client_secret in the request body
	 * (RFC 6749 §2.3.1).
	 */
	case ClientSecretPost = 'client_secret_post';

	/**
	 * The client type that authenticates with this method.
	 *
	 * @return ClientType
	 */
	public function client_type(): ClientType {
		return match ( $this ) {
			self::None => ClientType::Public,
			self::ClientSecretBasic, self::ClientSecretPost => ClientType::Confidential,
		};
	}

	/**
	 * The WWW-Authenticate challenge when authentication with this method
	 * fails: required for Basic (RFC 6749 §5.2).
	 *
	 * @return string|null
	 */
	public function challenge(): ?string {
		return match ( $this ) {
			self::ClientSecretBasic => 'Basic realm="solvebeam-oauth"',
			self::None, self::ClientSecretPost => null,
		};
	}
}
