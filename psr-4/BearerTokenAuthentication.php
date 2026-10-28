<?php
/**
 * Bearer token authentication
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use Psr\Log\LoggerInterface;
use WP_Error;
use WP_HTTP_Response;
use WP_REST_Request;
use WP_REST_Server;

/**
 * Bearer token authentication class
 *
 * Authenticates REST requests with the OAuth access tokens this plugin
 * issues, like core does for application passwords: via the
 * `determine_current_user` filter, with errors reported through
 * `rest_authentication_errors`. The request then runs as the user who
 * approved the connection.
 *
 * A token is bound to one resource (RFC 8707): the URL of a REST route,
 * such as an MCP server. On any other route it doesn't set a user at all.
 * A token without resource, for clients that don't send one, is valid for
 * the whole REST API.
 *
 * A 401 gets a `WWW-Authenticate` header that points the client to the
 * protected resource metadata for that route, so it can start the OAuth flow
 * on its own.
 *
 * @phpstan-import-type Grant from GrantRepository
 */
final class BearerTokenAuthentication {
	/**
	 * Whether the bearer token of this request was checked.
	 *
	 * @var bool
	 */
	private bool $checked = false;

	/**
	 * Grant of the valid access token of this request.
	 *
	 * @var Grant|null
	 */
	private ?array $grant = null;

	/**
	 * Error for an invalid access token.
	 *
	 * @var WP_Error|null
	 */
	private ?WP_Error $error = null;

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
		// Same priorities as core's application passwords.
		\add_filter( 'determine_current_user', $this->determine_current_user( ... ), 20 );
		\add_filter( 'rest_authentication_errors', $this->authentication_errors( ... ), 90 );
		\add_filter( 'rest_post_dispatch', $this->add_www_authenticate_header( ... ), 10, 3 );
	}

	/**
	 * Protected resource metadata URL (RFC 9728) for a REST route, such as
	 * `/my-plugin/v1/mcp`. Like RFC 9728 §3.1, the resource path is appended,
	 * but clients get this URL from the `WWW-Authenticate` header, so it needs
	 * no /.well-known/ prefix.
	 *
	 * @param string $route REST route.
	 * @return string
	 */
	public static function resource_metadata_url( string $route ): string {
		return \rest_url( 'solvebeam-oauth/v1/oauth-protected-resource/' . \ltrim( $route, '/' ) );
	}

	/**
	 * REST route of a resource identifier (RFC 8707), if it exists: for
	 * `…/wp-json/my-plugin/v1/mcp` that is `/my-plugin/v1/mcp`.
	 *
	 * @param string $url Resource identifier, a URL.
	 * @return string|null
	 */
	public static function resource_route( string $url ): ?string {
		$base = \rest_url();

		if ( ! \str_starts_with( $url, $base ) ) {
			return null;
		}

		$route = '/' . \trim( \substr( $url, \strlen( $base ) ), '/' );

		return self::route_exists( $route ) ? $route : null;
	}

	/**
	 * Whether a REST route exists, such as `/my-plugin/v1/mcp` or
	 * `/wp/v2/posts/1`. Matched like WP_REST_Server::match_request_to_handler().
	 *
	 * @param string $route REST route.
	 * @return bool
	 */
	public static function route_exists( string $route ): bool {
		foreach ( \array_keys( \rest_get_server()->get_routes() ) as $pattern ) {
			if ( \preg_match( '@^' . $pattern . '$@i', $route ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Only for REST requests, never for wp-admin or the front end. Earlier
	 * authentication methods (the login cookie) win.
	 *
	 * The user is first determined before WordPress knows this is a REST
	 * request. WP_REST_Server::serve_request() then clears the cached "no
	 * user", so this runs again, just like for application passwords.
	 *
	 * @param int|false $user_id User ID, if one was already determined.
	 * @return int|false
	 */
	private function determine_current_user( $user_id ) {
		if ( ! empty( $user_id ) || ! \wp_is_serving_rest_request() ) {
			return $user_id;
		}

		return $this->authenticate() ?? $user_id;
	}

	/**
	 * Reports an invalid token as an error instead of silently continuing
	 * without a user (RFC 6750 §3.1).
	 *
	 * @param WP_Error|null|true $result Result of earlier authentication checks.
	 * @return WP_Error|null|true
	 */
	private function authentication_errors( $result ) {
		if ( ! empty( $result ) ) {
			return $result;
		}

		// The current user is determined lazily; make sure the token was checked.
		\wp_get_current_user();

		if ( null !== $this->error ) {
			return $this->error;
		}

		return null !== $this->grant ? true : $result;
	}

	/**
	 * Checks the bearer token of this request, once.
	 *
	 * @return int|null User ID for a valid token.
	 */
	private function authenticate(): ?int {
		if ( $this->checked ) {
			return null === $this->grant ? null : (int) $this->grant['user_id'];
		}

		$this->checked = true;

		$token = $this->bearer_token();

		if ( null === $token ) {
			return null;
		}

		$grant  = $this->tokens->find_access_token( $token );
		$reason = match ( true ) {
			null === $grant => 'unknown: never issued by this site, or cleaned up after it expired',
			null !== $grant['revoked_at'] => 'its grant was revoked at ' . $grant['revoked_at'] . ' UTC',
			$grant['expires_at'] <= \gmdate( 'Y-m-d H:i:s' ) => 'expired at ' . $grant['expires_at'] . ' UTC',
			default => null,
		};

		if ( null !== $reason ) {
			$this->logger->notice(
				'Access token {token} refused: {reason}.',
				[
					'reason'    => $reason,
					'token'     => $this->tokens->fingerprint( $token ),
					'client_id' => $grant['client_id'] ?? null,
					'user_id'   => $grant['user_id'] ?? null,
					'grant_id'  => $grant['id'] ?? null,
				]
			);

			$this->error = new WP_Error( 'solvebeam_oauth_invalid_token', \__( 'The access token is invalid or expired.', 'solvebeam-oauth-server' ), [ 'status' => 401 ] );

			return null;
		}

		if ( ! $this->is_resource( $grant['resource'] ) ) {
			$this->logger->notice(
				'Access token refused: issued for {resource}, not for this route.',
				[
					'resource'  => $grant['resource'],
					'client_id' => $grant['client_id'],
					'user_id'   => $grant['user_id'],
				]
			);

			$this->error = new WP_Error( 'solvebeam_oauth_invalid_token', \__( 'The access token is not valid for this resource.', 'solvebeam-oauth-server' ), [ 'status' => 401 ] );

			return null;
		}

		$this->grant = $grant;
		$this->grants->touch( $grant );

		return (int) $grant['user_id'];
	}

	/**
	 * This plugin's access token from the Authorization header. Bearer tokens
	 * without our prefix belong to someone else (e.g. a JWT plugin) and are
	 * ignored.
	 *
	 * @return string|null
	 */
	private function bearer_token(): ?string {
		// Some Apache/CGI setups only expose the header as REDIRECT_HTTP_AUTHORIZATION.
		$header = \sanitize_text_field( \wp_unslash( $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '' ) );

		if ( ! \preg_match( '/^Bearer\s+(\S+)$/i', $header, $matches ) || ! \str_starts_with( $matches[1], 'solvebeam_oauth_access_token_' ) ) {
			return null;
		}

		return $matches[1];
	}

	/**
	 * Whether this request is for the resource the token was issued for. The
	 * route comes from the main request, as in rest_api_loaded(), so internal
	 * requests (rest_do_request(), embeds) run as the user, while /batch/v1 is
	 * refused. A token without resource is valid for the whole REST API.
	 *
	 * @param string $resource_url Resource (RFC 8707), a URL, or empty.
	 * @return bool
	 */
	private function is_resource( string $resource_url ): bool {
		if ( '' === $resource_url ) {
			return true;
		}

		$route = \untrailingslashit( (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' ) );

		return \untrailingslashit( \rest_url( \ltrim( $route, '/' ) ) ) === \untrailingslashit( $resource_url );
	}

	/**
	 * A 401 points the client to the protected resource metadata of the route,
	 * so it can start the OAuth flow (RFC 9728 §5.1). The `invalid_token` error
	 * only when a token was sent (RFC 6750 §3.1).
	 *
	 * @param WP_HTTP_Response $response Response.
	 * @param WP_REST_Server   $server   Server.
	 * @param WP_REST_Request  $request  Request.
	 * @return WP_HTTP_Response
	 */
	private function add_www_authenticate_header( WP_HTTP_Response $response, WP_REST_Server $server, WP_REST_Request $request ): WP_HTTP_Response {
		// The OAuth endpoints aren't protected resources: a 401 of the token
		// endpoint is about client authentication, with its own challenge.
		if ( 401 !== $response->get_status() || \str_starts_with( $request->get_route(), '/solvebeam-oauth/v1' ) ) {
			return $response;
		}

		$error = null !== $this->error ? 'error="invalid_token", ' : '';

		$response->header( 'WWW-Authenticate', \sprintf( 'Bearer %sresource_metadata="%s"', $error, self::resource_metadata_url( $request->get_route() ) ) );

		return $response;
	}
}
