<?php
/**
 * Discovery controller
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use WP_REST_Request;
use WP_REST_Response;

/**
 * Discovery controller class
 *
 * Discovery lives entirely under /wp-json/, no /.well-known/ in the site root
 * (many shared hosts intercept that path themselves).
 *
 * 1. A REST route's 401, such as an MCP endpoint's, points to the protected resource metadata via
 * `WWW-Authenticate: Bearer resource_metadata="…"` (RFC 9728 §5.1), which
 * may live at any URL, so it has no /.well-known/ prefix. There is one
 * document per REST route, see BearerTokenAuthentication::resource_metadata_url().
 * 2. That document names the issuer, see issuer(). Because the issuer has a
 * path, MCP clients also try OIDC-style `{issuer}/.well-known/openid-configuration`
 * — also under /wp-json/. Clients build this URL themselves, so here the
 * /.well-known/ name is required.
 */
final class DiscoveryController {
	/**
	 * Setup.
	 *
	 * @return void
	 */
	public function setup(): void {
		\add_action( 'init', $this->reject_root_discovery_probes( ... ), 1 );
		\add_action( 'rest_api_init', $this->register_routes( ... ) );
	}

	/**
	 * The issuer is the REST namespace itself, so all discovery can live under
	 * /wp-json/ instead of the site root. Requires pretty permalinks: an issuer
	 * can't contain a ?rest_route= query.
	 *
	 * @return string
	 */
	private function issuer(): string {
		return \untrailingslashit( \rest_url( Plugin::OAUTH_NAMESPACE ) );
	}

	/**
	 * Register routes.
	 *
	 * @return void
	 */
	private function register_routes(): void {
		\register_rest_route(
			Plugin::OAUTH_NAMESPACE,
			'/oauth-protected-resource(?P<resource>/.+)',
			array(
				'methods'             => 'GET',
				'callback'            => $this->protected_resource_metadata( ... ),
				'permission_callback' => '__return_true',
			)
		);

		\register_rest_route(
			Plugin::OAUTH_NAMESPACE,
			'/.well-known/oauth-authorization-server',
			array(
				'methods'             => 'GET',
				'callback'            => $this->authorization_server_metadata( ... ),
				'permission_callback' => '__return_true',
			)
		);

		\register_rest_route(
			Plugin::OAUTH_NAMESPACE,
			'/.well-known/openid-configuration',
			array(
				'methods'             => 'GET',
				'callback'            => $this->authorization_server_metadata( ... ),
				'permission_callback' => '__return_true',
			)
		);

		\register_rest_route(
			Plugin::OAUTH_NAMESPACE,
			'/jwks',
			array(
				'methods'             => 'GET',
				'callback'            => fn() => new WP_REST_Response( array( 'keys' => array() ) ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Protected resource metadata (RFC 9728) for the REST route in the
	 * `resource` parameter, such as `/my-plugin/v1/mcp`. MCP clients require
	 * `resource` to match the URL they connect to.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	private function protected_resource_metadata( WP_REST_Request $request ): WP_REST_Response {
		$route = (string) $request->get_param( 'resource' );

		if ( ! BearerTokenAuthentication::route_exists( $route ) ) {
			return new WP_REST_Response( array( 'error' => 'not_found' ), 404 );
		}

		return new WP_REST_Response(
			array(
				'resource'                 => \rest_url( \ltrim( $route, '/' ) ),
				'authorization_servers'    => array( $this->issuer() ),
				'bearer_methods_supported' => array( 'header' ),
			)
		);
	}

	/**
	 * Authorization server metadata (RFC 8414).
	 *
	 * @return WP_REST_Response
	 */
	private function authorization_server_metadata(): WP_REST_Response {
		return new WP_REST_Response(
			array(
				'issuer'                                => $this->issuer(),
				'authorization_endpoint'                => \rest_url( Plugin::OAUTH_NAMESPACE . '/authorize' ),
				'token_endpoint'                        => \rest_url( Plugin::OAUTH_NAMESPACE . '/token' ),
				'registration_endpoint'                 => \rest_url( Plugin::OAUTH_NAMESPACE . '/register' ),
				'response_types_supported'              => array( 'code' ),
				'grant_types_supported'                 => array( 'authorization_code', 'refresh_token' ),
				'code_challenge_methods_supported'      => array( 'S256' ),
				'token_endpoint_auth_methods_supported' => array( 'none' ),
				'client_id_metadata_document_supported' => true,
				// Required by OIDC discovery schema validation in MCP clients. We never
				// issue ID tokens (no `openid` scope), so the key set stays empty.
				'jwks_uri'                              => \rest_url( Plugin::OAUTH_NAMESPACE . '/jwks' ),
				'subject_types_supported'               => array( 'public' ),
				'id_token_signing_alg_values_supported' => array( 'RS256' ),
			)
		);
	}

	/**
	 * MCP clients probe root-level `/.well-known/…/wp-json/…` URLs before the one
	 * under /wp-json/, and only move on after a 4xx. Some setups (e.g. WordPress
	 * Playground) answer those with the homepage and a 200, which makes clients
	 * choke on HTML. When such a probe reaches WordPress, answer 404 explicitly.
	 *
	 * @return void
	 */
	private function reject_root_discovery_probes(): void {
		$path = (string) \wp_parse_url( \add_query_arg( array() ), \PHP_URL_PATH );

		if ( \str_starts_with( $path, '/.well-known/oauth-' ) || \str_starts_with( $path, '/.well-known/openid-configuration' ) ) {
			\wp_send_json( array( 'error' => 'not_found' ), 404 );
		}
	}
}
