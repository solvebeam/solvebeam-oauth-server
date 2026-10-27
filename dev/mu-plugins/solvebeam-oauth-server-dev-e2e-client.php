<?php
/**
 * Plugin Name: SolveBeam OAuth Server — e2e test client
 * Description: DEVELOPMENT ONLY. Serves the Client ID Metadata Document for tests/e2e/oauth-flow.mjs, so the CIMD flow can be tested without hosting a public https document. Never install this on a production site.
 *
 * The plugin fetches Client ID Metadata Documents with wp_safe_remote_get().
 * This short-circuits that one request through core's `pre_http_request`
 * filter, which runs before the request (and its URL validation) happens.
 * The `.invalid` TLD is reserved, so the URL can never exist for real.
 *
 * @package SolveBeam_OAuth_Server
 */

add_filter(
	'pre_http_request',
	static function ( $response, array $args, string $url ) {
		$client_id = 'https://e2e-client.solvebeam-oauth-server.invalid/client.json';

		if ( $client_id !== $url ) {
			return $response;
		}

		return [
			'headers'  => [
				'content-type'  => 'application/json',
				'cache-control' => 'max-age=300',
			],
			'body'     => wp_json_encode(
				[
					'client_id'                  => $client_id,
					'client_name'                => 'SolveBeam OAuth Server e2e test (CIMD)',
					// No port: loopback redirects may use any port (RFC 8252 §7.3).
					'redirect_uris'              => [ 'http://localhost/callback' ],
					'grant_types'                => [ 'authorization_code', 'refresh_token' ],
					'response_types'             => [ 'code' ],
					'token_endpoint_auth_method' => 'none',
				]
			),
			'response' => [
				'code'    => 200,
				'message' => 'OK',
			],
			'cookies'  => [],
			'filename' => null,
		];
	},
	10,
	3
);
