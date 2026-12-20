<?php
/**
 * Plugin Name: SolveBeam OAuth Server — screenshots
 * Description: DEVELOPMENT ONLY. Fictitious MCP routes for the screenshots, so the consent screen and the connections show realistic resources. Activated by `npm run screenshots` only while the screenshots are taken.
 *
 * The routes stand in for the MCP server of SolveBeam MCP Server for
 * FreeScout and the default server of the WordPress MCP Adapter. They answer
 * nothing useful: the OAuth server only needs them to exist, because a
 * resource indicator must be a REST route of the site.
 *
 * @package SolveBeam\WordPressOAuthServer
 */

\add_action(
	'rest_api_init',
	static function (): void {
		$routes = [
			'solvebeam-mcp-server-for-freescout/v1' => '/mcp',
			'mcp'                                   => '/mcp-adapter-default-server',
		];

		foreach ( $routes as $route_namespace => $route ) {
			\register_rest_route(
				$route_namespace,
				$route,
				[
					'methods'             => [ 'GET', 'POST' ],
					'callback'            => static fn() => new \WP_REST_Response( [ 'jsonrpc' => '2.0' ] ),
					'permission_callback' => static fn() => \is_user_logged_in(),
				]
			);
		}
	}
);
