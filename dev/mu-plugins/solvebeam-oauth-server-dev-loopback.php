<?php
/**
 * Plugin Name: SolveBeam OAuth Server — dev loopback requests in wp-env
 * Description: DEVELOPMENT ONLY. Lets requests from the site to itself work in wp-env, so the Status checks are green. Never install this on a production site.
 *
 * In wp-env the site URL is http://localhost:8890, the port on the host. In
 * the Docker containers nothing listens on that port: Apache listens on port
 * 80 of the `wordpress` container. This sends requests to the site URL there
 * instead, with the original Host header, so WordPress answers them as
 * usual, also from WP-CLI in the `cli` container. Only in Docker and only for
 * localhost URLs with a port, so Playground is left alone.
 *
 * @package SolveBeam_OAuth_Server
 */

if ( ! file_exists( '/.dockerenv' ) ) {
	return;
}

add_filter(
	'pre_http_request',
	static function ( $response, array $args, string $url ) {
		$home = wp_parse_url( home_url() );
		$host = $home['host'] ?? '';
		$port = $home['port'] ?? null;

		if ( ! in_array( $host, [ 'localhost', '127.0.0.1' ], true ) || null === $port ) {
			return $response;
		}

		$origin = $home['scheme'] . '://' . $host . ':' . $port;

		if ( ! str_starts_with( $url, $origin . '/' ) ) {
			return $response;
		}

		$args['headers']            = (array) ( $args['headers'] ?? [] );
		$args['headers']['Host']    = $host . ':' . $port;
		$args['reject_unsafe_urls'] = false;

		// The Docker Compose service of wp-env, reachable from both containers.
		$target = 'wordpress' === gethostbyname( 'wordpress' ) ? 'localhost' : 'wordpress'; // phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- Host name.

		return wp_remote_request( 'http://' . $target . substr( $url, strlen( $origin ) ), $args );
	},
	10,
	3
);
