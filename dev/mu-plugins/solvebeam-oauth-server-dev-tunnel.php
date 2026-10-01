<?php
/**
 * Plugin Name: SolveBeam OAuth Server — dev tunnel support
 * Description: DEVELOPMENT ONLY. Makes a local site answer with the public tunnel URL (Cloudflare Quick Tunnel, ngrok) so online clients get working discovery URLs. Never install this on a production site.
 *
 * WordPress builds every URL (including rest_url() in the OAuth discovery
 * documents) from the stored `home`/`siteurl`, which is http://localhost:…
 * locally. Requests through a tunnel arrive with the tunnel's hostname, over
 * plain http from the tunnel client. This swaps in the tunnel host and marks
 * the request as https, for tunnel hostnames only.
 *
 * @package SolveBeam_OAuth_Server
 */

// phpcs:disable WordPress.Security.ValidatedSanitizedInput -- host is matched against an allowlist below.

$solvebeam_oauth_server_dev_host = strtolower( $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? '' );

if ( ! preg_match( '/^[a-z0-9-]+\.(trycloudflare\.com|ngrok-free\.app|ngrok\.app)$/', $solvebeam_oauth_server_dev_host ) ) {
	return;
}

$_SERVER['HTTP_HOST'] = $solvebeam_oauth_server_dev_host;
$_SERVER['HTTPS']     = 'on';

$solvebeam_oauth_server_dev_url = static fn() => 'https://' . $solvebeam_oauth_server_dev_host;

// Priority 99: runs after core's WP_HOME / WP_SITEURL constant filters, which
// wp-env and Playground both define.
add_filter( 'option_home', $solvebeam_oauth_server_dev_url, 99 );
add_filter( 'option_siteurl', $solvebeam_oauth_server_dev_url, 99 );
