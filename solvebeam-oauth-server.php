<?php
/**
 * SolveBeam OAuth Server
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 *
 * @wordpress-plugin
 * Plugin Name:       SolveBeam OAuth Server
 * Plugin URI:        https://www.solvebeam.com/
 * Description:       OAuth 2.1 server for the WordPress REST API: let apps and AI agents act on behalf of a user, with PKCE, Client ID Metadata Documents and dynamic client registration.
 * Version:           0.1.0
 * Requires at least: 6.9
 * Requires PHP:      8.3
 * Author:            SolveBeam
 * Author URI:        https://www.solvebeam.com/
 * Text Domain:       solvebeam-oauth-server
 * Domain Path:       /languages/
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

if ( ! \defined( 'ABSPATH' ) ) {
	exit;
}

( static function (): void {
	$autoload_path = __DIR__ . '/vendor/autoload.php';

	if ( \file_exists( $autoload_path ) ) {
		require_once $autoload_path;
	}

	Plugin::instance();
} )();

\register_deactivation_hook(
	__FILE__,
	static function (): void {
		\wp_clear_scheduled_hook( 'solvebeam_oauth_cleanup' );
	}
);
