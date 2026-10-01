<?php
/**
 * Redirect URI
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Redirect URI class
 *
 * Validation and matching of client redirect URIs.
 */
final class RedirectUri {
	/**
	 * Accepts https redirect URIs, plus http on loopback for local clients
	 * (Claude Code, MCP Inspector). wp_http_validate_url() can't be used here
	 * because it rejects localhost by design.
	 *
	 * @param mixed $uri Redirect URI.
	 * @return bool
	 */
	public static function is_valid( mixed $uri ): bool {
		if ( ! \is_string( $uri ) ) {
			return false;
		}

		$parts = \wp_parse_url( $uri );

		if ( empty( $parts['scheme'] ) || empty( $parts['host'] ) || isset( $parts['fragment'] ) ) {
			return false;
		}

		if ( 'https' === $parts['scheme'] ) {
			return true;
		}

		return 'http' === $parts['scheme'] && self::is_loopback_host( $parts['host'] );
	}

	/**
	 * Is loopback host.
	 *
	 * @param mixed $host Host, as returned by wp_parse_url().
	 * @return bool
	 */
	public static function is_loopback_host( mixed $host ): bool {
		return \in_array( $host, array( 'localhost', '127.0.0.1', '[::1]' ), true );
	}

	/**
	 * Exact match, except that loopback redirect URIs may use any port
	 * (RFC 8252 §7.3): native clients pick a free port at runtime, so metadata
	 * documents list e.g. http://localhost/callback without one.
	 *
	 * @param string        $redirect_uri Requested redirect URI.
	 * @param array<string> $allowed      Registered redirect URIs.
	 * @return bool
	 */
	public static function is_allowed( string $redirect_uri, array $allowed ): bool {
		if ( \in_array( $redirect_uri, $allowed, true ) ) {
			return true;
		}

		$parts = \wp_parse_url( $redirect_uri );

		if ( ! \is_array( $parts ) || 'http' !== ( $parts['scheme'] ?? '' ) || ! self::is_loopback_host( $parts['host'] ?? null ) ) {
			return false;
		}

		$without_port = fn( array $p ) => $p['scheme'] . '://' . $p['host'] . ( $p['path'] ?? '' ) . ( isset( $p['query'] ) ? '?' . $p['query'] : '' );

		foreach ( $allowed as $candidate ) {
			$candidate_parts = \wp_parse_url( $candidate );

			if ( \is_array( $candidate_parts ) && isset( $candidate_parts['scheme'], $candidate_parts['host'] ) && $without_port( $candidate_parts ) === $without_port( $parts ) ) {
				return true;
			}
		}

		return false;
	}
}
