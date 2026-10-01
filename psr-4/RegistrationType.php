<?php
/**
 * Registration type
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Registration type enum
 *
 * How a client became known.
 */
enum RegistrationType: string {
	/**
	 * Registered via Dynamic Client Registration (RFC 7591).
	 */
	case Dcr = 'dcr';

	/**
	 * Identified by a Client ID Metadata Document.
	 */
	case Cimd = 'cimd';

	/**
	 * Label.
	 *
	 * @return string
	 */
	public function label(): string {
		return match ( $this ) {
			self::Dcr  => \__( 'Automatic', 'solvebeam-oauth-server' ),
			self::Cimd => \__( 'Published identity', 'solvebeam-oauth-server' ),
		};
	}

	/**
	 * Technical name.
	 *
	 * @return string
	 */
	public function technical_name(): string {
		return match ( $this ) {
			self::Dcr  => \__( 'Dynamic Client Registration (DCR)', 'solvebeam-oauth-server' ),
			self::Cimd => \__( 'Client ID Metadata Document (CIMD)', 'solvebeam-oauth-server' ),
		};
	}
}
