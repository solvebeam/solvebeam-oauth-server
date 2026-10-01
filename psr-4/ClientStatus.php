<?php
/**
 * Client status
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Client status enum
 */
enum ClientStatus: string {
	/**
	 * Active clients.
	 */
	case Active = 'active';

	/**
	 * Blocked clients can't be authorized; blocking also revokes their grants.
	 */
	case Blocked = 'blocked';

	/**
	 * Label.
	 *
	 * @return string
	 */
	public function label(): string {
		return match ( $this ) {
			self::Active  => \__( 'Active', 'solvebeam-oauth-server' ),
			self::Blocked => \__( 'Blocked', 'solvebeam-oauth-server' ),
		};
	}
}
