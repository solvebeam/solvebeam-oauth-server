<?php
/**
 * Client type
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Client type enum (RFC 6749 §2.1)
 *
 * @link https://www.rfc-editor.org/rfc/rfc6749#section-2.1
 */
enum ClientType: string {
	/**
	 * Public clients can't keep a secret, such as native apps.
	 */
	case Public = 'public';

	/**
	 * Confidential clients have a client secret.
	 */
	case Confidential = 'confidential';
}
