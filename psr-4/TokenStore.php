<?php
/**
 * Token store
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Token store class
 *
 * Authorization codes live in transients: they last two minutes and are used
 * once. Access and refresh tokens live in the tokens table, as SHA-256 hash
 * only, and belong to a grant.
 *
 * Tokens carry a prefix (`solvebeam_oauth_access_token_`,
 * `solvebeam_oauth_refresh_token_`), so bearer tokens of other plugins can be
 * told apart and left alone.
 *
 * @phpstan-import-type Grant from GrantRepository
 */
final class TokenStore {
	/**
	 * Access token lifetime in seconds.
	 */
	public const ACCESS_TOKEN_TTL = \HOUR_IN_SECONDS;

	/**
	 * Refresh token lifetime in seconds.
	 */
	public const REFRESH_TOKEN_TTL = 30 * \DAY_IN_SECONDS;

	/**
	 * Authorization code lifetime in seconds.
	 */
	public const AUTH_CODE_TTL = 2 * \MINUTE_IN_SECONDS;

	/**
	 * Access token prefix.
	 */
	public const ACCESS_TOKEN_PREFIX = 'solvebeam_oauth_access_token_';

	/**
	 * Refresh token prefix.
	 */
	public const REFRESH_TOKEN_PREFIX = 'solvebeam_oauth_refresh_token_';

	/**
	 * Construct.
	 *
	 * @param GrantRepository $grants Grant repository.
	 */
	public function __construct(
		/**
		 * Grant repository.
		 */
		private readonly GrantRepository $grants
	) {
	}

	/**
	 * Random token.
	 *
	 * @param int $bytes Number of random bytes.
	 * @return string Hex encoded token.
	 */
	public static function random_token( int $bytes = 32 ): string {
		return \bin2hex( \random_bytes( $bytes ) );
	}

	/**
	 * Create an authorization code.
	 *
	 * @param array{user_id: int, client_id: string, redirect_uri: string, code_challenge: string, resource: string} $data Code data.
	 * @return string The code.
	 */
	public function create_code( array $data ): string {
		$code = self::random_token();

		\set_transient( 'solvebeam_oauth_authorization_code_' . $this->hash( $code ), $data, self::AUTH_CODE_TTL );

		return $code;
	}

	/**
	 * Consume an authorization code: it can be used only once.
	 *
	 * @param string $code The code.
	 * @return array{user_id: int, client_id: string, redirect_uri: string, code_challenge: string, resource: string}|null
	 */
	public function consume_code( string $code ): ?array {
		$key  = 'solvebeam_oauth_authorization_code_' . $this->hash( $code );
		$data = \get_transient( $key );

		if ( ! \is_array( $data ) ) {
			return null;
		}

		\delete_transient( $key );

		return $data;
	}

	/**
	 * The active grant of an access token.
	 *
	 * @param string $token Access token.
	 * @return Grant|null
	 */
	public function get_access_token( string $token ): ?array {
		return $this->find_grant( $token, 'access' );
	}

	/**
	 * Refresh token rotation: the refresh token is used up, and the grant gets
	 * a fresh access + refresh token pair.
	 *
	 * @param string $token     Refresh token.
	 * @param string $client_id Client ID, must match the grant.
	 * @return array{access_token: string, token_type: string, expires_in: int, refresh_token: string}|null
	 */
	public function refresh( string $token, string $client_id ): ?array {
		global $wpdb;

		$grant = $this->find_grant( $token, 'refresh' );

		if ( null === $grant || $client_id !== $grant['client_id'] ) {
			return null;
		}

		// Only one of two concurrent refreshes with the same token wins.
		$deleted = $wpdb->delete( Database::table( 'tokens' ), array( 'token_hash' => $this->hash( $token ) ) );

		if ( 1 !== $deleted ) {
			return null;
		}

		return $this->issue( (int) $grant['id'] );
	}

	/**
	 * Issues a fresh access + refresh token pair for a grant.
	 *
	 * @param int $grant_id Grant ID.
	 * @return array{access_token: string, token_type: string, expires_in: int, refresh_token: string}
	 */
	public function issue( int $grant_id ): array {
		$access_token  = self::ACCESS_TOKEN_PREFIX . self::random_token();
		$refresh_token = self::REFRESH_TOKEN_PREFIX . self::random_token();

		$this->insert( $grant_id, 'access', $access_token, self::ACCESS_TOKEN_TTL );
		$this->insert( $grant_id, 'refresh', $refresh_token, self::REFRESH_TOKEN_TTL );

		$this->grants->extend( $grant_id, \gmdate( 'Y-m-d H:i:s', \time() + self::REFRESH_TOKEN_TTL ) );

		return array(
			'access_token'  => $access_token,
			'token_type'    => 'Bearer',
			'expires_in'    => self::ACCESS_TOKEN_TTL,
			'refresh_token' => $refresh_token,
		);
	}

	/**
	 * Delete expired tokens.
	 *
	 * @return void
	 */
	public function delete_expired(): void {
		global $wpdb;

		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE expires_at < %s', Database::table( 'tokens' ), \gmdate( 'Y-m-d H:i:s' ) ) );
	}

	/**
	 * Find the active grant of a token.
	 *
	 * @param string $token Token.
	 * @param string $type  Token type: access or refresh.
	 * @return Grant|null
	 */
	private function find_grant( string $token, string $type ): ?array {
		global $wpdb;

		$prefix = 'access' === $type ? self::ACCESS_TOKEN_PREFIX : self::REFRESH_TOKEN_PREFIX;

		if ( ! \str_starts_with( $token, $prefix ) ) {
			return null;
		}

		$now = \gmdate( 'Y-m-d H:i:s' );

		$grant = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT g.id, g.user_id, g.client_id, g.resource, g.last_used_at
				FROM %i t INNER JOIN %i g ON g.id = t.grant_id
				WHERE t.token_hash = %s AND t.type = %s AND t.expires_at > %s AND g.revoked_at IS NULL',
				Database::table( 'tokens' ),
				Database::table( 'grants' ),
				$this->hash( $token ),
				$type,
				$now
			),
			\ARRAY_A
		);

		return \is_array( $grant ) ? $grant : null;
	}

	/**
	 * Insert a token.
	 *
	 * @param int    $grant_id Grant ID.
	 * @param string $type     Token type: access or refresh.
	 * @param string $token    Token.
	 * @param int    $ttl      Lifetime in seconds.
	 * @return void
	 */
	private function insert( int $grant_id, string $type, string $token, int $ttl ): void {
		global $wpdb;

		$wpdb->insert(
			Database::table( 'tokens' ),
			array(
				'grant_id'   => $grant_id,
				'type'       => $type,
				'token_hash' => $this->hash( $token ),
				'created_at' => \gmdate( 'Y-m-d H:i:s' ),
				'expires_at' => \gmdate( 'Y-m-d H:i:s', \time() + $ttl ),
			)
		);
	}

	/**
	 * Tokens are stored as hash only, so a database leak doesn't leak usable
	 * tokens. They are random, so a plain SHA-256 suffices (no password hash).
	 *
	 * @param string $token Token.
	 * @return string
	 */
	private function hash( string $token ): string {
		return \hash( 'sha256', $token );
	}
}
