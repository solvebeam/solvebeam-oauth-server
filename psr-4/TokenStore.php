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
 * Refresh tokens rotate: every refresh returns a new refresh token. RFC 9700
 * section 4.14.2 says "the previous refresh token is invalidated", right
 * away. We invalidate it once the client uses a newer refresh token of the
 * same grant instead, a stricter take on the grace period of Auth0 and Okta: a client that
 * loses a refresh response, refreshes twice at once, or doesn't store the
 * new refresh token (Microsoft Copilot Studio, it seems; Entra ID never
 * invalidates refresh tokens on use) keeps its grant. A stolen refresh token
 * still stops working as soon as the client refreshes.
 *
 * @link https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2
 *
 * Tokens carry a prefix (`solvebeam_oauth_access_token_`,
 * `solvebeam_oauth_refresh_token_`), so bearer tokens of other plugins can be
 * told apart and left alone.
 *
 * @phpstan-type TokenRow array{id: string, grant_id: string, type: string, fingerprint: string, created_at: string, expires_at: string, used_at: string|null, superseded_at: string|null, revoked_at: string|null, user_id: string|null, client_id: string|null, client_name: string|null}
 */
final readonly class TokenStore {
	/**
	 * Access token lifetime in seconds.
	 */
	private const ACCESS_TOKEN_TTL = \HOUR_IN_SECONDS;

	/**
	 * Refresh token lifetime in seconds.
	 */
	private const REFRESH_TOKEN_TTL = 30 * \DAY_IN_SECONDS;

	/**
	 * Authorization code lifetime in seconds.
	 */
	private const AUTH_CODE_TTL = 2 * \MINUTE_IN_SECONDS;

	/**
	 * Construct.
	 *
	 * @param GrantRepository $grants Grant repository.
	 */
	public function __construct(
		/**
		 * Grant repository.
		 */
		private GrantRepository $grants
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
	 * Find an access token with its grant, also when it is expired or its
	 * grant is revoked, so the caller can log why it refuses it.
	 *
	 * @param string $token Access token.
	 * @return array{id: string, user_id: string, client_id: string, resource: string, last_used_at: string|null, expires_at: string, revoked_at: string|null}|null
	 */
	public function find_access_token( string $token ): ?array {
		global $wpdb;

		if ( ! \str_starts_with( $token, 'solvebeam_oauth_access_token_' ) ) {
			return null;
		}

		$row = $wpdb->get_row(
			$wpdb->prepare(
				<<<'SQL'
					SELECT g.id, g.user_id, g.client_id, g.resource, g.last_used_at, t.expires_at, g.revoked_at
					FROM %i t INNER JOIN %i g ON g.id = t.grant_id
					WHERE t.token_hash = %s AND t.type = 'access'
					SQL,
				Database::table( 'tokens' ),
				Database::table( 'grants' ),
				$this->hash( $token )
			),
			\ARRAY_A
		);

		return \is_array( $row ) ? $row : null;
	}

	/**
	 * Find a refresh token, also when it is used, expired or its grant is
	 * revoked, so the token endpoint can log why it refuses it.
	 *
	 * @param string $token Refresh token.
	 * @return array{id: string, grant_id: string, client_id: string, expires_at: string, used_at: string|null, superseded_at: string|null, revoked_at: string|null}|null
	 */
	public function find_refresh_token( string $token ): ?array {
		global $wpdb;

		if ( ! \str_starts_with( $token, 'solvebeam_oauth_refresh_token_' ) ) {
			return null;
		}

		$row = $wpdb->get_row(
			$wpdb->prepare(
				<<<'SQL'
					SELECT t.id, t.grant_id, g.client_id, t.expires_at, t.used_at, t.superseded_at, g.revoked_at
					FROM %i t INNER JOIN %i g ON g.id = t.grant_id
					WHERE t.token_hash = %s AND t.type = 'refresh'
					SQL,
				Database::table( 'tokens' ),
				Database::table( 'grants' ),
				$this->hash( $token )
			),
			\ARRAY_A
		);

		return \is_array( $row ) ? $row : null;
	}

	/**
	 * Use a refresh token: it supersedes the older refresh tokens of its
	 * grant, which stop working. The token itself keeps working until a newer
	 * one is used.
	 *
	 * @param int $id       Token ID.
	 * @param int $grant_id Grant ID.
	 * @return bool True on the first use, false when it was used before.
	 */
	public function use_refresh_token( int $id, int $grant_id ): bool {
		global $wpdb;

		$now = \gmdate( 'Y-m-d H:i:s' );

		$wpdb->query(
			$wpdb->prepare(
				<<<'SQL'
					UPDATE %i SET superseded_at = %s
					WHERE grant_id = %d AND type = 'refresh' AND id < %d AND superseded_at IS NULL
					SQL,
				Database::table( 'tokens' ),
				$now,
				$grant_id,
				$id
			)
		);

		$updated = $wpdb->query(
			$wpdb->prepare(
				'UPDATE %i SET used_at = %s WHERE id = %d AND used_at IS NULL',
				Database::table( 'tokens' ),
				$now,
				$id
			)
		);

		return 1 === $updated;
	}

	/**
	 * Issues a fresh access + refresh token pair for a grant.
	 *
	 * @param int $grant_id Grant ID.
	 * @return array{access_token: string, token_type: string, expires_in: int, refresh_token: string}
	 */
	public function issue( int $grant_id ): array {
		$access_token  = 'solvebeam_oauth_access_token_' . self::random_token();
		$refresh_token = 'solvebeam_oauth_refresh_token_' . self::random_token();

		$this->insert( $grant_id, 'access', $access_token, self::ACCESS_TOKEN_TTL );
		$this->insert( $grant_id, 'refresh', $refresh_token, self::REFRESH_TOKEN_TTL );

		$this->grants->extend( $grant_id, \gmdate( 'Y-m-d H:i:s', \time() + self::REFRESH_TOKEN_TTL ) );

		return [
			'access_token'  => $access_token,
			'token_type'    => 'Bearer',
			'expires_in'    => self::ACCESS_TOKEN_TTL,
			'refresh_token' => $refresh_token,
		];
	}

	/**
	 * Short fingerprint of a token: the start of its hash. It identifies a
	 * token in the log, so a refused token can be traced back to when it was
	 * issued, without logging the token itself.
	 *
	 * @param string $token Token.
	 * @return string
	 */
	public function fingerprint( string $token ): string {
		return \substr( $this->hash( $token ), 0, 12 );
	}

	/**
	 * Tokens for the admin, newest first, with their grant and client. Only
	 * the fingerprint of the hash is selected, the same one the log shows.
	 *
	 * @param array{grant_id?: int, type?: string} $filters  Filters.
	 * @param int                                  $per_page Per page.
	 * @param int                                  $page     Page, 1-based.
	 * @return array{items: array<TokenRow>, total: int}
	 */
	public function query( array $filters, int $per_page, int $page ): array {
		global $wpdb;

		$where = [ '1 = 1' ];
		$args  = [];

		if ( ! empty( $filters['grant_id'] ) ) {
			$where[] = 't.grant_id = %d';
			$args[]  = $filters['grant_id'];
		}

		if ( ! empty( $filters['type'] ) ) {
			$where[] = 't.type = %s';
			$args[]  = $filters['type'];
		}

		$where = \implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $where only holds placeholders.
		$items = $wpdb->get_results(
			$wpdb->prepare(
				<<<SQL
					SELECT t.id, t.grant_id, t.type, LEFT(t.token_hash, 12) AS fingerprint, t.created_at, t.expires_at, t.used_at, t.superseded_at,
					  g.revoked_at, g.user_id, g.client_id, c.client_name
					FROM %i t
					LEFT JOIN %i g ON g.id = t.grant_id
					LEFT JOIN %i c ON c.client_id = g.client_id
					WHERE $where
					ORDER BY t.id DESC
					LIMIT %d OFFSET %d
					SQL,
				Database::table( 'tokens' ),
				Database::table( 'grants' ),
				Database::table( 'clients' ),
				...$args,
				...[ $per_page, ( $page - 1 ) * $per_page ]
			),
			\ARRAY_A
		);

		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i t WHERE $where", Database::table( 'tokens' ), ...$args ) );
		// phpcs:enable

		return [
			'items' => $items,
			'total' => $total,
		];
	}

	/**
	 * Number of tokens, by type, optionally of one grant.
	 *
	 * @param int $grant_id Grant ID, or 0 for all grants.
	 * @return array<string, int>
	 */
	public function count_by_type( int $grant_id = 0 ): array {
		global $wpdb;

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT type, COUNT(*) AS total FROM %i WHERE %d = 0 OR grant_id = %d GROUP BY type',
				Database::table( 'tokens' ),
				$grant_id,
				$grant_id
			),
			\ARRAY_A
		);

		return \array_map( intval( ... ), \array_column( $rows, 'total', 'type' ) );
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
			[
				'grant_id'   => $grant_id,
				'type'       => $type,
				'token_hash' => $this->hash( $token ),
				'created_at' => \gmdate( 'Y-m-d H:i:s' ),
				'expires_at' => \gmdate( 'Y-m-d H:i:s', \time() + $ttl ),
			]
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
