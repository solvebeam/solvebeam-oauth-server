<?php
/**
 * Grant repository
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Grant repository class
 *
 * A grant is a user's approval of a client ("Allow" on the consent screen).
 * Every approval is its own grant, so connecting the same app from two
 * devices gives two grants that can be revoked separately. The tokens of a
 * grant keep rotating; revoking the grant deletes all of them.
 *
 * @phpstan-type Grant array{id: string, user_id: string, client_id: string, resource: string, last_used_at: string|null}
 * @phpstan-type GrantRow array{id: string, user_id: string, client_id: string, client_name: string|null, resource: string, created_at: string, last_used_at: string|null, expires_at: string, revoked_at: string|null}
 */
final class GrantRepository {
	/**
	 * Only write `last_used_at` when it is older than this, in seconds.
	 */
	private const TOUCH_INTERVAL = 5 * \MINUTE_IN_SECONDS;

	/**
	 * Keep revoked and expired grants this long for the admin, in seconds.
	 */
	private const RETENTION = 30 * \DAY_IN_SECONDS;

	/**
	 * Create a grant.
	 *
	 * @param int    $user_id      User ID.
	 * @param string $client_id    Client ID.
	 * @param string $resource_url Resource (RFC 8707).
	 * @return int Grant ID.
	 */
	public function create( int $user_id, string $client_id, string $resource_url ): int {
		global $wpdb;

		$wpdb->insert(
			Database::table( 'grants' ),
			[
				'user_id'    => $user_id,
				'client_id'  => $client_id,
				'resource'   => $resource_url,
				'created_at' => \gmdate( 'Y-m-d H:i:s' ),
				'expires_at' => \gmdate( 'Y-m-d H:i:s' ),
			]
		);

		return (int) $wpdb->insert_id;
	}

	/**
	 * Record that a grant was used, at most once per TOUCH_INTERVAL.
	 *
	 * @param Grant $grant Grant.
	 * @return void
	 */
	public function touch( array $grant ): void {
		global $wpdb;

		if ( null !== $grant['last_used_at'] && $grant['last_used_at'] > \gmdate( 'Y-m-d H:i:s', \time() - self::TOUCH_INTERVAL ) ) {
			return;
		}

		$wpdb->update( Database::table( 'grants' ), [ 'last_used_at' => \gmdate( 'Y-m-d H:i:s' ) ], [ 'id' => (int) $grant['id'] ] );
	}

	/**
	 * Extend a grant to the expiry of its latest refresh token.
	 *
	 * @param int    $grant_id   Grant ID.
	 * @param string $expires_at Expires at, UTC.
	 * @return void
	 */
	public function extend( int $grant_id, string $expires_at ): void {
		global $wpdb;

		$wpdb->update( Database::table( 'grants' ), [ 'expires_at' => $expires_at ], [ 'id' => $grant_id ] );
	}

	/**
	 * Revoke grants. Their tokens are refused from now on, but kept until
	 * they expire, so a client that keeps using them shows up in the log as
	 * revoked instead of as unknown.
	 *
	 * @param array<int> $grant_ids Grant IDs.
	 * @return void
	 */
	public function revoke( array $grant_ids ): void {
		global $wpdb;

		$grant_ids = \array_values( \array_filter( \array_map( intval( ... ), $grant_ids ) ) );

		if ( empty( $grant_ids ) ) {
			return;
		}

		$placeholders = \implode( ',', \array_fill( 0, \count( $grant_ids ), '%d' ) );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $placeholders is a list of %d.
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET revoked_at = %s WHERE revoked_at IS NULL AND id IN ($placeholders)", Database::table( 'grants' ), \gmdate( 'Y-m-d H:i:s' ), ...$grant_ids ) );
		// phpcs:enable
	}

	/**
	 * Revoke all active grants of a client.
	 *
	 * @param string $client_id Client ID.
	 * @return void
	 */
	public function revoke_client( string $client_id ): void {
		global $wpdb;

		$this->revoke( $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM %i WHERE client_id = %s AND revoked_at IS NULL', Database::table( 'grants' ), $client_id ) ) );
	}

	/**
	 * Revoke all active grants of a user.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function revoke_user( int $user_id ): void {
		global $wpdb;

		$this->revoke( $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM %i WHERE user_id = %d AND revoked_at IS NULL', Database::table( 'grants' ), $user_id ) ) );
	}

	/**
	 * Delete grants that were revoked or expired longer than RETENTION ago.
	 * Their tokens expired by then: refresh tokens last RETENTION too.
	 *
	 * @return void
	 */
	public function delete_stale(): void {
		global $wpdb;

		$grants = Database::table( 'grants' );
		$before = \gmdate( 'Y-m-d H:i:s', \time() - self::RETENTION );

		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE revoked_at < %s OR expires_at < %s', $grants, $before, $before ) );
	}

	/**
	 * Delete all grants of a user, for example when the user is deleted.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public function delete_user( int $user_id ): void {
		global $wpdb;

		$wpdb->query(
			$wpdb->prepare(
				'DELETE t FROM %i t INNER JOIN %i g ON g.id = t.grant_id WHERE g.user_id = %d',
				Database::table( 'tokens' ),
				Database::table( 'grants' ),
				$user_id
			)
		);

		$wpdb->delete( Database::table( 'grants' ), [ 'user_id' => $user_id ] );
	}

	/**
	 * Number of active grants, and of the users they belong to.
	 *
	 * @return array{grants: int, users: int}
	 */
	public function count_active(): array {
		global $wpdb;

		$row = $wpdb->get_row(
			$wpdb->prepare( 'SELECT COUNT(*) AS grants, COUNT(DISTINCT user_id) AS users FROM %i WHERE revoked_at IS NULL AND expires_at > %s', Database::table( 'grants' ), \gmdate( 'Y-m-d H:i:s' ) ),
			\ARRAY_A
		);

		return [
			'grants' => (int) ( $row['grants'] ?? 0 ),
			'users'  => (int) ( $row['users'] ?? 0 ),
		];
	}

	/**
	 * One grant for the admin, with the client name.
	 *
	 * @param int $id Grant ID.
	 * @return GrantRow|null
	 */
	public function get( int $id ): ?array {
		global $wpdb;

		$row = $wpdb->get_row(
			$wpdb->prepare(
				<<<'SQL'
					SELECT g.*, c.client_name FROM %i g LEFT JOIN %i c ON c.client_id = g.client_id
					WHERE g.id = %d
					SQL,
				Database::table( 'grants' ),
				Database::table( 'clients' ),
				$id
			),
			\ARRAY_A
		);

		return \is_array( $row ) ? $row : null;
	}

	/**
	 * Grants for the admin, newest first, with the client name.
	 *
	 * @param array{user_id?: int, client_id?: string} $filters  Filters.
	 * @param int                                      $per_page Per page.
	 * @param int                                      $page     Page, 1-based.
	 * @return array{items: array<GrantRow>, total: int}
	 */
	public function query( array $filters, int $per_page, int $page ): array {
		global $wpdb;

		$where = [ '1=1' ];
		$args  = [];

		if ( ! empty( $filters['user_id'] ) ) {
			$where[] = 'g.user_id = %d';
			$args[]  = $filters['user_id'];
		}

		if ( ! empty( $filters['client_id'] ) ) {
			$where[] = 'g.client_id = %s';
			$args[]  = $filters['client_id'];
		}

		$where = \implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $where only holds placeholders.
		$items = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT g.*, c.client_name FROM %i g LEFT JOIN %i c ON c.client_id = g.client_id
				WHERE $where ORDER BY g.created_at DESC, g.id DESC LIMIT %d OFFSET %d",
				Database::table( 'grants' ),
				Database::table( 'clients' ),
				...$args,
				...[ $per_page, ( $page - 1 ) * $per_page ]
			),
			\ARRAY_A
		);

		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i g WHERE $where", Database::table( 'grants' ), ...$args ) );
		// phpcs:enable

		return [
			'items' => $items,
			'total' => $total,
		];
	}
}
