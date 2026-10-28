<?php
/**
 * Database
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Database class
 *
 * Custom tables for clients, grants (a user's approval of a client),
 * tokens and the log. Tables are created and upgraded on the fly when the schema version
 * changes, so no activation hook is needed (mu-plugins, Playground).
 */
final class Database {
	/**
	 * Schema version. Bump it after changing schema().
	 */
	private const string VERSION = '4';

	/**
	 * Table name, e.g. `wp_solvebeam_oauth_clients`.
	 *
	 * @param string $name Table name without prefixes: clients, grants, tokens or log.
	 * @return string
	 */
	public static function table( string $name ): string {
		global $wpdb;

		return $wpdb->prefix . 'solvebeam_oauth_' . $name;
	}

	/**
	 * Setup.
	 *
	 * @param TokenStore      $tokens Token store.
	 * @param GrantRepository $grants Grant repository.
	 * @param DatabaseLogger  $log    Log.
	 * @return void
	 */
	public function setup( TokenStore $tokens, GrantRepository $grants, DatabaseLogger $log ): void {
		\add_action( 'plugins_loaded', $this->maybe_upgrade( ... ), 5 );
		\add_action( 'init', $this->schedule_cleanup( ... ) );

		\add_action(
			'solvebeam_oauth_cleanup',
			function () use ( $tokens, $grants, $log ): void {
				$tokens->delete_expired();
				$grants->delete_stale();
				$log->delete_older_than( 7 * \DAY_IN_SECONDS );
			}
		);
	}

	/**
	 * Create or upgrade the tables when the schema version changed.
	 *
	 * @return void
	 */
	private function maybe_upgrade(): void {
		if ( self::VERSION === \get_option( 'solvebeam_oauth_database_version' ) ) {
			return;
		}

		require_once \ABSPATH . 'wp-admin/includes/upgrade.php';

		\dbDelta( $this->schema() );

		\update_option( 'solvebeam_oauth_database_version', self::VERSION );
	}

	/**
	 * Schema, in the format dbDelta() expects: two spaces after PRIMARY KEY,
	 * one column or key per line. Datetimes are UTC.
	 *
	 * - clients: registered via DCR, or via CIMD once a user approved them.
	 *   `metadata` holds the client's full metadata as JSON: the DCR request or
	 *   the CIMD document, unsanitized. `client_name` and `redirect_uris` are
	 *   the validated copies that are used. For CIMD clients, the row doubles
	 *   as cache of the metadata document until `metadata_expires_at`. `client_type` (ClientType) follows from the
	 *   `token_endpoint_auth_method` a DCR client registered with;
	 *   `client_secret_hash` is the SHA-256 hash of a confidential client's
	 *   secret.
	 * - grants: a user's approval of a client, for one resource (RFC 8707),
	 *   or an empty resource for the whole REST API.
	 *   `expires_at` follows the latest refresh token. `scope` is reserved for
	 *   scopes (not yet supported).
	 * - tokens: access and refresh tokens, stored as SHA-256 hash only.
	 *   `used_at` is set when a refresh token is used, `superseded_at` when a
	 *   newer refresh token of the same grant is used, see TokenStore.
	 * - log: PSR-3 log entries, see DatabaseLogger. `message` keeps its
	 *   {placeholders}, `context` is JSON, `request_id` groups the entries of
	 *   one HTTP request.
	 *
	 * @return string
	 */
	private function schema(): string {
		global $wpdb;

		$charset_collate = $wpdb->get_charset_collate();

		$clients = self::table( 'clients' );
		$grants  = self::table( 'grants' );
		$tokens  = self::table( 'tokens' );
		$log     = self::table( 'log' );

		return <<<SQL
			CREATE TABLE $clients (
			  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			  client_id varchar(255) NOT NULL,
			  client_name varchar(255) NOT NULL DEFAULT '',
			  redirect_uris text NOT NULL,
			  metadata longtext DEFAULT NULL,
			  registration_type varchar(20) NOT NULL,
			  client_type varchar(20) NOT NULL DEFAULT 'public',
			  client_secret_hash varchar(255) DEFAULT NULL,
			  status varchar(20) NOT NULL DEFAULT 'active',
			  metadata_expires_at datetime DEFAULT NULL,
			  created_at datetime NOT NULL,
			  PRIMARY KEY  (id),
			  UNIQUE KEY client_id (client_id(191))
			) $charset_collate;
			CREATE TABLE $grants (
			  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			  user_id bigint(20) unsigned NOT NULL,
			  client_id varchar(255) NOT NULL,
			  resource varchar(255) NOT NULL,
			  scope varchar(255) DEFAULT NULL,
			  created_at datetime NOT NULL,
			  last_used_at datetime DEFAULT NULL,
			  expires_at datetime NOT NULL,
			  revoked_at datetime DEFAULT NULL,
			  PRIMARY KEY  (id),
			  KEY user_id (user_id),
			  KEY client_id (client_id(191))
			) $charset_collate;
			CREATE TABLE $tokens (
			  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			  grant_id bigint(20) unsigned NOT NULL,
			  type varchar(20) NOT NULL,
			  token_hash char(64) NOT NULL,
			  created_at datetime NOT NULL,
			  expires_at datetime NOT NULL,
			  used_at datetime DEFAULT NULL,
			  superseded_at datetime DEFAULT NULL,
			  PRIMARY KEY  (id),
			  UNIQUE KEY token_hash (token_hash),
			  KEY grant_id (grant_id),
			  KEY expires_at (expires_at)
			) $charset_collate;
			CREATE TABLE $log (
			  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			  created_at datetime NOT NULL,
			  level varchar(10) NOT NULL,
			  message text NOT NULL,
			  context longtext DEFAULT NULL,
			  request_id char(36) NOT NULL,
			  PRIMARY KEY  (id),
			  KEY created_at (created_at),
			  KEY level (level),
			  KEY request_id (request_id)
			) $charset_collate;
			SQL;
	}

	/**
	 * Schedule the daily cleanup of expired tokens, stale grants and old log
	 * entries.
	 *
	 * @return void
	 */
	private function schedule_cleanup(): void {
		if ( ! \wp_next_scheduled( 'solvebeam_oauth_cleanup' ) ) {
			\wp_schedule_event( \time(), 'daily', 'solvebeam_oauth_cleanup' );
		}
	}
}
