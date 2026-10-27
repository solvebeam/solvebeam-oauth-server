<?php
/**
 * Database logger
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use Psr\Log\AbstractLogger;
use Psr\Log\InvalidArgumentException;
use Psr\Log\LogLevel;
use Stringable;
use Throwable;

/**
 * Database logger class
 *
 * PSR-3 logger that writes to the log table, for the Log page in the admin.
 * Messages are stored with their {placeholders}; interpolate() fills them in
 * on display. All entries of one HTTP request share a request ID.
 *
 * Context values under sensitive keys (codes, tokens, passwords) are redacted
 * and long strings are truncated, whoever logs them.
 *
 * @phpstan-type LogRow array{id: string, created_at: string, level: string, message: string, context: string|null, request_id: string}
 */
final class DatabaseLogger extends AbstractLogger {
	/**
	 * ID of the current HTTP request.
	 *
	 * @var string
	 */
	private string $request_id;

	/**
	 * Construct.
	 */
	public function __construct() {
		$this->request_id = \wp_generate_uuid4();
	}

	/**
	 * Levels, from most to least severe.
	 *
	 * @return array<string>
	 */
	public static function levels(): array {
		return array(
			LogLevel::EMERGENCY,
			LogLevel::ALERT,
			LogLevel::CRITICAL,
			LogLevel::ERROR,
			LogLevel::WARNING,
			LogLevel::NOTICE,
			LogLevel::INFO,
			LogLevel::DEBUG,
		);
	}

	/**
	 * Keys whose values are never stored: authorization codes, PKCE verifiers,
	 * tokens, secrets, passwords and nonces.
	 *
	 * @param string $key Key.
	 * @return bool
	 */
	public static function is_sensitive( string $key ): bool {
		return \in_array(
			\strtolower( $key ),
			array( 'code', 'code_verifier', 'access_token', 'refresh_token', 'client_secret', 'password', 'pwd', '_wpnonce', 'solvebeam_oauth_nonce' ),
			true
		);
	}

	/**
	 * Redacts the sensitive parameters of a query string, or of the query of a
	 * URL.
	 *
	 * @param string $url URL or query string.
	 * @return string
	 */
	public static function redact_query( string $url ): string {
		return (string) \preg_replace_callback(
			'/(^|[?&])([^=&#?]+)=([^&#]*)/',
			fn( array $m ) => $m[1] . $m[2] . '=' . ( self::is_sensitive( \urldecode( $m[2] ) ) ? '[redacted]' : $m[3] ),
			$url
		);
	}

	/**
	 * Logs with an arbitrary level.
	 *
	 * The parameters are untyped and the return type is void, so this
	 * signature is compatible with psr/log 1, 2 and 3: another plugin may have
	 * loaded any of them.
	 *
	 * @param mixed                $level   Level, one of LogLevel.
	 * @param string|Stringable    $message Message, with {placeholders}.
	 * @param array<string, mixed> $context Context.
	 * @return void
	 * @throws InvalidArgumentException For an unknown level.
	 */
	public function log( $level, $message, array $context = array() ): void {
		if ( ! \in_array( $level, self::levels(), true ) ) {
			throw new InvalidArgumentException( \sprintf( 'Unknown log level: %s', \esc_html( \is_scalar( $level ) ? (string) $level : \gettype( $level ) ) ) );
		}

		global $wpdb;

		$wpdb->insert(
			Database::table( 'log' ),
			array(
				'created_at' => \gmdate( 'Y-m-d H:i:s' ),
				'level'      => $level,
				'message'    => \mb_substr( (string) $message, 0, 1000 ),
				'context'    => empty( $context ) ? null : (string) \wp_json_encode( $this->normalize( $context ), \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_PARTIAL_OUTPUT_ON_ERROR ),
				'request_id' => $this->request_id,
			)
		);
	}

	/**
	 * Context value as JSON-safe data: exceptions as class, message and
	 * location, other objects as string or class name, sensitive keys redacted
	 * and long strings truncated.
	 *
	 * @param mixed $value Value.
	 * @param int   $depth Depth.
	 * @return mixed
	 */
	private function normalize( mixed $value, int $depth = 0 ): mixed {
		if ( $value instanceof Throwable ) {
			return array(
				'class'   => $value::class,
				'message' => $value->getMessage(),
				'file'    => $value->getFile() . ':' . $value->getLine(),
			);
		}

		if ( $value instanceof Stringable ) {
			$value = (string) $value;
		}

		if ( \is_object( $value ) ) {
			return $value::class;
		}

		if ( \is_string( $value ) ) {
			return \strlen( $value ) > 4 * \KB_IN_BYTES ? \mb_strcut( $value, 0, 4 * \KB_IN_BYTES ) . '…' : $value;
		}

		if ( ! \is_array( $value ) ) {
			return $value;
		}

		if ( $depth >= 5 ) {
			return '…';
		}

		$result = array();

		foreach ( $value as $key => $item ) {
			$result[ $key ] = \is_string( $key ) && self::is_sensitive( $key ) && '' !== $item ? '[redacted]' : $this->normalize( $item, $depth + 1 );
		}

		return $result;
	}

	/**
	 * Fills in the {placeholders} of a message from its context (PSR-3 §1.2).
	 *
	 * @param string               $message Message.
	 * @param array<string, mixed> $context Context.
	 * @return string
	 */
	public static function interpolate( string $message, array $context ): string {
		$replace = array();

		foreach ( $context as $key => $value ) {
			if ( \is_scalar( $value ) || null === $value ) {
				$replace[ '{' . $key . '}' ] = \is_bool( $value ) ? \var_export( $value, true ) : (string) $value; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- Display of a boolean.
			}
		}

		return \strtr( $message, $replace );
	}

	/**
	 * Log entries for the admin, newest first.
	 *
	 * @param array{level?: string, request_id?: string} $filters  Filters.
	 * @param int                                        $per_page Per page.
	 * @param int                                        $page     Page, 1-based.
	 * @return array{items: array<LogRow>, total: int}
	 */
	public function query( array $filters, int $per_page, int $page ): array {
		global $wpdb;

		$where = array( '1 = 1' );
		$args  = array( Database::table( 'log' ) );

		foreach ( array( 'level', 'request_id' ) as $key ) {
			if ( isset( $filters[ $key ] ) && '' !== $filters[ $key ] ) {
				$where[] = $key . ' = %s';
				$args[]  = $filters[ $key ];
			}
		}

		$where = \implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $where only holds placeholders, filled from $args.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE $where", $args ) );

		$items = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM %i WHERE $where ORDER BY id DESC LIMIT %d OFFSET %d",
				\array_merge( $args, array( $per_page, ( $page - 1 ) * $per_page ) )
			),
			\ARRAY_A
		);
		// phpcs:enable

		return array(
			'items' => $items,
			'total' => $total,
		);
	}

	/**
	 * Number of entries, by level.
	 *
	 * @return array<string, int>
	 */
	public function count_by_level(): array {
		global $wpdb;

		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT level, COUNT(*) AS total FROM %i GROUP BY level', Database::table( 'log' ) ), \ARRAY_A );

		return \array_map( 'intval', \array_column( $rows, 'total', 'level' ) );
	}

	/**
	 * One log entry.
	 *
	 * @param int $id ID.
	 * @return LogRow|null
	 */
	public function get( int $id ): ?array {
		global $wpdb;

		$row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d', Database::table( 'log' ), $id ), \ARRAY_A );

		return \is_array( $row ) ? $row : null;
	}

	/**
	 * Delete all log entries.
	 *
	 * @return void
	 */
	public function clear(): void {
		global $wpdb;

		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Database::table( 'log' ) ) );
	}

	/**
	 * Delete log entries older than the given age.
	 *
	 * @param int $seconds Age in seconds.
	 * @return void
	 */
	public function delete_older_than( int $seconds ): void {
		global $wpdb;

		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %s', Database::table( 'log' ), \gmdate( 'Y-m-d H:i:s', \time() - $seconds ) ) );
	}
}
