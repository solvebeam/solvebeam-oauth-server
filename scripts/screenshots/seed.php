<?php
/**
 * Demo data for the screenshots.
 *
 * Fills the tables of the plugin with fictitious users, clients, connections,
 * tokens and log entries, so the screenshots show a site that is in use. The
 * tables are copied to `{table}_screenshots` first and restored by `clean`,
 * so the data of the development site is kept, and so are the site name and
 * language, which is English while the screenshots are taken. Nothing here talks to
 * another server.
 *
 * Usage, through `wp-env`:
 *
 *     wp eval-file scripts/screenshots/seed.php seed
 *     wp eval-file scripts/screenshots/seed.php clean
 *     wp eval-file scripts/screenshots/seed.php state
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

namespace SolveBeam\WordPressOAuthServer\Screenshots;

use SolveBeam\WordPressOAuthServer\Database;
use SolveBeam\WordPressOAuthServer\SelfCheck;
use WP_CLI;

/**
 * Password of the demo users, only for the consent screen screenshot.
 *
 * @return string
 */
function password(): string {
	return 'screenshots';
}

/**
 * Tables of the plugin.
 *
 * @return string[]
 */
function tables(): array {
	return \array_map( Database::table( ... ), [ 'clients', 'grants', 'tokens', 'log' ] );
}

/**
 * Whether a table exists.
 *
 * @param string $table Table.
 * @return bool
 */
function table_exists( string $table ): bool {
	global $wpdb;

	return $table === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
}

/**
 * Date in the format of the tables, relative to now.
 *
 * @param int $minutes Minutes from now, negative for the past.
 * @return string
 */
function at( int $minutes ): string {
	return \gmdate( 'Y-m-d H:i:s', \time() + $minutes * \MINUTE_IN_SECONDS );
}

/**
 * Set an option and remember the previous value, once, for `clean`.
 *
 * @param string $name  Option name.
 * @param string $value Value.
 * @return void
 */
function set_option( string $name, string $value ): void {
	$previous = (array) \get_option( 'solvebeam_oauth_screenshots_options', [] );

	if ( ! \array_key_exists( $name, $previous ) ) {
		$previous[ $name ] = (string) \get_option( $name, '' );

		\update_option( 'solvebeam_oauth_screenshots_options', $previous, false );
	}

	\update_option( $name, $value );
}

/**
 * Demo users, by login.
 *
 * @return array<string, int>
 */
function demo_users(): array {
	$users = \get_users(
		[
			'meta_key' => 'solvebeam_oauth_screenshots', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
			'fields'   => [ 'ID', 'user_login' ],
		]
	);

	return \array_map( intval( ... ), \array_column( $users, 'ID', 'user_login' ) );
}

/**
 * Seed the demo data.
 *
 * @return void
 */
function seed(): void {
	global $wpdb;

	foreach ( tables() as $table ) {
		$backup = $table . '_screenshots';

		// An interrupted run left a backup: keep it, it holds the real data.
		if ( table_exists( $backup ) ) {
			WP_CLI::log( "Backup {$backup} exists, keeping it." );
		} else {
			$wpdb->query( $wpdb->prepare( 'CREATE TABLE %i LIKE %i', $backup, $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange -- Temporary backup, dropped by `clean`.
			$wpdb->query( $wpdb->prepare( 'INSERT INTO %i SELECT * FROM %i', $backup, $table ) );

			WP_CLI::log( "Backed up {$table} to {$backup}." );
		}

		// Truncate, so the IDs start at 1 again.
		$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', $table ) );
	}

	// Screenshots in English, also the consent screen, which uses the site language.
	set_option( 'WPLANG', '' );
	set_option( 'blogname', 'Example Support' );

	$users = [];

	foreach (
		[
			'emma'   => [ 'Emma', 'Johnson' ],
			'liam'   => [ 'Liam', 'Carter' ],
			'olivia' => [ 'Olivia', 'Brown' ],
			'noah'   => [ 'Noah', 'Walker' ],
		] as $login => [ $first_name, $last_name ]
	) {
		$user = \get_user_by( 'login', $login );

		$user_id = false === $user ? \wp_insert_user(
			[
				'user_login'   => $login,
				'user_pass'    => password(),
				'user_email'   => $login . '@example.com',
				'first_name'   => $first_name,
				'last_name'    => $last_name,
				'display_name' => $first_name . ' ' . $last_name,
				'role'         => 'editor',
				'meta_input'   => [ 'solvebeam_oauth_screenshots' => '1' ],
			]
		) : $user->ID;

		if ( \is_wp_error( $user_id ) ) {
			WP_CLI::error( $user_id );
		}

		$users[ $login ] = $user_id;

		WP_CLI::log( "User {$login}: {$user_id}." );
	}

	$freescout = \rest_url( 'solvebeam-mcp-server-for-freescout/v1/mcp' );
	$adapter   = \rest_url( 'mcp/mcp-adapter-default-server' );

	$clients = [
		'claude'    => [
			'client_id'           => 'https://claude.ai/oauth/mcp-oauth-client-metadata',
			'client_name'         => 'Claude',
			'redirect_uris'       => [ 'https://claude.ai/api/mcp/auth_callback' ],
			'registration_type'   => 'cimd',
			'client_type'         => 'public',
			'auth_method'         => 'none',
			'status'              => 'active',
			'created_at'          => at( -12 * 24 * 60 ),
			// Cached, so the consent screen doesn't fetch the document.
			'metadata_expires_at' => at( 24 * 60 ),
		],
		'code'      => [
			'client_id'         => 'solvebeam_oauth_client_3f9c2a7e51d04b8a6c1e',
			'client_name'       => 'Claude Code',
			'redirect_uris'     => [ 'http://localhost:53682/callback' ],
			'registration_type' => 'dcr',
			'client_type'       => 'public',
			'auth_method'       => 'none',
			'status'            => 'active',
			'created_at'        => at( -9 * 24 * 60 ),
		],
		'copilot'   => [
			'client_id'         => 'solvebeam_oauth_client_a41d7b0c9e2f6358d7ba',
			// Copilot Studio sends no client_name, so it's named after its host.
			'client_name'       => 'global.consent.azure-apim.net',
			'redirect_uris'     => [ 'https://global.consent.azure-apim.net/redirect/cr6b2-5ffreescout-20support' ],
			'registration_type' => 'dcr',
			'client_type'       => 'public',
			'auth_method'       => 'none',
			'status'            => 'active',
			'created_at'        => at( -6 * 24 * 60 ),
		],
		'blocked'   => [
			'client_id'         => 'solvebeam_oauth_client_7e0b5d2c84a19f63e0c4',
			'client_name'       => 'Unknown agent',
			'redirect_uris'     => [ 'https://agent.example.net/oauth/callback' ],
			'registration_type' => 'dcr',
			'client_type'       => 'public',
			'auth_method'       => 'none',
			'status'            => 'blocked',
			'created_at'        => at( -4 * 24 * 60 ),
		],
		'chatgpt'   => [
			'client_id'         => 'solvebeam_oauth_client_c58e1f3a6b7d02e94a1f',
			'client_name'       => 'ChatGPT',
			'redirect_uris'     => [ 'https://chatgpt.com/connector_platform_oauth_redirect' ],
			'registration_type' => 'dcr',
			'client_type'       => 'confidential',
			'auth_method'       => 'client_secret_post',
			'status'            => 'active',
			'created_at'        => at( -3 * 24 * 60 ),
		],
		'inspector' => [
			'client_id'         => 'solvebeam_oauth_client_0d6a9c4e2b8f17a35c9e',
			'client_name'       => 'MCP Inspector',
			'redirect_uris'     => [ 'http://localhost:6274/oauth/callback' ],
			'registration_type' => 'dcr',
			'client_type'       => 'public',
			'auth_method'       => 'none',
			'status'            => 'active',
			'created_at'        => at( -2 * 24 * 60 ),
		],
	];

	foreach ( $clients as $client ) {
		$metadata = [
			'client_name'                => $client['client_name'],
			'redirect_uris'              => $client['redirect_uris'],
			'grant_types'                => [ 'authorization_code', 'refresh_token' ],
			'response_types'             => [ 'code' ],
			'token_endpoint_auth_method' => $client['auth_method'],
		];

		if ( 'cimd' === $client['registration_type'] ) {
			$metadata = [ 'client_id' => $client['client_id'] ] + $metadata;
		}

		$wpdb->insert(
			Database::table( 'clients' ),
			[
				'client_id'           => $client['client_id'],
				'client_name'         => $client['client_name'],
				'redirect_uris'       => \wp_json_encode( $client['redirect_uris'] ),
				'metadata'            => \wp_json_encode( $metadata, \JSON_UNESCAPED_SLASHES ),
				'registration_type'   => $client['registration_type'],
				'client_type'         => $client['client_type'],
				'client_secret_hash'  => 'confidential' === $client['client_type'] ? \hash( 'sha256', \wp_generate_password( 32, false ) ) : null,
				'status'              => $client['status'],
				'metadata_expires_at' => $client['metadata_expires_at'] ?? null,
				'created_at'          => $client['created_at'],
			]
		);

		WP_CLI::log( "Client {$client['client_name']}: {$client['client_id']}." );
	}

	/*
	 * Connections, oldest first. `refreshed` is when the client last
	 * exchanged a refresh token, in minutes ago: the connection expires 30
	 * days after that.
	 */
	$grants = [
		'emma_claude_old' => [ 'emma', 'claude', $freescout, -14 * 24 * 60, -13 * 24 * 60, -13 * 24 * 60 ],
		'emma_claude'     => [ 'emma', 'claude', $freescout, -12 * 24 * 60, -5, -11 ],
		'liam_claude'     => [ 'liam', 'claude', $freescout, -10 * 24 * 60, -2 * 60, -2 * 60 - 20 ],
		'emma_code'       => [ 'emma', 'code', $freescout, -9 * 24 * 60, -26 * 60, -26 * 60 - 40 ],
		'olivia_copilot'  => [ 'olivia', 'copilot', '', -6 * 24 * 60, -20, -21 ],
		'noah_chatgpt'    => [ 'noah', 'chatgpt', $adapter, -3 * 24 * 60, -3 * 60, -3 * 60 - 30 ],
		'noah_inspector'  => [ 'noah', 'inspector', $freescout, -2 * 24 * 60, -47 * 60, -47 * 60 ],
	];

	$revoked = [
		'emma_claude_old' => -12 * 24 * 60,
		'noah_inspector'  => -46 * 60,
	];

	$grant_ids = [];
	$tokens    = [];

	foreach ( $grants as $key => [ $login, $client, $resource, $created, $last_used, $refreshed ] ) {
		$wpdb->insert(
			Database::table( 'grants' ),
			[
				'user_id'      => $users[ $login ],
				'client_id'    => $clients[ $client ]['client_id'],
				'resource'     => $resource,
				'created_at'   => at( $created ),
				'last_used_at' => at( $last_used ),
				'expires_at'   => at( $refreshed + 30 * 24 * 60 ),
				'revoked_at'   => isset( $revoked[ $key ] ) ? at( $revoked[ $key ] ) : null,
			]
		);

		$grant_ids[ $key ] = (int) $wpdb->insert_id;

		WP_CLI::log( "Connection {$key}: {$grant_ids[ $key ]}." );

		/*
		 * The tokens of the latest exchange. Emma's Claude connection also
		 * gets the two exchanges before it, to show every token status.
		 */
		$exchanges = 'emma_claude' === $key ? [ -131, -71, -11 ] : [ $refreshed ];

		foreach ( $exchanges as $index => $issued ) {
			$next = $exchanges[ $index + 1 ] ?? null;
			$then = $exchanges[ $index + 2 ] ?? null;

			foreach ( [ 'access', 'refresh' ] as $type ) {
				$hash = \hash( 'sha256', \wp_generate_password( 64, false ) );

				$wpdb->insert(
					Database::table( 'tokens' ),
					[
						'grant_id'      => $grant_ids[ $key ],
						'type'          => $type,
						'token_hash'    => $hash,
						'created_at'    => at( $issued ),
						'expires_at'    => at( $issued + ( 'access' === $type ? 60 : 30 * 24 * 60 ) ),
						// A refresh token is used for the next exchange, and superseded when the one after it uses the newer one.
						'used_at'       => 'refresh' === $type && null !== $next ? at( $next ) : null,
						'superseded_at' => 'refresh' === $type && null !== $then ? at( $then ) : null,
					]
				);

				$tokens[ $key ][] = [
					'type'        => $type,
					'issued'      => $issued,
					'fingerprint' => \substr( $hash, 0, 12 ),
				];
			}
		}
	}

	/*
	 * The status checks, before the log entries: their requests to the site
	 * itself are logged too, and the demo log starts after them. In English,
	 * the dashboard shows the labels as stored.
	 */
	\switch_to_locale( 'en_US' );

	$result = ( new SelfCheck() )->run();

	\restore_previous_locale();

	foreach ( $result['checks'] as $check ) {
		WP_CLI::log( "Check {$check['label']}: {$check['status']}." );
	}

	$wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', Database::table( 'log' ) ) );

	seed_log( $clients, $grant_ids, $tokens, $users, $freescout );

	WP_CLI::success( 'Seeded the demo data.' );
}

/**
 * Seed the log with the requests of the last hour.
 *
 * @param array<string, array<string, mixed>> $clients   Clients.
 * @param array<string, int>                  $grant_ids Connection IDs.
 * @param array<string, array<int, array>>    $tokens    Tokens per connection.
 * @param array<string, int>                  $users     Users.
 * @param string                              $freescout MCP server URL.
 * @return void
 */
function seed_log( array $clients, array $grant_ids, array $tokens, array $users, string $freescout ): void {
	global $wpdb;

	$rest_prefix = (string) \wp_parse_url( \rest_url(), \PHP_URL_PATH );
	$mcp_path    = (string) \wp_parse_url( $freescout, \PHP_URL_PATH );
	$oauth_path  = $rest_prefix . 'solvebeam-oauth/v1';

	$fingerprint = static fn( string $key, string $type, int $issued ) => \current(
		\array_filter( $tokens[ $key ], fn( $token ) => $type === $token['type'] && $issued === $token['issued'] )
	)['fingerprint'];

	$claude_ua = 'Claude-User';
	$claude_ip = '203.0.113.24';

	$mcp_headers = [
		'Accept'               => 'application/json, text/event-stream',
		'Content-Type'         => 'application/json',
		'MCP-Protocol-Version' => '2025-11-25',
	];

	/*
	 * Requests: minutes ago, method, path, status, request context and the
	 * entries logged while handling the request, which come first.
	 */
	$requests = [
		[
			-58,
			'GET',
			'/.well-known/oauth-authorization-server',
			404,
			[
				'ip'         => '198.51.100.73',
				'user_agent' => 'Mozilla/5.0 (compatible; scanner/2.1)',
			],
			[],
		],
		[
			-21,
			'POST',
			$oauth_path . '/token',
			200,
			[
				'ip'              => '20.190.141.36',
				'request_headers' => [ 'Content-Type' => 'application/x-www-form-urlencoded' ],
				'request_body'    => [ 'grant_type' => 'refresh_token' ],
			],
			[
				[
					'info',
					'Issued tokens to client {client_id} for grant {grant_id}.',
					[
						'client_id'            => $clients['copilot']['client_id'],
						'grant_id'             => $grant_ids['olivia_copilot'],
						'access_token_issued'  => $fingerprint( 'olivia_copilot', 'access', -21 ),
						'refresh_token_issued' => $fingerprint( 'olivia_copilot', 'refresh', -21 ),
					],
				],
			],
		],
		[
			-20,
			'POST',
			$mcp_path,
			200,
			[
				'ip'              => '20.190.141.36',
				'user_id'         => $users['olivia'],
				'request_headers' => $mcp_headers,
			],
			[],
		],
		[
			-16,
			'GET',
			$oauth_path . '/authorize',
			400,
			[
				'ip'         => '198.51.100.12',
				'user_agent' => 'python-httpx/0.28.1',
			],
			[
				[
					'notice',
					'Authorization request refused: {reason}.',
					[
						'reason'       => 'unknown or blocked client',
						'client_id'    => $clients['blocked']['client_id'],
						'redirect_uri' => $clients['blocked']['redirect_uris'][0],
					],
				],
			],
		],
		[
			-11,
			'POST',
			$mcp_path,
			401,
			[
				'ip'               => $claude_ip,
				'user_agent'       => $claude_ua,
				'request_headers'  => $mcp_headers,
				'response_headers' => [ 'WWW-Authenticate' => 'Bearer error="invalid_token", resource_metadata="' . \rest_url( 'solvebeam-oauth/v1/oauth-protected-resource/solvebeam-mcp-server-for-freescout/v1/mcp' ) . '"' ],
				'response_error'   => [
					'code'    => 'solvebeam_oauth_invalid_token',
					'message' => 'The access token is invalid or expired.',
					'data'    => [ 'status' => 401 ],
				],
			],
			[
				[
					'notice',
					'Access token {token} refused: {reason}.',
					[
						'reason'    => 'expired at ' . at( -11 ) . ' UTC',
						'token'     => $fingerprint( 'emma_claude', 'access', -71 ),
						'client_id' => $clients['claude']['client_id'],
						'user_id'   => $users['emma'],
						'grant_id'  => $grant_ids['emma_claude'],
					],
				],
			],
		],
		[
			-11,
			'POST',
			$oauth_path . '/token',
			200,
			[
				'ip'              => $claude_ip,
				'user_agent'      => $claude_ua,
				'request_headers' => [ 'Content-Type' => 'application/x-www-form-urlencoded' ],
				'request_body'    => [
					'grant_type' => 'refresh_token',
					'client_id'  => $clients['claude']['client_id'],
				],
			],
			[
				[
					'info',
					'Issued tokens to client {client_id} for grant {grant_id}.',
					[
						'client_id'            => $clients['claude']['client_id'],
						'grant_id'             => $grant_ids['emma_claude'],
						'access_token_issued'  => $fingerprint( 'emma_claude', 'access', -11 ),
						'refresh_token_issued' => $fingerprint( 'emma_claude', 'refresh', -11 ),
					],
				],
			],
		],
	];

	foreach ( [ -11, -9, -8, -5 ] as $minutes ) {
		$requests[] = [
			$minutes,
			'POST',
			$mcp_path,
			200,
			[
				'ip'              => $claude_ip,
				'user_agent'      => $claude_ua,
				'user_id'         => $users['emma'],
				'request_headers' => $mcp_headers,
			],
			[],
		];
	}

	\usort( $requests, fn( $a, $b ) => $a[0] <=> $b[0] );

	$count = \count( $requests );

	WP_CLI::log( "Logging {$count} requests." );

	foreach ( $requests as $index => [ $minutes, $method, $path, $status, $context, $entries ] ) {
		$request_id = \wp_generate_uuid4();
		$created_at = at( $minutes );

		$level = match ( true ) {
			$status >= 500 => 'error',
			$status >= 400 => 'warning',
			default        => 'info',
		};

		$entries[] = [
			$level,
			'{method} {path} {status}',
			[
				'method'      => $method,
				'path'        => $path,
				'status'      => $status,
				'url'         => $path,
				'rest_route'  => \str_starts_with( $path, $rest_prefix ) ? '/' . \substr( $path, \strlen( $rest_prefix ) ) : null,
				'duration_ms' => \wp_rand( 40, 180 ),
			] + $context,
		];

		foreach ( $entries as [ $entry_level, $message, $entry_context ] ) {
			$wpdb->insert(
				Database::table( 'log' ),
				[
					'created_at' => $created_at,
					'level'      => $entry_level,
					'message'    => $message,
					'context'    => \wp_json_encode( \array_filter( $entry_context, fn( $value ) => null !== $value ), \JSON_UNESCAPED_SLASHES ),
					'request_id' => $request_id,
				]
			);
		}

		WP_CLI::log( \sprintf( '[%d/%d] %s %s %d: %d entries.', $index + 1, $count, $method, $path, $status, \count( $entries ) ) );
	}
}

/**
 * Remove the demo data and restore the tables.
 *
 * @return void
 */
function clean(): void {
	global $wpdb;

	require_once \ABSPATH . 'wp-admin/includes/user.php';

	foreach ( demo_users() as $login => $user_id ) {
		\wp_delete_user( $user_id );

		WP_CLI::log( "Deleted user {$login}." );
	}

	foreach ( tables() as $table ) {
		$backup = $table . '_screenshots';

		if ( ! table_exists( $backup ) ) {
			WP_CLI::log( "No backup of {$table}, skipped." );

			continue;
		}

		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $table ) );
		$wpdb->query( $wpdb->prepare( 'INSERT INTO %i SELECT * FROM %i', $table, $backup ) );
		$wpdb->query( $wpdb->prepare( 'DROP TABLE %i', $backup ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange -- The backup of `seed`.

		WP_CLI::log( "Restored {$table}." );
	}

	foreach ( (array) \get_option( 'solvebeam_oauth_screenshots_options', [] ) as $name => $value ) {
		\update_option( $name, $value );

		WP_CLI::log( "Restored option {$name}: {$value}." );
	}

	\delete_option( 'solvebeam_oauth_screenshots_options' );

	// The checks of the seed, the next visit runs them again.
	\delete_transient( 'solvebeam_oauth_self_check' );

	WP_CLI::success( 'Removed the demo data.' );
}

/**
 * Print the state the screenshots need, as JSON.
 *
 * @return void
 */
function state(): void {
	global $wpdb;

	$user = \get_user_by( 'login', 'emma' );

	$grant_id = false === $user ? null : $wpdb->get_var(
		$wpdb->prepare(
			'SELECT id FROM %i WHERE user_id = %d AND client_id = %s AND revoked_at IS NULL',
			Database::table( 'grants' ),
			$user->ID,
			'https://claude.ai/oauth/mcp-oauth-client-metadata'
		)
	);

	echo \wp_json_encode(
		[
			'home'     => \home_url( '/' ),
			'grant_id' => null === $grant_id ? null : (int) $grant_id,
			'user'     => 'emma',
			'password' => password(),
			'resource' => \rest_url( 'solvebeam-mcp-server-for-freescout/v1/mcp' ),
		],
		\JSON_UNESCAPED_SLASHES
	) . "\n";
}

match ( $args[0] ?? '' ) {
	'seed'  => seed(),
	'clean' => clean(),
	'state' => state(),
	default => WP_CLI::error( 'Usage: wp eval-file seed.php seed|clean|state' ),
};
