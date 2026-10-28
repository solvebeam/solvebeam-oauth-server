<?php
/**
 * Client repository
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use Psr\Log\LoggerInterface;

/**
 * Client repository class
 *
 * OAuth clients: registered via DCR, or identified by a Client ID Metadata
 * Document. CIMD clients are stored once a user approved them, so they show up
 * in the admin and can be blocked. Their row is also the cache of the
 * document: until `metadata_expires_at`, it isn't fetched again. Clients that
 * nobody approved are never stored, so calling /authorize with arbitrary
 * client IDs can't fill the table.
 *
 * @phpstan-type Client array{client_name: string, redirect_uris: array<string>, metadata: array<string, mixed>}
 * @phpstan-type ClientRow array{id: string, client_id: string, client_name: string, redirect_uris: string, metadata: string|null, registration_type: string, client_type: string, status: string, metadata_expires_at: string|null, created_at: string, active_grants: string}
 */
final class ClientRepository {
	/**
	 * When the metadata documents fetched during this request expire, by
	 * client ID, for save().
	 *
	 * @var array<string, string>
	 */
	private array $metadata_expires_at = [];

	/**
	 * Construct.
	 *
	 * @param LoggerInterface $logger Logger.
	 */
	public function __construct(
		/**
		 * Logger.
		 */
		private readonly LoggerInterface $logger
	) {
	}

	/**
	 * Looks up a client: an https URL is a Client ID Metadata Document (the
	 * preferred mechanism in the MCP spec); anything else was registered via DCR.
	 * Blocked clients are not returned.
	 *
	 * @param string $client_id Client ID.
	 * @return Client|null
	 */
	public function get( string $client_id ): ?array {
		$row = $this->find( $client_id );

		if ( null !== $row && ClientStatus::Blocked->value === $row['status'] ) {
			return null;
		}

		if ( \str_starts_with( $client_id, 'https://' ) ) {
			return $this->get_metadata_document_client( $client_id, $row );
		}

		return null === $row ? null : $this->to_client( $row );
	}

	/**
	 * A CIMD client: from its row while the metadata is fresh, otherwise
	 * fetched again, and then the row of an approved client is refreshed too
	 * (a new name or redirect URI).
	 *
	 * @param string                                                                                                         $client_id Client ID, the URL of the metadata document.
	 * @param array{client_id: string, client_name: string, redirect_uris: string, metadata: string|null, client_type: string, client_secret_hash: string|null, status: string, metadata_expires_at: string|null}|null $row       Stored row, if approved before.
	 * @return Client|null
	 */
	private function get_metadata_document_client( string $client_id, ?array $row ): ?array {
		if ( null !== $row && null !== $row['metadata_expires_at'] && $row['metadata_expires_at'] > \gmdate( 'Y-m-d H:i:s' ) ) {
			return $this->to_client( $row );
		}

		$client = $this->fetch_metadata_document( $client_id );

		if ( null !== $client && null !== $row ) {
			$this->save( $client_id, $client, RegistrationType::Cimd );
		}

		return $client;
	}

	/**
	 * Client from a stored row.
	 *
	 * @param array{client_name: string, redirect_uris: string, metadata: string|null} $row Row.
	 * @return Client
	 */
	private function to_client( array $row ): array {
		return [
			'client_name'   => $row['client_name'],
			'redirect_uris' => (array) \json_decode( $row['redirect_uris'], true ),
			'metadata'      => (array) \json_decode( (string) $row['metadata'], true ),
		];
	}

	/**
	 * Find the stored row of a client.
	 *
	 * @param string $client_id Client ID.
	 * @return array{client_id: string, client_name: string, redirect_uris: string, metadata: string|null, client_type: string, client_secret_hash: string|null, status: string, metadata_expires_at: string|null}|null
	 */
	public function find( string $client_id ): ?array {
		global $wpdb;

		$row = $wpdb->get_row(
			$wpdb->prepare( 'SELECT client_id, client_name, redirect_uris, metadata, client_type, client_secret_hash, status, metadata_expires_at FROM %i WHERE client_id = %s', Database::table( 'clients' ), $client_id ),
			\ARRAY_A
		);

		return \is_array( $row ) ? $row : null;
	}

	/**
	 * Authenticates a client at the token endpoint. Every client there is
	 * stored: registered via DCR, or a CIMD client a user approved. The
	 * method must fit the client type: none for a public client, one of the
	 * secret methods for a confidential client. RFC 6749 §2.3.1 requires
	 * Basic for every client with a secret, so both secret methods are
	 * accepted, whichever the client registered.
	 *
	 * @param ClientCredentials $credentials Client credentials.
	 * @return void
	 * @throws OAuthException When the client doesn't authenticate.
	 */
	public function authenticate( ClientCredentials $credentials ): void {
		$client_id = $credentials->client_id;
		$row       = $this->find( $client_id );
		$type      = ClientType::from( $row['client_type'] ?? ClientType::Public->value );

		$reason = match ( true ) {
			'' === $client_id => 'the client sent no client_id',
			null === $row => \sprintf( 'client "%s" is unknown: never registered or approved, or deleted', $client_id ),
			ClientStatus::Blocked->value === $row['status'] => \sprintf( 'client "%s" is blocked', $client_id ),
			$type !== $credentials->method->client_type() => \sprintf( 'client "%s" is %s, but authenticated with %s', $client_id, $type->value, $credentials->method->value ),
			ClientType::Confidential === $type && ! \hash_equals( (string) $row['client_secret_hash'], $this->hash_secret( $credentials->client_secret ) ) => \sprintf( 'the client_secret of client "%s" is wrong', $client_id ),
			default => null,
		};

		if ( null !== $reason ) {
			throw OAuthException::invalid_client( $reason, $credentials->method );
		}
	}

	/**
	 * Client secrets are random, like tokens, so a plain SHA-256 suffices
	 * (no password hash).
	 *
	 * @param string $client_secret Client secret.
	 * @return string
	 */
	private function hash_secret( string $client_secret ): string {
		return \hash( 'sha256', $client_secret );
	}

	/**
	 * Save a client: insert, or update name and redirect URIs. For a CIMD
	 * client, also when its metadata document, fetched during this request,
	 * expires. A client secret makes a new client confidential; it's stored
	 * as hash only.
	 *
	 * @param string           $client_id         Client ID.
	 * @param Client           $client            Client.
	 * @param RegistrationType $registration_type Registration type.
	 * @param string|null      $client_secret     Client secret of a new confidential client.
	 * @return void
	 */
	public function save( string $client_id, array $client, RegistrationType $registration_type, ?string $client_secret = null ): void {
		global $wpdb;

		$data = [
			'client_name'   => $client['client_name'],
			'redirect_uris' => (string) \wp_json_encode( \array_values( $client['redirect_uris'] ) ),
		];

		// Never overwrite stored metadata with nothing.
		if ( ! empty( $client['metadata'] ) ) {
			$data['metadata'] = (string) \wp_json_encode( $client['metadata'] );
		}

		if ( isset( $this->metadata_expires_at[ $client_id ] ) ) {
			$data['metadata_expires_at'] = $this->metadata_expires_at[ $client_id ];
		}

		if ( null !== $this->find( $client_id ) ) {
			$wpdb->update( Database::table( 'clients' ), $data, [ 'client_id' => $client_id ] );

			return;
		}

		if ( null !== $client_secret ) {
			$data['client_type']        = ClientType::Confidential->value;
			$data['client_secret_hash'] = $this->hash_secret( $client_secret );
		}

		$wpdb->insert(
			Database::table( 'clients' ),
			$data + [
				'client_id'         => $client_id,
				'registration_type' => $registration_type->value,
				'created_at'        => \gmdate( 'Y-m-d H:i:s' ),
			]
		);
	}

	/**
	 * Set the status of a client.
	 *
	 * @param string       $client_id Client ID.
	 * @param ClientStatus $status    Status.
	 * @return void
	 */
	public function set_status( string $client_id, ClientStatus $status ): void {
		global $wpdb;

		$wpdb->update( Database::table( 'clients' ), [ 'status' => $status->value ], [ 'client_id' => $client_id ] );
	}

	/**
	 * Delete a client.
	 *
	 * @param string $client_id Client ID.
	 * @return void
	 */
	public function delete( string $client_id ): void {
		global $wpdb;

		$wpdb->delete( Database::table( 'clients' ), [ 'client_id' => $client_id ] );
	}

	/**
	 * Number of clients, by status.
	 *
	 * @return array<string, int>
	 */
	public function count_by_status(): array {
		global $wpdb;

		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT status, COUNT(*) AS total FROM %i GROUP BY status', Database::table( 'clients' ) ), \ARRAY_A );

		return \array_map( intval( ... ), \array_column( $rows, 'total', 'status' ) );
	}

	/**
	 * One client for the admin, with its number of active grants.
	 *
	 * @param string $client_id Client ID.
	 * @return ClientRow|null
	 */
	public function get_row( string $client_id ): ?array {
		global $wpdb;

		$row = $wpdb->get_row(
			$wpdb->prepare(
				<<<'SQL'
					SELECT c.*, (SELECT COUNT(*) FROM %i g WHERE g.client_id = c.client_id AND g.revoked_at IS NULL AND g.expires_at > %s) AS active_grants
					FROM %i c WHERE c.client_id = %s
					SQL,
				Database::table( 'grants' ),
				\gmdate( 'Y-m-d H:i:s' ),
				Database::table( 'clients' ),
				$client_id
			),
			\ARRAY_A
		);

		return \is_array( $row ) ? $row : null;
	}

	/**
	 * Clients for the admin, with their number of active grants.
	 *
	 * @param int $per_page Per page.
	 * @param int $page     Page, 1-based.
	 * @return array{items: array<ClientRow>, total: int}
	 */
	public function query( int $per_page, int $page ): array {
		global $wpdb;

		$clients = Database::table( 'clients' );
		$grants  = Database::table( 'grants' );

		$items = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT c.*, (SELECT COUNT(*) FROM %i g WHERE g.client_id = c.client_id AND g.revoked_at IS NULL AND g.expires_at > %s) AS active_grants
				FROM %i c ORDER BY c.created_at DESC, c.id DESC LIMIT %d OFFSET %d',
				$grants,
				\gmdate( 'Y-m-d H:i:s' ),
				$clients,
				$per_page,
				( $page - 1 ) * $per_page
			),
			\ARRAY_A
		);

		return [
			'items' => $items,
			'total' => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $clients ) ),
		];
	}

	/**
	 * Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
	 * the client_id is an https URL serving the client's metadata as JSON, so
	 * nothing needs to be registered. How long the document may be cached is
	 * kept for save().
	 *
	 * @param string $url Client ID, the URL of the metadata document.
	 * @return Client|null
	 */
	private function fetch_metadata_document( string $url ): ?array {
		// The client_id column holds at most 255 characters.
		if ( \strlen( $url ) > 255 || '' === \trim( (string) \wp_parse_url( $url, \PHP_URL_PATH ), '/' ) ) {
			$this->logger->notice( 'Client ID {client_id} is not a valid metadata document URL: too long or without path.', [ 'client_id' => $url ] );

			return null;
		}

		// wp_safe_remote_get() refuses private and loopback addresses (SSRF). No
		// redirects, a short timeout and a small size cap limit abuse further.
		$response = \wp_safe_remote_get(
			$url,
			[
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 10 * \KB_IN_BYTES,
				'headers'             => [ 'Accept' => 'application/json' ],
			]
		);

		if ( \is_wp_error( $response ) ) {
			$this->logger->warning(
				'Could not fetch the client metadata document {client_id}: {error}',
				[
					'client_id' => $url,
					'error'     => $response->get_error_message(),
				]
			);

			return null;
		}

		$status = (int) \wp_remote_retrieve_response_code( $response );

		if ( 200 !== $status ) {
			$this->logger->warning(
				'The client metadata document {client_id} returned HTTP {status}.',
				[
					'client_id' => $url,
					'status'    => $status,
					'body'      => \wp_remote_retrieve_body( $response ),
				]
			);

			return null;
		}

		$body          = \wp_remote_retrieve_body( $response );
		$document      = \json_decode( $body, true );
		$redirect_uris = $document['redirect_uris'] ?? null;

		$reason = match ( true ) {
			! \is_array( $document )                       => 'not a JSON object',
			( $document['client_id'] ?? null ) !== $url     => 'its client_id does not match the URL',
			! \is_string( $document['client_name'] ?? null ) => 'client_name is missing',
			! \is_array( $redirect_uris ) || empty( $redirect_uris ) => 'redirect_uris is missing',
			\count( $redirect_uris ) !== \count( \array_filter( $redirect_uris, RedirectUri::is_valid( ... ) ) ) => 'redirect_uris contains an invalid URI',
			default                                        => null,
		};

		if ( null !== $reason ) {
			$this->logger->warning(
				'The client metadata document {client_id} is invalid: {reason}.',
				[
					'client_id' => $url,
					'reason'    => $reason,
					'body'      => $body,
				]
			);

			return null;
		}

		$client = [
			'client_name'   => \sanitize_text_field( $document['client_name'] ),
			'redirect_uris' => \array_values( $redirect_uris ),
			'metadata'      => $document,
		];

		// Respect Cache-Control max-age, within 5 minutes to 1 day.
		\preg_match( '/max-age=(\d+)/', (string) \wp_remote_retrieve_header( $response, 'cache-control' ), $max_age );

		$this->metadata_expires_at[ $url ] = \gmdate( 'Y-m-d H:i:s', \time() + \min( \max( (int) ( $max_age[1] ?? \HOUR_IN_SECONDS ), 5 * \MINUTE_IN_SECONDS ), \DAY_IN_SECONDS ) );

		return $client;
	}
}
