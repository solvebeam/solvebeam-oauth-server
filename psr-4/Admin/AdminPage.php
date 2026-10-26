<?php
/**
 * Admin page
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer\Admin;

use SolveBeam\WordPressOAuthServer\ClientRepository;
use SolveBeam\WordPressOAuthServer\ClientStatus;
use SolveBeam\WordPressOAuthServer\GrantRepository;
use SolveBeam\WordPressOAuthServer\RegistrationType;

/**
 * Admin page class
 *
 * The "OAuth management" menu: dashboard, connections (grants) and clients.
 *
 * @phpstan-import-type GrantRow from GrantRepository
 */
final class AdminPage {
	/**
	 * Construct.
	 *
	 * @param ClientRepository $clients Client repository.
	 * @param GrantRepository  $grants  Grant repository.
	 */
	public function __construct(
		/**
		 * Client repository.
		 */
		private readonly ClientRepository $clients,
		/**
		 * Grant repository.
		 */
		private readonly GrantRepository $grants
	) {
	}

	/**
	 * Setup.
	 *
	 * @return void
	 */
	public function setup(): void {
		\add_action( 'admin_menu', $this->admin_menu( ... ) );

		$plugin_file = \realpath( __DIR__ . '/../../solvebeam-oauth-server.php' );

		if ( false !== $plugin_file ) {
			\add_filter( 'plugin_action_links_' . \plugin_basename( $plugin_file ), $this->plugin_action_links( ... ) );
		}
	}

	/**
	 * Adds a link to the dashboard to the plugin's row on the plugins page.
	 *
	 * @param array<string, string> $links Action links.
	 * @return array<string, string>
	 */
	private function plugin_action_links( array $links ): array {
		if ( ! \current_user_can( 'manage_options' ) ) {
			return $links;
		}

		$dashboard = \sprintf(
			'<a href="%s">%s</a>',
			\esc_url( self::url( 'solvebeam-oauth' ) ),
			\esc_html__( 'Dashboard', 'solvebeam-oauth-server' )
		);

		return \array_merge( array( 'dashboard' => $dashboard ), $links );
	}

	/**
	 * Admin URL of a page.
	 *
	 * @param string                    $page Page slug.
	 * @param array<string, int|string> $args Query arguments.
	 * @return string
	 */
	public static function url( string $page, array $args = array() ): string {
		return \add_query_arg( \array_map( 'rawurlencode', \array_map( 'strval', $args ) ), \admin_url( 'admin.php?page=' . $page ) );
	}

	/**
	 * Formats a UTC datetime column in the site's timezone and format.
	 *
	 * @param string|null $datetime Datetime, UTC.
	 * @return string
	 */
	public static function format_date( ?string $datetime ): string {
		if ( null === $datetime ) {
			return '—';
		}

		return (string) \wp_date( \get_option( 'date_format' ) . ' ' . \get_option( 'time_format' ), (int) \strtotime( $datetime . ' UTC' ) );
	}

	/**
	 * Is a grant active: not revoked and not expired.
	 *
	 * @param GrantRow $item Grant.
	 * @return bool
	 */
	public static function is_active_grant( array $item ): bool {
		return null === $item['revoked_at'] && $item['expires_at'] > \gmdate( 'Y-m-d H:i:s' );
	}

	/**
	 * Status of a grant, with the date it changed or will change in the tooltip.
	 *
	 * @param GrantRow $item Grant.
	 * @return string
	 */
	public static function grant_status( array $item ): string {
		if ( null !== $item['revoked_at'] ) {
			$label = \__( 'Revoked', 'solvebeam-oauth-server' );
			/* translators: %s: date */
			$tooltip = \sprintf( \__( 'Revoked on %s', 'solvebeam-oauth-server' ), self::format_date( $item['revoked_at'] ) );
		} elseif ( ! self::is_active_grant( $item ) ) {
			$label = \__( 'Expired', 'solvebeam-oauth-server' );
			/* translators: %s: date */
			$tooltip = \sprintf( \__( 'Expired on %s', 'solvebeam-oauth-server' ), self::format_date( $item['expires_at'] ) );
		} else {
			$label = \__( 'Active', 'solvebeam-oauth-server' );
			/* translators: %s: date */
			$tooltip = \sprintf( \__( 'Active until %s', 'solvebeam-oauth-server' ), self::format_date( $item['expires_at'] ) );
		}

		return \sprintf( '<span title="%s">%s</span>', \esc_attr( $tooltip ), \esc_html( $label ) );
	}

	/**
	 * Admin menu.
	 *
	 * @return void
	 */
	private function admin_menu(): void {
		// The first submenu repeats the top-level page and shares its hook, so it
		// gets no callback of its own; otherwise the page would render twice.
		\add_menu_page(
			\__( 'Authorizations', 'solvebeam-oauth-server' ),
			\__( 'Authorizations', 'solvebeam-oauth-server' ),
			'manage_options',
			'solvebeam-oauth',
			$this->render_dashboard( ... ),
			'dashicons-admin-network',
			71
		);

		\add_submenu_page(
			'solvebeam-oauth',
			\__( 'Dashboard', 'solvebeam-oauth-server' ),
			\__( 'Dashboard', 'solvebeam-oauth-server' ),
			'manage_options',
			'solvebeam-oauth'
		);

		$grants_hook = \add_submenu_page(
			'solvebeam-oauth',
			\__( 'Connections', 'solvebeam-oauth-server' ),
			\__( 'Connections', 'solvebeam-oauth-server' ),
			'manage_options',
			'solvebeam-oauth-connections',
			$this->render_grants( ... )
		);

		$clients_hook = \add_submenu_page(
			'solvebeam-oauth',
			\__( 'Clients', 'solvebeam-oauth-server' ),
			\__( 'Clients', 'solvebeam-oauth-server' ),
			'manage_options',
			'solvebeam-oauth-clients',
			$this->render_clients( ... )
		);

		// Actions run before any output, so they can redirect.
		\add_action( 'load-' . $grants_hook, $this->handle_grant_actions( ... ) );
		\add_action( 'load-' . $clients_hook, $this->handle_client_actions( ... ) );
	}

	/**
	 * Revoke, from a row action or the bulk action.
	 *
	 * @return void
	 */
	private function handle_grant_actions(): void {
		if ( 'revoke' !== $this->current_action() ) {
			return;
		}

		\check_admin_referer( 'bulk-grants' );

		$ids = \array_map( 'intval', (array) \wp_unslash( $_REQUEST['grant'] ?? array() ) );

		$this->grants->revoke( $ids );

		$this->redirect( 'solvebeam-oauth-connections', 'revoked' );
	}

	/**
	 * Block, unblock or delete a client. Blocking and deleting also revoke the
	 * client's connections.
	 *
	 * @return void
	 */
	private function handle_client_actions(): void {
		$action = $this->current_action();

		if ( ! \in_array( $action, array( 'block', 'unblock', 'delete' ), true ) ) {
			return;
		}

		\check_admin_referer( 'bulk-clients' );

		$client_id = \sanitize_text_field( \wp_unslash( $_REQUEST['client'] ?? '' ) );

		if ( 'unblock' === $action ) {
			$this->clients->set_status( $client_id, ClientStatus::Active );
		} else {
			$this->grants->revoke_client( $client_id );

			if ( 'block' === $action ) {
				$this->clients->set_status( $client_id, ClientStatus::Blocked );
			} else {
				$this->clients->delete( $client_id );
			}
		}

		$this->redirect( 'solvebeam-oauth-clients', $action );
	}

	/**
	 * Current action, from the row action link or either bulk action dropdown.
	 *
	 * @return string
	 */
	private function current_action(): string {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Only reads the action; handlers check the nonce.
		foreach ( array( 'action', 'action2' ) as $key ) {
			$action = \sanitize_key( \wp_unslash( $_REQUEST[ $key ] ?? '' ) );

			if ( '' !== $action && '-1' !== $action ) {
				return $action;
			}
		}
		// phpcs:enable

		return '';
	}

	/**
	 * Redirect back to the page, with a message.
	 *
	 * @param string $page    Page slug.
	 * @param string $message Message key.
	 * @return never
	 */
	private function redirect( string $page, string $message ): never {
		$args = array( 'message' => $message );

		// Keep the filters of the connections page.
		foreach ( array( 'user_id', 'client_id' ) as $key ) {
			$value = \sanitize_text_field( \wp_unslash( $_REQUEST[ $key ] ?? '' ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Checked by the caller.

			if ( '' !== $value ) {
				$args[ $key ] = $value;
			}
		}

		\wp_safe_redirect( self::url( $page, $args ) );
		exit;
	}

	/**
	 * Notice for the message of the last action.
	 *
	 * @return void
	 */
	private function render_notice(): void {
		$message = match ( \sanitize_key( \wp_unslash( $_GET['message'] ?? '' ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			'revoked' => \__( 'Connections revoked.', 'solvebeam-oauth-server' ),
			'block'   => \__( 'Client blocked, and its connections revoked.', 'solvebeam-oauth-server' ),
			'unblock' => \__( 'Client unblocked.', 'solvebeam-oauth-server' ),
			'delete'  => \__( 'Client deleted, and its connections revoked.', 'solvebeam-oauth-server' ),
			default   => '',
		};

		if ( '' !== $message ) {
			\wp_admin_notice(
				$message,
				array(
					'type'        => 'success',
					'dismissible' => true,
				)
			);
		}
	}

	/**
	 * Dashboard page: totals, the latest connections and clients, and the
	 * REST API endpoints.
	 *
	 * @return void
	 */
	private function render_dashboard(): void {
		$limit    = 5;
		$grants   = $this->grants->query( array(), $limit, 1 );
		$clients  = $this->clients->query( $limit, 1 );
		$active   = $this->grants->count_active();
		$statuses = $this->clients->count_by_status();

		echo '<div class="wrap">';
		echo '<h1>' . \esc_html__( 'Dashboard', 'solvebeam-oauth-server' ) . '</h1>';

		echo '<div class="metabox-holder">';

		$this->render_postbox(
			\__( 'At a glance', 'solvebeam-oauth-server' ),
			function () use ( $active, $statuses ): void {
				$counts = array(
					array(
						/* translators: %s: number of connections */
						\_n( '%s active connection', '%s active connections', $active['grants'], 'solvebeam-oauth-server' ),
						$active['grants'],
						self::url( 'solvebeam-oauth-connections' ),
					),
					array(
						/* translators: %s: number of users */
						\_n( '%s connected user', '%s connected users', $active['users'], 'solvebeam-oauth-server' ),
						$active['users'],
						self::url( 'solvebeam-oauth-connections' ),
					),
					array(
						/* translators: %s: number of clients */
						\_n( '%s active client', '%s active clients', $statuses[ ClientStatus::Active->value ] ?? 0, 'solvebeam-oauth-server' ),
						$statuses[ ClientStatus::Active->value ] ?? 0,
						self::url( 'solvebeam-oauth-clients' ),
					),
					array(
						/* translators: %s: number of clients */
						\_n( '%s blocked client', '%s blocked clients', $statuses[ ClientStatus::Blocked->value ] ?? 0, 'solvebeam-oauth-server' ),
						$statuses[ ClientStatus::Blocked->value ] ?? 0,
						self::url( 'solvebeam-oauth-clients' ),
					),
				);

				echo '<ul style="display: grid; grid-template-columns: repeat(auto-fill, minmax(12em, 1fr)); gap: 0 1em;">';

				foreach ( $counts as list( $format, $count, $url ) ) {
					\printf( '<li><a href="%s">%s</a></li>', \esc_url( $url ), \esc_html( \sprintf( $format, \number_format_i18n( $count ) ) ) );
				}

				echo '</ul>';
			}
		);

		$this->render_postbox(
			\__( 'Latest connections', 'solvebeam-oauth-server' ),
			function () use ( $grants ): void {
				if ( empty( $grants['items'] ) ) {
					echo '<p>' . \esc_html__( 'No connections yet.', 'solvebeam-oauth-server' ) . '</p>';

					return;
				}

				$this->render_table(
					array(
						\__( 'Client', 'solvebeam-oauth-server' ),
						\__( 'User', 'solvebeam-oauth-server' ),
						\__( 'Connected', 'solvebeam-oauth-server' ),
						\__( 'Last used', 'solvebeam-oauth-server' ),
						\__( 'Status', 'solvebeam-oauth-server' ),
					),
					\array_map(
						function ( array $item ): array {
							$user = \get_userdata( (int) $item['user_id'] );

							return array(
								\sprintf(
									'<a href="%s" title="%s">%s</a>',
									\esc_url( self::url( 'solvebeam-oauth-connections', array( 'client_id' => $item['client_id'] ) ) ),
									\esc_attr( $item['client_id'] ),
									\esc_html( $item['client_name'] ?? \__( 'Unknown client', 'solvebeam-oauth-server' ) )
								),
								false === $user ? \esc_html__( 'Deleted user', 'solvebeam-oauth-server' ) : \sprintf(
									'<a href="%s">%s</a>',
									\esc_url( self::url( 'solvebeam-oauth-connections', array( 'user_id' => $user->ID ) ) ),
									\esc_html( $user->display_name )
								),
								\esc_html( self::format_date( $item['created_at'] ) ),
								\esc_html( self::format_date( $item['last_used_at'] ) ),
								self::grant_status( $item ),
							);
						},
						$grants['items']
					)
				);

				\printf( '<p><a href="%s">%s</a></p>', \esc_url( self::url( 'solvebeam-oauth-connections' ) ), \esc_html__( 'View all connections', 'solvebeam-oauth-server' ) );
			}
		);

		$this->render_postbox(
			\__( 'Latest clients', 'solvebeam-oauth-server' ),
			function () use ( $clients ): void {
				if ( empty( $clients['items'] ) ) {
					echo '<p>' . \esc_html__( 'No clients yet.', 'solvebeam-oauth-server' ) . '</p>';

					return;
				}

				$this->render_table(
					array(
						\__( 'Name', 'solvebeam-oauth-server' ),
						\__( 'Registration', 'solvebeam-oauth-server' ),
						\__( 'Connections', 'solvebeam-oauth-server' ),
						\__( 'Added', 'solvebeam-oauth-server' ),
						\__( 'Status', 'solvebeam-oauth-server' ),
					),
					\array_map(
						fn( array $item ): array => array(
							\sprintf(
								'<a href="%s" title="%s">%s</a>',
								\esc_url( self::url( 'solvebeam-oauth-connections', array( 'client_id' => $item['client_id'] ) ) ),
								\esc_attr( $item['client_id'] ),
								\esc_html( $item['client_name'] )
							),
							\esc_html( RegistrationType::tryFrom( $item['registration_type'] )?->label() ?? $item['registration_type'] ),
							\esc_html( \number_format_i18n( (int) $item['active_grants'] ) ),
							\esc_html( self::format_date( $item['created_at'] ) ),
							\esc_html( ClientStatus::tryFrom( $item['status'] )?->label() ?? $item['status'] ),
						),
						$clients['items']
					)
				);

				\printf( '<p><a href="%s">%s</a></p>', \esc_url( self::url( 'solvebeam-oauth-clients' ) ), \esc_html__( 'View all clients', 'solvebeam-oauth-server' ) );
			}
		);

		$this->render_postbox(
			\__( 'REST API endpoints', 'solvebeam-oauth-server' ),
			function (): void {
				// Only GET endpoints without required parameters get a link; the
				// others would answer a browser with an error.
				$endpoints = array(
					array(
						'/.well-known/oauth-authorization-server',
						'GET',
						true,
						\__( 'Authorization server metadata (RFC 8414): the issuer and the URLs of the other endpoints.', 'solvebeam-oauth-server' ),
					),
					array(
						'/.well-known/openid-configuration',
						'GET',
						true,
						\__( 'The same metadata at the OpenID Connect path, which MCP clients also try.', 'solvebeam-oauth-server' ),
					),
					array(
						'/oauth-protected-resource/{route}',
						'GET',
						false,
						\__( 'Protected resource metadata (RFC 9728) of a REST route, such as an MCP endpoint. Its 401 response points here.', 'solvebeam-oauth-server' ),
					),
					array(
						'/register',
						'POST',
						false,
						\__( 'Dynamic client registration (RFC 7591).', 'solvebeam-oauth-server' ),
					),
					array(
						'/authorize',
						'GET, POST',
						false,
						\__( 'Authorization: the screen where the user allows or denies a client.', 'solvebeam-oauth-server' ),
					),
					array(
						'/token',
						'POST',
						false,
						\__( 'Exchanges an authorization code or refresh token for an access token.', 'solvebeam-oauth-server' ),
					),
					array(
						'/jwks',
						'GET',
						true,
						\__( 'JSON Web Key Set, empty: no ID tokens are issued.', 'solvebeam-oauth-server' ),
					),
				);

				$this->render_table(
					array(
						\__( 'Endpoint', 'solvebeam-oauth-server' ),
						\__( 'Method', 'solvebeam-oauth-server' ),
						\__( 'Description', 'solvebeam-oauth-server' ),
					),
					\array_map(
						function ( array $endpoint ): array {
							list( $route, $methods, $linked, $description ) = $endpoint;

							$url = \rest_url( 'solvebeam-oauth/v1' . $route );

							return array(
								$linked
									? \sprintf( '<a href="%s"><code>%s</code></a>', \esc_url( $url ), \esc_html( $url ) )
									: \sprintf( '<code>%s</code>', \esc_html( $url ) ),
								\esc_html( $methods ),
								\esc_html( $description ),
							);
						},
						$endpoints
					)
				);
			}
		);

		echo '</div></div>';
	}

	/**
	 * Postbox, like the meta boxes of the WordPress dashboard.
	 *
	 * @param string   $title   Title.
	 * @param callable $content Renders the content.
	 * @return void
	 */
	private function render_postbox( string $title, callable $content ): void {
		echo '<div class="postbox">';
		echo '<div class="postbox-header"><h2 class="hndle">' . \esc_html( $title ) . '</h2></div>';
		echo '<div class="inside">';

		$content();

		echo '</div></div>';
	}

	/**
	 * Table with escaped cells.
	 *
	 * @param array<string>        $headers Headers.
	 * @param array<array<string>> $rows    Rows of escaped HTML cells.
	 * @return void
	 */
	private function render_table( array $headers, array $rows ): void {
		echo '<table class="widefat striped"><thead><tr>';

		foreach ( $headers as $header ) {
			echo '<th scope="col">' . \esc_html( $header ) . '</th>';
		}

		echo '</tr></thead><tbody>';

		foreach ( $rows as $cells ) {
			echo '<tr><td>' . \implode( '</td><td>', $cells ) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The cells are escaped.
		}

		echo '</tbody></table>';
	}

	/**
	 * Connections page.
	 *
	 * @return void
	 */
	private function render_grants(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Filters only.
		$filters = \array_filter(
			array(
				'user_id'   => \absint( $_GET['user_id'] ?? 0 ),
				'client_id' => \sanitize_text_field( \wp_unslash( $_GET['client_id'] ?? '' ) ),
			)
		);
		// phpcs:enable

		require_once \ABSPATH . 'wp-admin/includes/class-wp-list-table.php';

		$table = new GrantsListTable( $this->grants, $filters );
		$table->prepare_items();

		echo '<div class="wrap">';
		echo '<h1 class="wp-heading-inline">' . \esc_html__( 'Connections', 'solvebeam-oauth-server' ) . '</h1>';

		if ( ! empty( $filters ) ) {
			\printf( ' <a href="%s" class="page-title-action">%s</a>', \esc_url( self::url( 'solvebeam-oauth-connections' ) ), \esc_html__( 'Show all', 'solvebeam-oauth-server' ) );
		}

		echo '<hr class="wp-header-end">';

		$this->render_notice();

		echo '<p>' . \esc_html__( 'Each time a user clicks "Allow" for a client, a connection is made. Revoking a connection signs the client out immediately; the user can connect again.', 'solvebeam-oauth-server' ) . '</p>';

		echo '<form method="post">';

		foreach ( $filters as $key => $value ) {
			\printf( '<input type="hidden" name="%s" value="%s">', \esc_attr( $key ), \esc_attr( (string) $value ) );
		}

		$table->display();

		echo '</form></div>';
	}

	/**
	 * Clients page.
	 *
	 * @return void
	 */
	private function render_clients(): void {
		require_once \ABSPATH . 'wp-admin/includes/class-wp-list-table.php';

		$table = new ClientsListTable( $this->clients );
		$table->prepare_items();

		echo '<div class="wrap">';
		echo '<h1 class="wp-heading-inline">' . \esc_html__( 'Clients', 'solvebeam-oauth-server' ) . '</h1>';
		echo '<hr class="wp-header-end">';

		$this->render_notice();

		echo '<p>' . \esc_html__( 'Clients that registered themselves (DCR) or that a user approved with their published identity (CIMD). Blocking a client revokes its connections and refuses new ones.', 'solvebeam-oauth-server' ) . '</p>';

		$table->display();

		echo '</div>';
	}
}
