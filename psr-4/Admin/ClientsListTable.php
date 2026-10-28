<?php
/**
 * Clients list table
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
use SolveBeam\WordPressOAuthServer\RegistrationType;
use WP_List_Table;

/**
 * Clients list table class
 *
 * The clients that registered (DCR) or were approved (CIMD).
 *
 * @phpstan-import-type ClientRow from ClientRepository
 */
final class ClientsListTable extends WP_List_Table {
	/**
	 * Construct.
	 *
	 * @param ClientRepository $clients Client repository.
	 */
	public function __construct(
		/**
		 * Client repository.
		 */
		private readonly ClientRepository $clients
	) {
		parent::__construct(
			[
				'singular' => 'client',
				'plural'   => 'clients',
			]
		);
	}

	/**
	 * Prepare items.
	 *
	 * @return void
	 */
	public function prepare_items(): void {
		$per_page = 20;
		$result   = $this->clients->query( $per_page, $this->get_pagenum() );

		$this->items           = $result['items'];
		$this->_column_headers = [ $this->get_columns(), [], [], 'client_name' ];

		$this->set_pagination_args(
			[
				'total_items' => $result['total'],
				'per_page'    => $per_page,
			]
		);
	}

	/**
	 * Columns.
	 *
	 * @return array<string, string>
	 */
	public function get_columns(): array {
		return [
			'client_name'       => \__( 'Name', 'solvebeam-oauth-server' ),
			'registration_type' => \__( 'Registration', 'solvebeam-oauth-server' ),
			'redirect_uris'     => \__( 'Redirects to', 'solvebeam-oauth-server' ),
			'active_grants'     => \__( 'Connections', 'solvebeam-oauth-server' ),
			'created_at'        => \__( 'Added', 'solvebeam-oauth-server' ),
			'status'            => \__( 'Status', 'solvebeam-oauth-server' ),
		];
	}

	/**
	 * No items.
	 *
	 * @return void
	 */
	public function no_items(): void {
		\esc_html_e( 'No clients yet.', 'solvebeam-oauth-server' );
	}

	/**
	 * Row actions, below the primary column. Here rather than in the column
	 * itself, as in WordPress core: the parent adds the toggle button for
	 * small screens only once then.
	 *
	 * @param ClientRow $item        Client.
	 * @param string    $column_name Column name.
	 * @param string    $primary     Primary column name.
	 * @return string
	 */
	protected function handle_row_actions( $item, $column_name, $primary ): string {
		if ( $column_name !== $primary ) {
			return '';
		}

		$blocked = ClientStatus::Blocked->value === $item['status'];

		$actions = [
			'view'   => \sprintf( '<a href="%s">%s</a>', \esc_url( AdminPage::client_url( $item['client_id'] ) ), \esc_html__( 'View', 'solvebeam-oauth-server' ) ),
			'status' => $this->action_link( $blocked ? 'unblock' : 'block', $item['client_id'], $blocked ? \__( 'Unblock', 'solvebeam-oauth-server' ) : \__( 'Block', 'solvebeam-oauth-server' ) ),
			'delete' => $this->action_link( 'delete', $item['client_id'], \__( 'Delete', 'solvebeam-oauth-server' ), 'submitdelete' ),
		];

		return $this->row_actions( $actions );
	}

	/**
	 * Name column.
	 *
	 * The name links to the details of this client, like the title in the
	 * posts list; the client ID is in the tooltip.
	 *
	 * @param ClientRow $item Client.
	 * @return string
	 */
	protected function column_client_name( $item ): string {
		return \sprintf(
			'<strong><a href="%s" title="%s">%s</a></strong>',
			\esc_url( AdminPage::client_url( $item['client_id'] ) ),
			\esc_attr( $item['client_id'] ),
			\esc_html( $item['client_name'] )
		);
	}

	/**
	 * Redirects to column: the hosts, with the full redirect URIs in the tooltip.
	 *
	 * @param ClientRow $item Client.
	 * @return string
	 */
	protected function column_redirect_uris( $item ): string {
		$uris  = \array_map( strval( ... ), (array) \json_decode( $item['redirect_uris'], true ) );
		$hosts = \array_unique( \array_map( fn( $uri ) => (string) \wp_parse_url( $uri, \PHP_URL_HOST ), $uris ) );

		return \sprintf(
			'<span title="%s">%s</span>',
			\esc_attr( \implode( "\n", $uris ) ),
			\esc_html( \implode( ', ', $hosts ) )
		);
	}

	/**
	 * Registration column: a short label, with the technical name in the tooltip.
	 *
	 * @param ClientRow $item Client.
	 * @return string
	 */
	protected function column_registration_type( $item ): string {
		$type = RegistrationType::tryFrom( $item['registration_type'] );

		if ( null === $type ) {
			return \esc_html( $item['registration_type'] );
		}

		return \sprintf( '<span title="%s">%s</span>', \esc_attr( $type->technical_name() ), \esc_html( $type->label() ) );
	}

	/**
	 * Connections column: the number of active connections, linked to them.
	 *
	 * @param ClientRow $item Client.
	 * @return string
	 */
	protected function column_active_grants( $item ): string {
		return \sprintf(
			'<a href="%s">%s</a>',
			\esc_url( $this->grants_url( $item ) ),
			\esc_html( \number_format_i18n( (int) $item['active_grants'] ) )
		);
	}

	/**
	 * Other columns.
	 *
	 * @param ClientRow $item        Client.
	 * @param string    $column_name Column name.
	 * @return string
	 */
	protected function column_default( $item, $column_name ): string {
		return match ( $column_name ) {
			'created_at'        => \esc_html( AdminPage::format_date( $item['created_at'] ) ),
			'status'            => \esc_html( ClientStatus::tryFrom( $item['status'] )?->label() ?? $item['status'] ),
			default             => '',
		};
	}

	/**
	 * URL of the connections of a client.
	 *
	 * @param ClientRow $item Client.
	 * @return string
	 */
	private function grants_url( array $item ): string {
		return AdminPage::url( 'solvebeam-oauth-connections', [ 'client_id' => $item['client_id'] ] );
	}

	/**
	 * Action link.
	 *
	 * @param string $action    Action.
	 * @param string $client_id Client ID.
	 * @param string $label     Label.
	 * @param string $css_class CSS class.
	 * @return string
	 */
	private function action_link( string $action, string $client_id, string $label, string $css_class = '' ): string {
		return \sprintf(
			'<a href="%s" class="%s">%s</a>',
			\esc_url(
				\wp_nonce_url(
					AdminPage::url(
						'solvebeam-oauth-clients',
						[
							'action' => $action,
							'client' => $client_id,
						]
					),
					'bulk-clients'
				)
			),
			\esc_attr( $css_class ),
			\esc_html( $label )
		);
	}
}
