<?php
/**
 * Grants list table
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer\Admin;

use SolveBeam\WordPressOAuthServer\GrantRepository;
use WP_List_Table;

/**
 * Grants list table class
 *
 * The connections: which user approved which client, and when.
 *
 * @phpstan-import-type GrantRow from GrantRepository
 */
final class GrantsListTable extends WP_List_Table {
	/**
	 * Construct.
	 *
	 * @param GrantRepository                          $grants  Grant repository.
	 * @param array{user_id?: int, client_id?: string} $filters Filters.
	 */
	public function __construct(
		/**
		 * Grant repository.
		 */
		private readonly GrantRepository $grants,
		/**
		 * Filters.
		 */
		private readonly array $filters
	) {
		parent::__construct(
			[
				'singular' => 'grant',
				'plural'   => 'grants',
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
		$result   = $this->grants->query( $this->filters, $per_page, $this->get_pagenum() );

		$this->items           = $result['items'];
		$this->_column_headers = [ $this->get_columns(), [], [], 'client' ];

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
			'cb'           => '<input type="checkbox" />',
			'client'       => \__( 'Client', 'solvebeam-oauth-server' ),
			'user'         => \__( 'User', 'solvebeam-oauth-server' ),
			'resource'     => \__( 'Resource', 'solvebeam-oauth-server' ),
			'created_at'   => \__( 'Connected', 'solvebeam-oauth-server' ),
			'last_used_at' => \__( 'Last used', 'solvebeam-oauth-server' ),
			'status'       => \__( 'Status', 'solvebeam-oauth-server' ),
		];
	}

	/**
	 * Bulk actions.
	 *
	 * @return array<string, string>
	 */
	protected function get_bulk_actions(): array {
		return [
			'revoke' => \__( 'Revoke', 'solvebeam-oauth-server' ),
		];
	}

	/**
	 * No items.
	 *
	 * @return void
	 */
	public function no_items(): void {
		\esc_html_e( 'No connections yet.', 'solvebeam-oauth-server' );
	}

	/**
	 * Checkbox column.
	 *
	 * @param GrantRow $item Grant.
	 * @return string
	 */
	protected function column_cb( $item ): string {
		return \sprintf( '<input type="checkbox" name="grant[]" value="%d" />', (int) $item['id'] );
	}

	/**
	 * Row actions, below the primary column. Here rather than in the column
	 * itself, as in WordPress core: the parent adds the toggle button for
	 * small screens only once then.
	 *
	 * @param GrantRow $item        Grant.
	 * @param string   $column_name Column name.
	 * @param string   $primary     Primary column name.
	 * @return string
	 */
	protected function handle_row_actions( $item, $column_name, $primary ): string {
		if ( $column_name !== $primary ) {
			return '';
		}

		$actions = [
			'view' => \sprintf( '<a href="%s">%s</a>', \esc_url( AdminPage::grant_url( (int) $item['id'] ) ), \esc_html__( 'View', 'solvebeam-oauth-server' ) ),
		];

		if ( AdminPage::is_active_grant( $item ) ) {
			$actions['revoke'] = \sprintf(
				'<a href="%s" class="submitdelete">%s</a>',
				\esc_url(
					\wp_nonce_url(
						AdminPage::url(
							'solvebeam-oauth-connections',
							[
								'action' => 'revoke',
								'grant'  => $item['id'],
							]
						),
						'bulk-grants'
					)
				),
				\esc_html__( 'Revoke', 'solvebeam-oauth-server' )
			);
		}

		return $this->row_actions( $actions );
	}

	/**
	 * Client column.
	 *
	 * The name filters the list on this client, like the author column
	 * of the posts list; the client ID is in the tooltip.
	 *
	 * @param GrantRow $item Grant.
	 * @return string
	 */
	protected function column_client( $item ): string {
		return \sprintf(
			'<strong><a href="%s" title="%s">%s</a></strong>',
			\esc_url( AdminPage::url( 'solvebeam-oauth-connections', [ 'client_id' => $item['client_id'] ] ) ),
			\esc_attr( $item['client_id'] ),
			\esc_html( $item['client_name'] ?? \__( 'Unknown client', 'solvebeam-oauth-server' ) )
		);
	}

	/**
	 * User column: the name filters the list on this user.
	 *
	 * @param GrantRow $item Grant.
	 * @return string
	 */
	protected function column_user( $item ): string {
		$user = \get_userdata( (int) $item['user_id'] );

		if ( false === $user ) {
			return \esc_html__( 'Deleted user', 'solvebeam-oauth-server' );
		}

		return \sprintf(
			'<a href="%s">%s</a>',
			\esc_url( AdminPage::url( 'solvebeam-oauth-connections', [ 'user_id' => $user->ID ] ) ),
			\esc_html( $user->display_name )
		);
	}

	/**
	 * Resource column (RFC 8707): the path, with the URL in the tooltip.
	 *
	 * @param GrantRow $item Grant.
	 * @return string
	 */
	protected function column_resource( $item ): string {
		if ( '' === $item['resource'] ) {
			return \esc_html__( 'Whole REST API', 'solvebeam-oauth-server' );
		}

		return \sprintf(
			'<span title="%s">%s</span>',
			\esc_attr( $item['resource'] ),
			\esc_html( (string) \wp_parse_url( $item['resource'], \PHP_URL_PATH ) )
		);
	}

	/**
	 * Other columns.
	 *
	 * @param GrantRow $item        Grant.
	 * @param string   $column_name Column name.
	 * @return string
	 */
	protected function column_default( $item, $column_name ): string {
		return match ( $column_name ) {
			'created_at'   => \esc_html( AdminPage::format_date( $item['created_at'] ) ),
			'last_used_at' => \esc_html( AdminPage::format_date( $item['last_used_at'] ) ),
			'status'       => AdminPage::grant_status( $item ),
			default        => '',
		};
	}
}
