<?php
/**
 * Tokens list table
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer\Admin;

use SolveBeam\WordPressOAuthServer\TokenStore;
use WP_List_Table;

/**
 * Tokens list table class
 *
 * The access and refresh tokens, newest first, filterable by type and
 * connection. Tokens are stored as hash only, so the table shows the
 * fingerprint the log uses too.
 *
 * @phpstan-import-type TokenRow from TokenStore
 */
final class TokensListTable extends WP_List_Table {
	/**
	 * Construct.
	 *
	 * @param TokenStore                           $tokens  Token store.
	 * @param array{grant_id?: int, type?: string} $filters Filters.
	 */
	public function __construct(
		/**
		 * Token store.
		 */
		private readonly TokenStore $tokens,
		/**
		 * Filters.
		 */
		private readonly array $filters
	) {
		parent::__construct(
			[
				'singular' => 'token',
				'plural'   => 'tokens',
			]
		);
	}

	/**
	 * Prepare items.
	 *
	 * @return void
	 */
	public function prepare_items(): void {
		$per_page = 50;
		$result   = $this->tokens->query( $this->filters, $per_page, $this->get_pagenum() );

		$this->items           = $result['items'];
		$this->_column_headers = [ $this->get_columns(), [], [], 'fingerprint' ];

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
			'fingerprint' => \__( 'Fingerprint', 'solvebeam-oauth-server' ),
			'type'        => \__( 'Type', 'solvebeam-oauth-server' ),
			'connection'  => \__( 'Connection', 'solvebeam-oauth-server' ),
			'created_at'  => \__( 'Issued', 'solvebeam-oauth-server' ),
			'expires_at'  => \__( 'Expires', 'solvebeam-oauth-server' ),
			'used_at'     => \__( 'Used', 'solvebeam-oauth-server' ),
			'status'      => \__( 'Status', 'solvebeam-oauth-server' ),
		];
	}

	/**
	 * Views: all tokens, or one type, keeping the connection filter. The keys
	 * become the class of the list items, so they are prefixed.
	 *
	 * @return array<string, string>
	 */
	protected function get_views(): array {
		$grant_id = $this->filters['grant_id'] ?? 0;
		$counts   = $this->tokens->count_by_type( $grant_id );
		$current  = $this->filters['type'] ?? '';
		$args     = 0 === $grant_id ? [] : [ 'grant_id' => $grant_id ];

		$views = [
			'all' => $this->view_link( $args, '' === $current, \__( 'All', 'solvebeam-oauth-server' ), \array_sum( $counts ) ),
		];

		foreach ( [ 'access', 'refresh' ] as $type ) {
			$views[ 'type-' . $type ] = $this->view_link( $args + [ 'type' => $type ], $current === $type, AdminPage::token_type_label( $type ), $counts[ $type ] ?? 0 );
		}

		return $views;
	}

	/**
	 * View link.
	 *
	 * @param array<string, int|string> $args    Query arguments.
	 * @param bool                      $current Is this the current view.
	 * @param string                    $label   Label.
	 * @param int                       $count   Count.
	 * @return string
	 */
	private function view_link( array $args, bool $current, string $label, int $count ): string {
		return \sprintf(
			'<a href="%s"%s>%s <span class="count">(%s)</span></a>',
			\esc_url( AdminPage::url( 'solvebeam-oauth-tokens', $args ) ),
			$current ? ' class="current" aria-current="page"' : '',
			\esc_html( $label ),
			\esc_html( \number_format_i18n( $count ) )
		);
	}

	/**
	 * No items.
	 *
	 * @return void
	 */
	public function no_items(): void {
		\esc_html_e( 'No tokens.', 'solvebeam-oauth-server' );
	}

	/**
	 * Row actions, below the primary column. Here rather than in the column
	 * itself, as in WordPress core: the parent adds the toggle button for
	 * small screens only once then.
	 *
	 * @param TokenRow $item        Token.
	 * @param string   $column_name Column name.
	 * @param string   $primary     Primary column name.
	 * @return string
	 */
	protected function handle_row_actions( $item, $column_name, $primary ): string {
		if ( $column_name !== $primary ) {
			return '';
		}

		$actions = [
			'connection' => \sprintf( '<a href="%s">%s</a>', \esc_url( AdminPage::grant_url( (int) $item['grant_id'] ) ), \esc_html__( 'View connection', 'solvebeam-oauth-server' ) ),
			'log'        => \sprintf( '<a href="%s">%s</a>', \esc_url( AdminPage::url( 'solvebeam-oauth-log', [ 's' => $item['fingerprint'] ] ) ), \esc_html__( 'Log entries', 'solvebeam-oauth-server' ) ),
		];

		return $this->row_actions( $actions );
	}

	/**
	 * Fingerprint column.
	 *
	 * @param TokenRow $item Token.
	 * @return string
	 */
	protected function column_fingerprint( $item ): string {
		return \sprintf( '<strong><code>%s</code></strong>', \esc_html( $item['fingerprint'] ) );
	}

	/**
	 * Connection column: client and user, linked to the connection.
	 *
	 * @param TokenRow $item Token.
	 * @return string
	 */
	protected function column_connection( $item ): string {
		if ( null === $item['client_id'] ) {
			return \esc_html__( 'Deleted connection', 'solvebeam-oauth-server' );
		}

		$user = \get_userdata( (int) $item['user_id'] );

		return \sprintf(
			'<a href="%s">%s</a>',
			\esc_url( AdminPage::grant_url( (int) $item['grant_id'] ) ),
			\esc_html(
				\sprintf(
					/* translators: 1: client name, 2: user name */
					\__( '%1$s for %2$s', 'solvebeam-oauth-server' ),
					$item['client_name'] ?? \__( 'Unknown client', 'solvebeam-oauth-server' ),
					false === $user ? \__( 'Deleted user', 'solvebeam-oauth-server' ) : $user->display_name
				)
			)
		);
	}

	/**
	 * Other columns.
	 *
	 * @param TokenRow $item        Token.
	 * @param string   $column_name Column name.
	 * @return string
	 */
	protected function column_default( $item, $column_name ): string {
		return match ( $column_name ) {
			'type'       => AdminPage::token_type( $item['type'] ),
			'created_at' => \esc_html( AdminPage::format_date( $item['created_at'] ) ),
			'expires_at' => \esc_html( AdminPage::format_date( $item['expires_at'] ) ),
			'used_at'    => \esc_html( AdminPage::format_date( $item['used_at'] ) ),
			'status'     => AdminPage::token_status( $item ),
			default      => '',
		};
	}
}
