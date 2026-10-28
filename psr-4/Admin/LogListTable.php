<?php
/**
 * Log list table
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer\Admin;

use SolveBeam\WordPressOAuthServer\DatabaseLogger;
use WP_List_Table;

/**
 * Log list table class
 *
 * The log entries, newest first, filterable by level and request.
 *
 * @phpstan-import-type LogRow from DatabaseLogger
 */
final class LogListTable extends WP_List_Table {
	/**
	 * Construct.
	 *
	 * @param DatabaseLogger                             $log     Log.
	 * @param array{level?: string, request_id?: string, search?: string} $filters Filters.
	 */
	public function __construct(
		/**
		 * Log.
		 */
		private readonly DatabaseLogger $log,
		/**
		 * Filters.
		 */
		private readonly array $filters
	) {
		parent::__construct(
			[
				'singular' => 'entry',
				'plural'   => 'entries',
			]
		);
	}

	/**
	 * Level as a colored label.
	 *
	 * @param string $level Level.
	 * @return string
	 */
	public static function level_label( string $level ): string {
		$color = match ( $level ) {
			'emergency', 'alert', 'critical', 'error' => '#d63638',
			'warning' => '#996800',
			'notice'  => '#2271b1',
			default   => '#646970',
		};

		return \sprintf( '<strong style="color: %s;">%s</strong>', \esc_attr( $color ), \esc_html( \ucfirst( $level ) ) );
	}

	/**
	 * Interpolated message of a row.
	 *
	 * @param LogRow $item Log entry.
	 * @return string
	 */
	public static function message( array $item ): string {
		return DatabaseLogger::interpolate( $item['message'], (array) \json_decode( (string) $item['context'], true ) );
	}

	/**
	 * Prepare items.
	 *
	 * @return void
	 */
	public function prepare_items(): void {
		$per_page = 50;
		$result   = $this->log->query( $this->filters, $per_page, $this->get_pagenum() );

		$this->items           = $result['items'];
		$this->_column_headers = [ $this->get_columns(), [], [], 'message' ];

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
			'created_at' => \__( 'Time', 'solvebeam-oauth-server' ),
			'level'      => \__( 'Level', 'solvebeam-oauth-server' ),
			'message'    => \__( 'Message', 'solvebeam-oauth-server' ),
			'request_id' => \__( 'Request', 'solvebeam-oauth-server' ),
		];
	}

	/**
	 * Views: all entries, or one level. The keys become the class of the list
	 * items, so they are prefixed: a bare `notice` or `error` class would pick
	 * up the styling of admin notices.
	 *
	 * @return array<string, string>
	 */
	protected function get_views(): array {
		$counts  = $this->log->count_by_level();
		$current = $this->filters['level'] ?? '';

		$views = [
			'all' => \sprintf(
				'<a href="%s"%s>%s <span class="count">(%s)</span></a>',
				\esc_url( AdminPage::url( 'solvebeam-oauth-log' ) ),
				'' === $current ? ' class="current" aria-current="page"' : '',
				\esc_html__( 'All', 'solvebeam-oauth-server' ),
				\esc_html( \number_format_i18n( \array_sum( $counts ) ) )
			),
		];

		foreach ( DatabaseLogger::levels() as $level ) {
			if ( empty( $counts[ $level ] ) ) {
				continue;
			}

			$views[ 'level-' . $level ] = \sprintf(
				'<a href="%s"%s>%s <span class="count">(%s)</span></a>',
				\esc_url( AdminPage::url( 'solvebeam-oauth-log', [ 'level' => $level ] ) ),
				$current === $level ? ' class="current" aria-current="page"' : '',
				\esc_html( \ucfirst( $level ) ),
				\esc_html( \number_format_i18n( $counts[ $level ] ) )
			);
		}

		return $views;
	}

	/**
	 * No items.
	 *
	 * @return void
	 */
	public function no_items(): void {
		\esc_html_e( 'No log entries.', 'solvebeam-oauth-server' );
	}

	/**
	 * Time column.
	 *
	 * @param LogRow $item Log entry.
	 * @return string
	 */
	protected function column_created_at( $item ): string {
		return \esc_html( AdminPage::format_date( $item['created_at'], true ) );
	}

	/**
	 * Level column.
	 *
	 * @param LogRow $item Log entry.
	 * @return string
	 */
	protected function column_level( $item ): string {
		return self::level_label( $item['level'] );
	}

	/**
	 * Message column, linking to the details.
	 *
	 * @param LogRow $item Log entry.
	 * @return string
	 */
	protected function column_message( $item ): string {
		return \sprintf(
			'<a href="%s">%s</a>',
			\esc_url( AdminPage::url( 'solvebeam-oauth-log', [ 'id' => $item['id'] ] ) ),
			\esc_html( self::message( $item ) )
		);
	}

	/**
	 * Request column: shows all entries of the same request.
	 *
	 * @param LogRow $item Log entry.
	 * @return string
	 */
	protected function column_request_id( $item ): string {
		return \sprintf(
			'<a href="%s" title="%s"><code>%s</code></a>',
			\esc_url( AdminPage::url( 'solvebeam-oauth-log', [ 'request_id' => $item['request_id'] ] ) ),
			\esc_attr__( 'Show all entries of this request', 'solvebeam-oauth-server' ),
			\esc_html( \substr( $item['request_id'], 0, 8 ) )
		);
	}
}
