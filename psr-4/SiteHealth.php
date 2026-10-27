<?php
/**
 * Site Health
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Site Health class
 *
 * Adds the self-check to Tools → Site Health, as one test with the worst
 * status of all checks.
 */
final class SiteHealth {
	/**
	 * Construct.
	 *
	 * @param SelfCheck $self_check Self-check.
	 */
	public function __construct(
		/**
		 * Self-check.
		 */
		private readonly SelfCheck $self_check
	) {
	}

	/**
	 * Setup.
	 *
	 * @return void
	 */
	public function setup(): void {
		\add_filter( 'site_status_tests', $this->add_test( ... ) );
	}

	/**
	 * Add the test.
	 *
	 * @param array<string, array<string, mixed>> $tests Tests.
	 * @return array<string, array<string, mixed>>
	 */
	private function add_test( array $tests ): array {
		$tests['direct']['solvebeam_oauth_discovery'] = array(
			'label' => \__( 'OAuth discovery', 'solvebeam-oauth-server' ),
			'test'  => $this->test( ... ),
		);

		return $tests;
	}

	/**
	 * The test: the last self-check of the past hour, or a new one.
	 *
	 * @return array<string, mixed>
	 */
	private function test(): array {
		$result = $this->self_check->last() ?? $this->self_check->run();
		$checks = $result['checks'];

		$statuses = \array_column( $checks, 'status' );
		$status   = match ( true ) {
			\in_array( 'critical', $statuses, true )    => 'critical',
			\in_array( 'recommended', $statuses, true ) => 'recommended',
			default                                     => 'good',
		};

		$items = '';

		foreach ( $checks as $check ) {
			$items .= \sprintf(
				'<li><strong>%s:</strong> %s</li>',
				\esc_html( $check['label'] ),
				\esc_html( $check['description'] )
			);
		}

		return array(
			'label'       => 'good' === $status
				? \__( 'OAuth discovery works', 'solvebeam-oauth-server' )
				: \__( 'OAuth discovery may not work for all clients', 'solvebeam-oauth-server' ),
			'status'      => $status,
			'badge'       => array(
				'label' => \__( 'Security', 'solvebeam-oauth-server' ),
				'color' => 'blue',
			),
			'description' => '<ul>' . $items . '</ul>',
			'actions'     => \sprintf(
				'<p><a href="%s">%s</a></p>',
				\esc_url( Admin\AdminPage::url( 'solvebeam-oauth-status' ) ),
				\esc_html__( 'View the OAuth status', 'solvebeam-oauth-server' )
			),
			'test'        => 'solvebeam_oauth_discovery',
		);
	}
}
