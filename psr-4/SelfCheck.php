<?php
/**
 * Self-check
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

/**
 * Self-check class
 *
 * Checks OAuth discovery the way a client does it, with loopback requests from
 * the site to itself. Shown on the Status page, the dashboard and in Site
 * Health. A loopback request may take another route than an external client
 * (firewall, CDN bot protection), so a passing check doesn't prove that a
 * client gets through; the log shows that.
 *
 * @phpstan-type Check array{label: string, status: 'good'|'recommended'|'critical', description: string, details: array<string, string>}
 * @phpstan-type Result array{time: int, checks: array<string, Check>}
 * @phpstan-type Response array{url: string, status: int, content_type: string, body: string, www_authenticate: string, error: string}
 */
final class SelfCheck {
	/**
	 * Runs all checks and remembers the result for an hour.
	 *
	 * @return Result
	 */
	public function run(): array {
		$result = array(
			'time'   => \time(),
			'checks' => array(
				'permalinks'           => $this->check_permalinks(),
				'authorization_server' => $this->check_metadata( 'oauth-authorization-server' ),
				'openid_configuration' => $this->check_metadata( 'openid-configuration' ),
				'protected_resource'   => $this->check_protected_resource(),
				'root_probes'          => $this->check_root_probes(),
			),
		);

		\set_transient( 'solvebeam_oauth_self_check', $result, \HOUR_IN_SECONDS );

		return $result;
	}

	/**
	 * The result of the last run, if it's less than an hour old.
	 *
	 * @return Result|null
	 */
	public function last(): ?array {
		$result = \get_transient( 'solvebeam_oauth_self_check' );

		return \is_array( $result ) ? $result : null;
	}

	/**
	 * The issuer URL, see DiscoveryController.
	 *
	 * @return string
	 */
	private function issuer(): string {
		return \untrailingslashit( \rest_url( 'solvebeam-oauth/v1' ) );
	}

	/**
	 * Check result.
	 *
	 * @param string                                $label       Label.
	 * @param 'good'|'recommended'|'critical'       $status      Status.
	 * @param string                                $description Description.
	 * @param array<Response>|array<string, string> $details     Details: responses, or name/value pairs.
	 * @return Check
	 */
	private function result( string $label, string $status, string $description, array $details = array() ): array {
		$flat = array();

		foreach ( $details as $key => $detail ) {
			if ( \is_array( $detail ) ) {
				$flat[ $detail['url'] ] = '' !== $detail['error']
					? $detail['error']
					: \trim( \sprintf( 'HTTP %d, %s', $detail['status'], $detail['content_type'] ) . "\n" . ( '' !== $detail['www_authenticate'] ? 'WWW-Authenticate: ' . $detail['www_authenticate'] . "\n" : '' ) . \mb_substr( $detail['body'], 0, 500 ) );
			} else {
				$flat[ (string) $key ] = $detail;
			}
		}

		return array(
			'label'       => $label,
			'status'      => $status,
			'description' => $description,
			'details'     => $flat,
		);
	}

	/**
	 * Loopback GET request, without cookies.
	 *
	 * @param string $url URL.
	 * @return Response
	 */
	private function fetch( string $url ): array {
		$response = \wp_remote_get(
			$url,
			array(
				'timeout'     => 10,
				'redirection' => 0,
				'headers'     => array( 'Accept' => 'application/json' ),
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify'   => \apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core filter, as in Site Health's loopback test.
			)
		);

		if ( \is_wp_error( $response ) ) {
			return array(
				'url'              => $url,
				'status'           => 0,
				'content_type'     => '',
				'body'             => '',
				'www_authenticate' => '',
				'error'            => $response->get_error_message(),
			);
		}

		return array(
			'url'              => $url,
			'status'           => (int) \wp_remote_retrieve_response_code( $response ),
			'content_type'     => (string) \wp_remote_retrieve_header( $response, 'content-type' ),
			'body'             => \wp_remote_retrieve_body( $response ),
			'www_authenticate' => (string) \wp_remote_retrieve_header( $response, 'www-authenticate' ),
			'error'            => '',
		);
	}

	/**
	 * JSON object of a response, if it is one.
	 *
	 * @param Response $response Response.
	 * @return array<string, mixed>|null
	 */
	private function json( array $response ): ?array {
		$data = \json_decode( $response['body'], true );

		return \str_contains( $response['content_type'], 'json' ) && \is_array( $data ) ? $data : null;
	}

	/**
	 * Pretty permalinks: the issuer can't contain a ?rest_route= query.
	 *
	 * @return Check
	 */
	private function check_permalinks(): array {
		$label = \__( 'Pretty permalinks', 'solvebeam-oauth-server' );

		if ( '' === \get_option( 'permalink_structure' ) ) {
			return $this->result( $label, 'critical', \__( 'Permalinks are set to "Plain". OAuth discovery needs URLs under /wp-json/; choose any other permalink structure under Settings → Permalinks.', 'solvebeam-oauth-server' ) );
		}

		return $this->result( $label, 'good', \__( 'Permalinks are enabled, so all OAuth endpoints live under /wp-json/.', 'solvebeam-oauth-server' ), array( \__( 'Issuer', 'solvebeam-oauth-server' ) => $this->issuer() ) );
	}

	/**
	 * Authorization server metadata at `{issuer}/.well-known/…`.
	 *
	 * @param string $name `oauth-authorization-server` or `openid-configuration`.
	 * @return Check
	 */
	private function check_metadata( string $name ): array {
		/* translators: %s: well-known name, such as openid-configuration */
		$label    = \sprintf( \__( 'Authorization server metadata (%s)', 'solvebeam-oauth-server' ), $name );
		$response = $this->fetch( $this->issuer() . '/.well-known/' . $name );
		$data     = $this->json( $response );

		if ( '' !== $response['error'] ) {
			return $this->result( $label, 'recommended', \__( 'The site could not reach itself (loopback request). This says nothing yet about external clients; check the log after connecting one.', 'solvebeam-oauth-server' ), array( $response ) );
		}

		if ( 200 !== $response['status'] || null === $data ) {
			return $this->result( $label, 'critical', \__( 'The metadata did not come back as JSON with status 200. Clients can\'t find the authorization server.', 'solvebeam-oauth-server' ), array( $response ) );
		}

		if ( ( $data['issuer'] ?? null ) !== $this->issuer() ) {
			return $this->result( $label, 'critical', \__( 'The issuer in the metadata doesn\'t match its URL. Clients reject such metadata; a proxy or CDN may be changing the host or scheme.', 'solvebeam-oauth-server' ), array( $response ) );
		}

		return $this->result( $label, 'good', \__( 'The metadata is served as JSON, with the right issuer.', 'solvebeam-oauth-server' ), array( $response ) );
	}

	/**
	 * A REST route without token answers 401 with a WWW-Authenticate header
	 * that points to its protected resource metadata (RFC 9728).
	 *
	 * @return Check
	 */
	private function check_protected_resource(): array {
		$label    = \__( 'Protected resource metadata', 'solvebeam-oauth-server' );
		$response = $this->fetch( \rest_url( 'wp/v2/users/me' ) );

		if ( '' !== $response['error'] ) {
			return $this->result( $label, 'recommended', \__( 'The site could not reach itself (loopback request). This says nothing yet about external clients; check the log after connecting one.', 'solvebeam-oauth-server' ), array( $response ) );
		}

		if ( 401 !== $response['status'] || ! \preg_match( '/resource_metadata="([^"]+)"/', $response['www_authenticate'], $matches ) ) {
			return $this->result( $label, 'critical', \__( 'A REST route without token didn\'t answer 401 with a WWW-Authenticate header pointing to the resource metadata. Clients then don\'t know where to log in; a security plugin, proxy or the web server may be removing the header.', 'solvebeam-oauth-server' ), array( $response ) );
		}

		$metadata = $this->fetch( $matches[1] );
		$data     = $this->json( $metadata );

		if ( 200 !== $metadata['status'] || null === $data || ! \in_array( $this->issuer(), (array) ( $data['authorization_servers'] ?? array() ), true ) ) {
			return $this->result( $label, 'critical', \__( 'The resource metadata didn\'t come back as JSON naming this site\'s issuer.', 'solvebeam-oauth-server' ), array( $response, $metadata ) );
		}

		return $this->result( $label, 'good', \__( 'A REST route without token answers 401 and points to its resource metadata, which names this site\'s issuer.', 'solvebeam-oauth-server' ), array( $response, $metadata ) );
	}

	/**
	 * Clients also try the metadata in the site root, with the issuer path
	 * appended (RFC 8414 §3.1). WordPress answers those with a JSON 404, see
	 * DiscoveryController::reject_root_discovery_probes(), so clients move on.
	 * Hosts that intercept /.well-known/ answer themselves.
	 *
	 * @return Check
	 */
	private function check_root_probes(): array {
		$label = \__( 'Discovery in the site root', 'solvebeam-oauth-server' );
		$path  = (string) \wp_parse_url( $this->issuer(), \PHP_URL_PATH );
		$base  = (string) \wp_parse_url( \home_url(), \PHP_URL_SCHEME ) . '://' . (string) \wp_parse_url( \home_url(), \PHP_URL_HOST ) . ( \wp_parse_url( \home_url(), \PHP_URL_PORT ) ? ':' . \wp_parse_url( \home_url(), \PHP_URL_PORT ) : '' );

		$responses = array(
			$this->fetch( $base . '/.well-known/oauth-authorization-server' . $path ),
			$this->fetch( $base . '/.well-known/openid-configuration' . $path ),
		);

		$status = 'good';

		foreach ( $responses as $response ) {
			if ( '' !== $response['error'] ) {
				return $this->result( $label, 'recommended', \__( 'The site could not reach itself (loopback request). This says nothing yet about external clients; check the log after connecting one.', 'solvebeam-oauth-server' ), $responses );
			}

			if ( 200 === $response['status'] && null === $this->json( $response ) ) {
				return $this->result( $label, 'critical', \__( 'The site root answers these discovery URLs with a page instead of an error. Clients that try them first can choke on that.', 'solvebeam-oauth-server' ), $responses );
			}

			$from_wordpress = 404 === $response['status'] && 'not_found' === ( $this->json( $response )['error'] ?? null );

			if ( ! $from_wordpress ) {
				$status = 'recommended';
			}
		}

		if ( 'recommended' === $status ) {
			return $this->result( $label, 'recommended', \__( 'Not WordPress but the web server or host answers these discovery URLs in the site root. Clients that fall back to the URLs under /wp-json/ work; a client that only tries the site root can\'t find the metadata.', 'solvebeam-oauth-server' ), $responses );
		}

		return $this->result( $label, 'good', \__( 'These URLs reach WordPress, which answers 404, so clients continue with the metadata under /wp-json/.', 'solvebeam-oauth-server' ), $responses );
	}
}
