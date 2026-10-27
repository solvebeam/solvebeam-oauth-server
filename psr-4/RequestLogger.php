<?php
/**
 * Request logger
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use WP_REST_Server;

/**
 * Request logger class
 *
 * Logs one entry per OAuth-related HTTP request, so it's visible what a
 * client asked for and what it got back:
 *
 * - every `/.well-known/…` request that reaches WordPress, such as the
 *   discovery probes in the site root;
 * - every request to this plugin's REST routes;
 * - REST requests with a bearer token, or answered with a 401, which carries
 *   our `WWW-Authenticate` challenge.
 *
 * Logged on `shutdown`, which also runs after `exit` (the consent screen,
 * redirects to the client, wp_send_json()), so the status code and response
 * headers are final. A client whose requests never show up here is blocked
 * before WordPress: by a firewall, a CDN or the web server.
 */
final class RequestLogger {
	/**
	 * Response data of the REST request, for errors.
	 *
	 * @var mixed
	 */
	private mixed $rest_data = null;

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
	 * Setup.
	 *
	 * @return void
	 */
	public function setup(): void {
		\add_filter( 'rest_pre_echo_response', $this->remember_rest_data( ... ), 999 );
		\add_action( 'shutdown', $this->log_request( ... ), 0 );
	}

	/**
	 * Remembers the response data of the main REST request; this filter doesn't
	 * run for internal requests.
	 *
	 * @param mixed $result Response data.
	 * @return mixed
	 */
	private function remember_rest_data( mixed $result ): mixed {
		$this->rest_data = $result;

		return $result;
	}

	/**
	 * Logs the request, if it's one of ours.
	 *
	 * @return void
	 */
	private function log_request(): void {
		if ( ( \defined( 'WP_CLI' ) && \WP_CLI ) || ! isset( $_SERVER['REQUEST_METHOD'] ) ) {
			return;
		}

		$status     = (int) \http_response_code();
		$method     = \sanitize_text_field( \wp_unslash( $_SERVER['REQUEST_METHOD'] ) );
		$uri        = (string) \wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Logged as is, to see exactly what the client asked for; escaped on display.
		$path       = (string) \wp_parse_url( $uri, \PHP_URL_PATH );
		$rest_route = \wp_is_serving_rest_request() ? (string) ( $GLOBALS['wp']->query_vars['rest_route'] ?? '' ) : '';
		$headers    = $this->response_headers();

		$is_ours = \str_contains( $path, '/.well-known/' )
			|| \str_starts_with( $rest_route, '/solvebeam-oauth/v1' )
			|| ( '' !== $rest_route && ( 401 === $status || \str_starts_with( $this->request_header( 'Authorization' ), 'Bearer ' ) ) );

		if ( ! $is_ours ) {
			return;
		}

		$level = match ( true ) {
			$status >= 500 => LogLevel::ERROR,
			$status >= 400 => LogLevel::WARNING,
			default        => LogLevel::INFO,
		};

		$context = array(
			'method'           => $method,
			'path'             => $path,
			'status'           => $status,
			'url'              => DatabaseLogger::redact_query( $uri ),
			'rest_route'       => $rest_route,
			'ip'               => \sanitize_text_field( \wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ) ),
			'user_agent'       => $this->request_header( 'User-Agent' ),
			'user_id'          => \did_action( 'set_current_user' ) ? \get_current_user_id() : 0,
			'duration_ms'      => isset( $_SERVER['REQUEST_TIME_FLOAT'] ) ? (int) \round( ( \microtime( true ) - (float) $_SERVER['REQUEST_TIME_FLOAT'] ) * 1000 ) : null,
			'request_headers'  => $this->request_headers(),
			'request_body'     => 'POST' === $method ? $this->request_body() : null,
			'response_headers' => $headers,
			'response_error'   => $status >= 400 ? $this->rest_error() : null,
		);

		$this->logger->log( $level, '{method} {path} {status}', \array_filter( $context, fn( $value ) => null !== $value && '' !== $value && array() !== $value ) );
	}

	/**
	 * Error of the REST response. A WP_Error's `code` is renamed, so the logger
	 * doesn't take it for an authorization code and redact it.
	 *
	 * @return mixed
	 */
	private function rest_error(): mixed {
		$data = $this->rest_data;

		if ( \is_array( $data ) && isset( $data['code'], $data['message'] ) ) {
			return array(
				'error_code' => $data['code'],
				'message'    => $data['message'],
			);
		}

		return $data;
	}

	/**
	 * Request header.
	 *
	 * @param string $name Name.
	 * @return string
	 */
	private function request_header( string $name ): string {
		$key = \strtoupper( \str_replace( '-', '_', $name ) );

		// PHP exposes these without the HTTP_ prefix.
		if ( ! \in_array( $key, array( 'CONTENT_TYPE', 'CONTENT_LENGTH' ), true ) ) {
			$key = 'HTTP_' . $key;
		}

		// Some Apache/CGI setups only expose the Authorization header as REDIRECT_HTTP_AUTHORIZATION.
		return \sanitize_text_field( \wp_unslash( (string) ( $_SERVER[ $key ] ?? $_SERVER[ 'REDIRECT_' . $key ] ?? '' ) ) );
	}

	/**
	 * The request headers that help to debug discovery and authorization:
	 * what the client accepts and sends, and where it comes from through a
	 * proxy or CDN. Of the Authorization header only the scheme, and whether
	 * the token is one of ours.
	 *
	 * @return array<string, string>
	 */
	private function request_headers(): array {
		$headers = array();

		foreach ( array( 'Accept', 'Content-Type', 'Origin', 'Referer', 'MCP-Protocol-Version', 'X-Forwarded-For', 'X-Forwarded-Proto', 'CF-Connecting-IP', 'CF-IPCountry', 'CF-Ray' ) as $name ) {
			$value = $this->request_header( $name );

			if ( '' !== $value ) {
				$headers[ $name ] = 'Referer' === $name ? DatabaseLogger::redact_query( $value ) : $value;
			}
		}

		$authorization = $this->request_header( 'Authorization' );

		if ( '' !== $authorization ) {
			$scheme = \strtok( $authorization, ' ' );
			$token  = (string) \substr( $authorization, \strlen( (string) $scheme ) + 1 );

			$headers['Authorization'] = \str_starts_with( $token, 'solvebeam_oauth_access_token_' )
				? $scheme . ' solvebeam_oauth_access_token_[redacted]'
				: $scheme . ' [redacted]';
		}

		return $headers;
	}

	/**
	 * Request body: form parameters, or a JSON body (/register), with
	 * sensitive values redacted by the logger.
	 *
	 * @return mixed
	 */
	private function request_body(): mixed {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only logged, with sensitive values redacted.
		if ( ! empty( $_POST ) ) {
			return \map_deep( \wp_unslash( $_POST ), 'sanitize_text_field' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		}

		$raw = WP_REST_Server::get_raw_data();

		if ( '' === $raw ) {
			return null;
		}

		$json = \json_decode( $raw, true );

		return \is_array( $json ) ? $json : $raw;
	}

	/**
	 * Response headers that matter for OAuth: where the client is sent, the
	 * authentication challenge, and the content type.
	 *
	 * @return array<string, string>
	 */
	private function response_headers(): array {
		$headers = array();

		foreach ( \headers_list() as $header ) {
			list( $name, $value ) = \array_map( 'trim', \explode( ':', $header, 2 ) + array( '', '' ) );

			if ( \in_array( \strtolower( $name ), array( 'location', 'www-authenticate', 'content-type' ), true ) ) {
				$headers[ $name ] = 'location' === \strtolower( $name ) ? DatabaseLogger::redact_query( $value ) : $value;
			}
		}

		return $headers;
	}
}
