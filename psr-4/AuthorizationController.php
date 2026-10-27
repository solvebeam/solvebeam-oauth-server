<?php
/**
 * Authorization controller
 *
 * @author    SolveBeam
 * @copyright 2026 SolveBeam
 * @license   GPL-2.0-or-later
 * @package   SolveBeam\WordPressOAuthServer
 */

declare(strict_types=1);

namespace SolveBeam\WordPressOAuthServer;

use Psr\Log\LoggerInterface;
use WP_REST_Request;
use WP_REST_Response;

/**
 * Authorization controller class
 *
 * Authorization endpoint: WordPress login, user consent, PKCE.
 */
final class AuthorizationController {
	/**
	 * Construct.
	 *
	 * @param ClientRepository $clients Client repository.
	 * @param TokenStore       $tokens  Token store.
	 * @param LoggerInterface  $logger  Logger.
	 */
	public function __construct(
		/**
		 * Client repository.
		 */
		private readonly ClientRepository $clients,
		/**
		 * Token store.
		 */
		private readonly TokenStore $tokens,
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
		\add_action( 'rest_api_init', $this->register_routes( ... ) );
	}

	/**
	 * Register routes.
	 *
	 * @return void
	 */
	private function register_routes(): void {
		\register_rest_route(
			'solvebeam-oauth/v1',
			'/authorize',
			array(
				'methods'             => array( 'GET', 'POST' ),
				'callback'            => $this->authorize( ... ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Authorize.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	private function authorize( WP_REST_Request $request ): WP_REST_Response {
		$client_id             = (string) $request->get_param( 'client_id' );
		$redirect_uri          = (string) $request->get_param( 'redirect_uri' );
		$state                 = (string) $request->get_param( 'state' );
		$code_challenge        = (string) $request->get_param( 'code_challenge' );
		$code_challenge_method = (string) $request->get_param( 'code_challenge_method' );
		$resource              = (string) $request->get_param( 'resource' );

		$client = $this->clients->get( $client_id );

		$reason = match ( true ) {
			null === $client => 'unknown or blocked client',
			! RedirectUri::is_allowed( $redirect_uri, $client['redirect_uris'] ) => 'redirect_uri is not registered for this client',
			'S256' !== $code_challenge_method || '' === $code_challenge => 'PKCE code_challenge with method S256 is required',
			default => null,
		};

		if ( null !== $reason ) {
			$this->logger->notice(
				'Authorization request refused: {reason}.',
				array(
					'reason'       => $reason,
					'client_id'    => $client_id,
					'redirect_uri' => $redirect_uri,
				)
			);

			return new WP_REST_Response( 'Invalid authorization request.', 400 );
		}

		// Resource indicator (RFC 8707): the URL of the REST route the token is
		// for, such as an MCP server. The token will only be valid there. It's
		// optional, because not every client sends one (e.g. Copilot Studio):
		// without it, the token is valid for the whole REST API.
		if ( '' !== $resource && null === BearerTokenAuthentication::resource_route( $resource ) ) {
			$this->logger->notice(
				'Authorization request refused: resource {resource} is not a REST route of this site.',
				array(
					'client_id' => $client_id,
					'resource'  => $resource,
				)
			);

			$this->redirect_to_client(
				$redirect_uri,
				array(
					'error' => 'invalid_target',
					'state' => $state,
				)
			);
		}

		// The REST API only honors cookie auth when an X-WP-Nonce is sent, which a
		// plain browser navigation never does — so validate the login cookie here.
		// CSRF on the consent POST is covered by our own nonce below.
		if ( ! \is_user_logged_in() ) {
			$user_id = \wp_validate_auth_cookie( '', 'logged_in' );

			if ( $user_id ) {
				\wp_set_current_user( $user_id );
			}
		}

		if ( ! \is_user_logged_in() ) {
			// Not auth_redirect(): it checks the admin-path cookie, which the
			// browser doesn't send to /wp-json/, causing a login loop.
			$return_url = \add_query_arg( \array_map( 'rawurlencode', $request->get_query_params() ), \rest_url( 'solvebeam-oauth/v1/authorize' ) );

			\wp_safe_redirect( \wp_login_url( $return_url ) );
			exit;
		}

		// Consent form submitted.
		if ( 'POST' === $request->get_method() ) {
			// Not `_wpnonce`: the REST API would validate that as a wp_rest nonce.
			\check_admin_referer( 'solvebeam_oauth_authorize', 'solvebeam_oauth_nonce' );

			if ( empty( $_POST['solvebeam_oauth_approve'] ) ) {
				$this->logger->info(
					'User {user_id} denied client {client_id}.',
					array(
						'user_id'   => \get_current_user_id(),
						'client_id' => $client_id,
					)
				);

				$this->redirect_to_client(
					$redirect_uri,
					array(
						'error' => 'access_denied',
						'state' => $state,
					)
				);
			}

			// Store approved CIMD clients too, so they show up in the admin.
			if ( \str_starts_with( $client_id, 'https://' ) ) {
				$this->clients->save( $client_id, $client, RegistrationType::Cimd );
			}

			$code = $this->tokens->create_code(
				array(
					'user_id'        => \get_current_user_id(),
					'client_id'      => $client_id,
					'redirect_uri'   => $redirect_uri,
					'code_challenge' => $code_challenge,
					'resource'       => $resource,
				)
			);

			$this->logger->info(
				'User {user_id} allowed client {client_id}.',
				array(
					'user_id'   => \get_current_user_id(),
					'client_id' => $client_id,
					'resource'  => $resource,
				)
			);

			$this->redirect_to_client(
				$redirect_uri,
				array(
					'code'  => $code,
					'state' => $state,
				)
			);
		}

		$this->render_consent_screen( $client, $client_id, $redirect_uri, $state, $code_challenge, $resource );
		exit;
	}

	/**
	 * Show consent screen.
	 *
	 * @param array{client_name: string} $client         Client.
	 * @param string                     $client_id      Client ID.
	 * @param string                     $redirect_uri   Redirect URI.
	 * @param string                     $state          State.
	 * @param string                     $code_challenge PKCE code challenge.
	 * @param string                     $resource_url   Resource (RFC 8707), empty for the whole REST API.
	 * @return void
	 */
	private function render_consent_screen( array $client, string $client_id, string $redirect_uri, string $state, string $code_challenge, string $resource_url ): void {
		// The REST server already sent a JSON content type, so override it; also
		// refuse framing to prevent clickjacked consent.
		\header( 'Content-Type: text/html; charset=utf-8' );
		\header( 'X-Frame-Options: DENY' );
		\header( 'Cache-Control: no-store' );

		// Who vouches for the client name (Client ID Metadata Document host), and
		// a warning for localhost redirects: any local app can claim to be any
		// client that way, so the user must know they started this themselves.
		$notes = '';

		if ( \str_starts_with( $client_id, 'https://' ) ) {
			$notes .= \sprintf(
				'<p style="color:#666;font-size:14px;">%s <code>%s</code></p>',
				\esc_html__( 'Client identity published by', 'solvebeam-oauth-server' ),
				\esc_html( \wp_parse_url( $client_id, \PHP_URL_HOST ) )
			);
		}

		if ( RedirectUri::is_loopback_host( \wp_parse_url( $redirect_uri, \PHP_URL_HOST ) ) ) {
			$notes .= \sprintf(
				'<p style="background:#fcf0e3;padding:.75em;font-size:14px;">%s</p>',
				\esc_html__( 'This client runs on your own computer. Only allow this if you just started connecting it yourself.', 'solvebeam-oauth-server' )
			);
		}

		$question = \sprintf(
			/* translators: 1: client name, 2: user login */
			\esc_html__( 'Allow %1$s to access this site as %2$s?', 'solvebeam-oauth-server' ),
			'<strong>' . \esc_html( $client['client_name'] ) . '</strong>',
			'<strong>' . \esc_html( \wp_get_current_user()->user_login ) . '</strong>'
		);

		$nonce = \wp_create_nonce( 'solvebeam_oauth_authorize' );
		\printf(
			'<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%1$s</title>
			<body style="font:16px sans-serif;max-width:32em;margin:4em auto;padding:0 1em;">
			<h1>%1$s</h1>
			<p>%2$s</p>
			<p style="color:#666;font-size:14px;">%14$s %15$s</p>
			<p style="color:#666;font-size:14px;">%10$s <code>%11$s</code></p>
			%12$s
			<form method="post">
				<input type="hidden" name="solvebeam_oauth_nonce" value="%3$s">
				<input type="hidden" name="client_id" value="%4$s">
				<input type="hidden" name="redirect_uri" value="%5$s">
				<input type="hidden" name="state" value="%6$s">
				<input type="hidden" name="code_challenge" value="%7$s">
				<input type="hidden" name="code_challenge_method" value="S256">
				<input type="hidden" name="resource" value="%13$s">
				<button name="solvebeam_oauth_approve" value="1">%8$s</button>
				<button name="solvebeam_oauth_approve" value="0">%9$s</button>
			</form></body>',
			\esc_html__( 'Connect', 'solvebeam-oauth-server' ),
			$question, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above.
			\esc_attr( $nonce ),
			\esc_attr( $client_id ),
			\esc_attr( $redirect_uri ),
			\esc_attr( $state ),
			\esc_attr( $code_challenge ),
			\esc_html__( 'Allow', 'solvebeam-oauth-server' ),
			\esc_html__( 'Deny', 'solvebeam-oauth-server' ),
			\esc_html__( 'You will be redirected to', 'solvebeam-oauth-server' ),
			\esc_html( \wp_parse_url( $redirect_uri, \PHP_URL_HOST ) ),
			$notes, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above.
			\esc_attr( $resource_url ),
			\esc_html__( 'Access to', 'solvebeam-oauth-server' ),
			'' === $resource_url
				? \esc_html__( 'the whole REST API', 'solvebeam-oauth-server' )
				: '<code>' . \esc_html( (string) \wp_parse_url( $resource_url, \PHP_URL_PATH ) ) . '</code>'
		);
	}

	/**
	 * Sends the browser back to the (already validated) client redirect URI.
	 * wp_safe_redirect() would refuse the external host, so use wp_redirect().
	 *
	 * @param string                $redirect_uri Redirect URI.
	 * @param array<string, string> $args         Query arguments.
	 * @return never
	 */
	private function redirect_to_client( string $redirect_uri, array $args ): never {
		$args = \array_map( 'rawurlencode', \array_filter( $args, fn( $value ) => '' !== $value ) );

		\wp_redirect( \add_query_arg( $args, $redirect_uri ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
		exit;
	}
}
