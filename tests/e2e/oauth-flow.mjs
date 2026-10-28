/**
 * End-to-end test: runs the full OAuth flow against a WordPress site, with
 * plain fetch() and no client library, so every step is visible.
 *
 * It plays both roles: the client (discovery, client identification, PKCE,
 * tokens) and the user in the browser (logging in and clicking "Allow"). The
 * protected resource is a core REST route, `/wp/v2/users/me`: any REST route
 * works.
 *
 * Two flows, differing in how the client identifies itself:
 *   cimd  Client ID Metadata Document: the client_id is an https URL. The
 *         document is served by dev/mu-plugins/solvebeam-oauth-server-dev-e2e-client.php,
 *         so this flow only works on the local dev environments.
 *   dcr   Dynamic Client Registration (POST /register), the fallback, as a
 *         public client (token_endpoint_auth_method none, no secret).
 *   dcr-confidential
 *         The same with an https redirect URI and token_endpoint_auth_method
 *         client_secret_basic: it gets a client_secret, and authenticates with
 *         HTTP Basic (client_secret_basic) and in the body (client_secret_post).
 *
 * Usage:
 *   node tests/e2e/oauth-flow.mjs [site-url]
 *
 * Environment:
 *   WP_URL     Site URL (default: http://127.0.0.1:9401, Playground), or pass it as argument.
 *   WP_USER    WordPress username (default: admin).
 *   WP_PASS    WordPress password (default: password).
 *   E2E_FLOWS  Comma-separated flows to run (default: cimd,dcr,dcr-confidential).
 *              Leave out `cimd` against a site without the dev mu-plugins.
 */

import { createHash, randomBytes } from 'node:crypto';

const siteUrl = ( process.argv[ 2 ] ?? process.env.WP_URL ?? 'http://127.0.0.1:9401' ).replace( /\/$/, '' );
const user = process.env.WP_USER ?? 'admin';
const pass = process.env.WP_PASS ?? 'password';
const flows = ( process.env.E2E_FLOWS ?? 'cimd,dcr,dcr-confidential' ).split( ',' ).map( ( flow ) => flow.trim() );
const resourceUrl = `${ siteUrl }/wp-json/wp/v2/users/me`;
const otherUrl = `${ siteUrl }/wp-json/wp/v2/settings`;

// Must match dev/mu-plugins/solvebeam-oauth-server-dev-e2e-client.php.
const cimdClientId = 'https://e2e-client.solvebeam-oauth-server.invalid/client.json';

function fail( message ) {
	console.error( `\n✗ ${ message }` );
	process.exit( 1 );
}

function expect( condition, message ) {
	if ( ! condition ) {
		fail( message );
	}
}

// Logs every request, so you can see the discovery sequence.
async function loggingFetch( url, init ) {
	const response = await fetch( url, init );
	console.log( `  ${ ( init?.method ?? 'GET' ).padEnd( 4 ) } ${ String( url ).replace( siteUrl, '' ) } → ${ response.status }` );
	return response;
}

function base64url( buffer ) {
	return buffer.toString( 'base64' ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
}

async function token( params, headers = {} ) {
	const response = await loggingFetch( metadata.token_endpoint, {
		method: 'POST',
		headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
		body: new URLSearchParams( params ),
	} );

	return { status: response.status, body: await response.json() };
}

function getWithToken( url, accessToken ) {
	return loggingFetch( url, { headers: { authorization: `Bearer ${ accessToken }` } } );
}

/**
 * Does what the user would do in the browser: log in, open the consent
 * screen, click "Allow", and return the code from the redirect.
 */
async function approveInBrowser( url, redirectUrl ) {
	const login = await fetch( `${ siteUrl }/wp-login.php`, {
		method: 'POST',
		redirect: 'manual',
		headers: {
			cookie: 'wordpress_test_cookie=WP%20Cookie%20check',
			'content-type': 'application/x-www-form-urlencoded',
		},
		body: new URLSearchParams( { log: user, pwd: pass, testcookie: '1' } ),
	} );

	const cookie = login.headers
		.getSetCookie()
		.map( ( c ) => c.split( ';' )[ 0 ] )
		.join( '; ' );

	expect( cookie.includes( 'wordpress_logged_in' ), `Login as "${ user }" failed (HTTP ${ login.status }). Check WP_USER / WP_PASS.` );

	const consent = await fetch( url, { headers: { cookie } } );
	const html = await consent.text();
	const nonce = html.match( /name="solvebeam_oauth_nonce" value="([^"]+)"/ )?.[ 1 ];

	expect( nonce, `No consent screen at ${ url } (HTTP ${ consent.status }):\n${ html.slice( 0, 500 ) }` );

	const clientName = html.match( /<strong>([^<]+)<\/strong>/ )?.[ 1 ];
	console.log( `  consent screen shown for "${ clientName }", clicking "Allow"` );

	const approve = await fetch( url, {
		method: 'POST',
		redirect: 'manual',
		headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
		body: new URLSearchParams( { solvebeam_oauth_nonce: nonce, solvebeam_oauth_approve: '1' } ),
	} );

	const location = approve.headers.get( 'location' );
	const code = location && new URL( location ).searchParams.get( 'code' );

	expect( code && location.startsWith( redirectUrl ), `Approval did not redirect back with a code (HTTP ${ approve.status }, Location: ${ location })` );

	return code;
}

let metadata;

async function runFlow( flow ) {
	console.log( `\n=== ${ flow.toUpperCase() } flow ===\n` );
	console.log( `Resource: ${ resourceUrl }\n` );

	console.log( '1. Request without a token (expect 401 → discovery):' );
	const unauthorized = await loggingFetch( resourceUrl );
	const challenge = unauthorized.headers.get( 'www-authenticate' ) ?? '';
	const resourceMetadataUrl = challenge.match( /resource_metadata="([^"]+)"/ )?.[ 1 ];

	expect( 401 === unauthorized.status && resourceMetadataUrl, `Expected a 401 with resource_metadata, got ${ unauthorized.status } "${ challenge }".` );

	const resourceMetadata = await ( await loggingFetch( resourceMetadataUrl ) ).json();
	expect( resourceUrl === resourceMetadata.resource, `Protected resource metadata names "${ resourceMetadata.resource }" as resource.` );

	const issuer = resourceMetadata.authorization_servers[ 0 ];
	metadata = await ( await loggingFetch( `${ issuer }/.well-known/openid-configuration` ) ).json();
	expect( issuer === metadata.issuer, `Authorization server metadata names "${ metadata.issuer }" as issuer.` );

	console.log( '\n2. Client identification:' );
	// CIMD: the document lists http://localhost/callback without a port, so
	// this also checks that loopback redirects may use any port (RFC 8252).
	const redirectUrl = {
		cimd: 'http://localhost:33419/callback',
		dcr: 'http://localhost:33418/callback',
		'dcr-confidential': 'https://e2e-client.solvebeam-oauth-server.invalid/callback',
	}[ flow ];
	let clientId = cimdClientId;
	let clientSecret = null;

	if ( flow.startsWith( 'dcr' ) ) {
		const registration = await loggingFetch( metadata.registration_endpoint, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify( {
				client_name: `SolveBeam OAuth Server e2e test (${ flow })`,
				redirect_uris: [ redirectUrl ],
				grant_types: [ 'authorization_code', 'refresh_token' ],
				response_types: [ 'code' ],
				token_endpoint_auth_method: 'dcr-confidential' === flow ? 'client_secret_basic' : 'none',
			} ),
		} );

		const registered = await registration.json();
		clientId = registered.client_id;
		clientSecret = registered.client_secret ?? null;
		expect( clientId?.startsWith( 'solvebeam_oauth_client_' ), `Expected a registered client_id, got "${ clientId }".` );
		expect( ( 'dcr-confidential' === flow ) === ( null !== clientSecret ), `Expected a client_secret only for client_secret_basic, got ${ JSON.stringify( registered ) }.` );
	} else {
		expect( metadata.client_id_metadata_document_supported, 'client_id_metadata_document_supported is not advertised.' );
	}

	console.log( `  client_id: ${ clientId }` );

	// How the client authenticates at the token endpoint: a confidential
	// client with HTTP Basic (client_secret_basic), a public one with only its
	// client_id in the body.
	const basic = { authorization: `Basic ${ Buffer.from( `${ encodeURIComponent( clientId ) }:${ encodeURIComponent( clientSecret ) }` ).toString( 'base64' ) }` };
	const auth = ( params ) => ( clientSecret ? token( params, basic ) : token( { ...params, client_id: clientId } ) );

	console.log( '\n3. User approves in the browser:' );
	const verifier = base64url( randomBytes( 32 ) );
	const authorizationUrl = new URL( metadata.authorization_endpoint );

	authorizationUrl.search = new URLSearchParams( {
		response_type: 'code',
		client_id: clientId,
		redirect_uri: redirectUrl,
		state: base64url( randomBytes( 16 ) ),
		code_challenge: base64url( createHash( 'sha256' ).update( verifier ).digest() ),
		code_challenge_method: 'S256',
		resource: resourceUrl,
	} );

	const code = await approveInBrowser( authorizationUrl, redirectUrl );

	console.log( '\n4. Exchange code for tokens:' );
	const issued = await auth( {
		grant_type: 'authorization_code',
		code,
		redirect_uri: redirectUrl,
		code_verifier: verifier,
		resource: resourceUrl,
	} );

	expect( 200 === issued.status && issued.body.access_token, `Token exchange failed: ${ JSON.stringify( issued.body ) }` );

	console.log( '\n5. Use the access token:' );
	const me = await getWithToken( resourceUrl, issued.body.access_token );
	expect( 200 === me.status, `Resource refused the access token (HTTP ${ me.status }).` );
	console.log( `  signed in as "${ ( await me.json() ).name }"` );

	const other = await getWithToken( otherUrl, issued.body.access_token );
	expect( 401 === other.status, `Another route accepted the access token (HTTP ${ other.status }).` );
	console.log( '  another route refuses the token' );

	console.log( '\n6. Refresh (rotation):' );
	const refreshed = await auth( { grant_type: 'refresh_token', refresh_token: issued.body.refresh_token } );
	expect( 200 === refreshed.status && refreshed.body.access_token, `Refresh failed: ${ JSON.stringify( refreshed.body ) }` );
	expect( 200 === ( await getWithToken( resourceUrl, refreshed.body.access_token ) ).status, 'Resource refused the refreshed access token.' );

	// A used refresh token keeps working until a newer one is used: for clients that lose a refresh response.
	const reused = await auth( { grant_type: 'refresh_token', refresh_token: issued.body.refresh_token } );
	expect( 200 === reused.status, `The old refresh token is refused before a newer one was used: ${ JSON.stringify( reused.body ) }` );
	console.log( '  the old refresh token still works until a newer one is used' );

	const newer = await auth( { grant_type: 'refresh_token', refresh_token: reused.body.refresh_token } );
	expect( 200 === newer.status, `The newest refresh token is refused: ${ JSON.stringify( newer.body ) }` );

	const superseded = await auth( { grant_type: 'refresh_token', refresh_token: issued.body.refresh_token } );
	expect( 400 === superseded.status, `The old refresh token still works after a newer one was used (HTTP ${ superseded.status }).` );
	console.log( '  once a newer refresh token is used, the old one is refused' );

	console.log( '\n7. Client authentication:' );
	const latest = { grant_type: 'refresh_token', refresh_token: newer.body.refresh_token };

	if ( clientSecret ) {
		const anonymous = await token( latest );
		expect( 401 === anonymous.status, `A confidential client refreshed without its secret (HTTP ${ anonymous.status }).` );

		const wrongSecret = await token( latest, { authorization: `Basic ${ Buffer.from( `${ clientId }:wrong` ).toString( 'base64' ) }` } );
		expect( 401 === wrongSecret.status, `A wrong client_secret was accepted (HTTP ${ wrongSecret.status }).` );
		console.log( '  without its secret, or with a wrong one, a confidential client is refused' );

		const post = await token( { ...latest, client_id: clientId, client_secret: clientSecret } );
		expect( 200 === post.status, `client_secret_post was refused: ${ JSON.stringify( post.body ) }` );
		console.log( '  client_secret_post works too' );

		// RFC 6749 §2.3: one authentication method per request.
		const both = await token( { ...latest, client_secret: clientSecret }, basic );
		expect( 400 === both.status, `Basic and client_secret_post at once were accepted (HTTP ${ both.status }).` );
		console.log( '  two authentication methods at once are refused' );
	} else {
		// RFC 6749 §6: a public client doesn't have to send its client_id when it refreshes.
		const withoutClientId = await token( latest );
		expect( 200 === withoutClientId.status, `A refresh without client_id was refused: ${ JSON.stringify( withoutClientId.body ) }` );
		console.log( '  a public client may refresh without its client_id' );

		const unknown = await token( { ...latest, client_id: 'solvebeam_oauth_client_unknown' } );
		expect( 401 === unknown.status, `An unknown client_id was accepted (HTTP ${ unknown.status }).` );
		console.log( '  an unknown client is refused' );

		const withSecret = await token( { ...latest, client_id: clientId, client_secret: 'made-up' } );
		expect( 401 === withSecret.status, `A public client was accepted with a client_secret (HTTP ${ withSecret.status }).` );
		console.log( '  a public client that sends a secret is refused' );
	}

	console.log( `\n✓ ${ flow.toUpperCase() } flow works end to end.` );
}

for ( const flow of flows ) {
	if ( ! [ 'cimd', 'dcr', 'dcr-confidential' ].includes( flow ) ) {
		fail( `Unknown flow "${ flow }" in E2E_FLOWS (use cimd, dcr, dcr-confidential).` );
	}

	await runFlow( flow );
}
