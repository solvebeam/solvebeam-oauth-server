/**
 * Screenshots for the README.
 *
 * The numbers match `captions.js`. The raw screenshots go to
 * `build/screenshots`, `frame.js` frames them into `.wordpress-org`. The demo
 * data comes from `seed.php`.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from '@wordpress/e2e-test-utils-playwright';
import {
	isolatePlugin,
	restorePlugins,
	seed,
	seedState,
	visitAdminPage,
	hideNotices,
	settle,
} from './wp.js';

const root = path.join( path.dirname( fileURLToPath( import.meta.url ) ), '../..' );

const screenshotPath = ( number ) =>
	path.join( root, 'build/screenshots', `screenshot-${ number }.png` );

/*
 * The screenshots share the demo data, and the status checks at the end add
 * log entries, so they run in this order.
 */
test.describe.configure( { mode: 'serial' } );

test.describe( 'Screenshots', () => {
	let state = {};

	let pluginChanges = null;

	test.beforeAll( async ( { requestUtils, baseURL } ) => {
		/*
		 * `wp-env` of this project and the site of `WP_BASE_URL` must be
		 * the same site, before anything is changed.
		 */
		const { home } = seedState();

		if ( new URL( home ).origin !== new URL( baseURL ).origin ) {
			throw new Error(
				`\`wp-env\` runs on ${ home }, but \`WP_BASE_URL\` is ${ baseURL }. Run \`WP_BASE_URL=${ home } npm run screenshots\`.`
			);
		}

		pluginChanges = await isolatePlugin( requestUtils );

		seed( 'seed' );

		state = seedState();
	} );

	test.afterAll( async ( { requestUtils } ) => {
		seed( 'clean' );

		if ( null !== pluginChanges ) {
			await restorePlugins( requestUtils, pluginChanges );
		}
	} );

	test( '1. Consent screen', async ( { browser, baseURL } ) => {
		// A demo user, who isn't logged in yet: without the admin session.
		const context = await browser.newContext( {
			viewport: { width: 1280, height: 720 },
			deviceScaleFactor: 2,
			storageState: { cookies: [], origins: [] },
		} );

		const page = await context.newPage();

		const url = new URL( 'wp-json/solvebeam-oauth/v1/authorize', baseURL );

		url.search = new URLSearchParams( {
			response_type: 'code',
			client_id: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
			redirect_uri: 'https://claude.ai/api/mcp/auth_callback',
			state: 'screenshot',
			code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
			code_challenge_method: 'S256',
			resource: state.resource,
		} ).toString();

		// The authorization endpoint sends the user to the login first.
		await page.goto( url.href );
		await page.fill( '#user_login', state.user );
		await page.fill( '#user_pass', state.password );
		await page.click( '#wp-submit' );
		await page.waitForSelector( 'button[name="solvebeam_oauth_approve"][value="1"]' );

		// The screen is small and plain, enlarge it to fill the frame.
		await page.evaluate( () => {
			document.documentElement.style.zoom = '1.5';
		} );

		await settle( page );

		await page.screenshot( { path: screenshotPath( 1 ) } );

		await context.close();
	} );

	test( '2. Dashboard', async ( { page, baseURL } ) => {
		await page.setViewportSize( { width: 1280, height: 1000 } );

		await visitAdminPage( page, baseURL, 'page=solvebeam-oauth' );
		await hideNotices( page );
		await settle( page );

		await page.screenshot( { path: screenshotPath( 2 ) } );
	} );

	test( '3. Connections', async ( { page, baseURL } ) => {
		await visitAdminPage(
			page,
			baseURL,
			'page=solvebeam-oauth-connections'
		);
		await hideNotices( page );
		await settle( page );

		await page.screenshot( { path: screenshotPath( 3 ) } );
	} );

	test( '4. Connection with tokens', async ( { page, baseURL } ) => {
		// Down to the last token.
		await page.setViewportSize( { width: 1280, height: 1060 } );

		await visitAdminPage(
			page,
			baseURL,
			`page=solvebeam-oauth-connections&id=${ state.grant_id }`
		);
		await hideNotices( page );
		await settle( page );

		await page.screenshot( { path: screenshotPath( 4 ) } );
	} );

	test( '5. Clients', async ( { page, baseURL } ) => {
		await visitAdminPage( page, baseURL, 'page=solvebeam-oauth-clients' );
		await hideNotices( page );
		await settle( page );

		await page.screenshot( { path: screenshotPath( 5 ) } );
	} );

	test( '6. Log', async ( { page, baseURL } ) => {
		await page.setViewportSize( { width: 1280, height: 1000 } );

		await visitAdminPage( page, baseURL, 'page=solvebeam-oauth-log' );
		await hideNotices( page );
		await settle( page );

		await page.screenshot( { path: screenshotPath( 6 ) } );
	} );

	test( '7. Status', async ( { page, baseURL } ) => {
		await visitAdminPage( page, baseURL, 'page=solvebeam-oauth-status' );
		await hideNotices( page );
		await settle( page );

		await page.screenshot( { path: screenshotPath( 7 ) } );
	} );
} );
