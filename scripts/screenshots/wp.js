/**
 * WordPress helpers for the screenshots.
 *
 * They run Playwright against `wp-env` with the fixtures of
 * `@wordpress/e2e-test-utils-playwright`.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const root = path.join( path.dirname( fileURLToPath( import.meta.url ) ), '../..' );

// Plugins that stay active, the others in `.wp-env.json` clutter the admin.
const keepActive = [
	'solvebeam-oauth-server/solvebeam-oauth-server',
	'solvebeam-oauth-server-screenshots/solvebeam-oauth-server-screenshots',
];

// The `wp-env` path of the seed script, see the `.` plugin in `.wp-env.json`.
const seedFile =
	'wp-content/plugins/solvebeam-oauth-server/scripts/screenshots/seed.php';

/**
 * Set the status of a plugin.
 *
 * @param {Object} requestUtils Request utils.
 * @param {string} slug         Plugin, for example `solvebeam-oauth-server/solvebeam-oauth-server`.
 * @param {string} status       Status, `active` or `inactive`.
 * @return {Promise<Object>} Plugin.
 */
function setPluginStatus( requestUtils, slug, status ) {
	return requestUtils.rest( {
		method: 'POST',
		path: `/wp/v2/plugins/${ slug }`,
		data: { status },
	} );
}

/**
 * Deactivate the other plugins and activate the plugin and the fictitious
 * MCP routes of `plugin/`.
 *
 * @param {Object} requestUtils Request utils.
 * @return {Promise<{deactivated: string[], activated: string[]}>} What changed, for `restorePlugins()`.
 */
export async function isolatePlugin( requestUtils ) {
	const plugins = await requestUtils.rest( {
		path: '/wp/v2/plugins',
		params: { status: 'active' },
	} );

	const active = plugins.map( ( item ) =>
		item.plugin.replace( /\.php$/, '' )
	);

	const deactivated = active.filter(
		( item ) => ! keepActive.includes( item )
	);

	for ( const item of deactivated ) {
		await setPluginStatus( requestUtils, item, 'inactive' );
	}

	const activated = keepActive.filter(
		( item ) => ! active.includes( item )
	);

	for ( const item of activated ) {
		await setPluginStatus( requestUtils, item, 'active' );
	}

	return { deactivated, activated };
}

/**
 * Restore the plugins that `isolatePlugin()` changed.
 *
 * @param {Object}   requestUtils        Request utils.
 * @param {Object}   changes             Changes of `isolatePlugin()`.
 * @param {string[]} changes.deactivated Deactivated plugins.
 * @param {string[]} changes.activated   Activated plugins.
 * @return {Promise<void>}
 */
export async function restorePlugins( requestUtils, { deactivated, activated } ) {
	for ( const item of [ ...activated ].reverse() ) {
		await setPluginStatus( requestUtils, item, 'inactive' );
	}

	for ( const item of deactivated ) {
		await setPluginStatus( requestUtils, item, 'active' );
	}
}

/**
 * Run the seed script with WP-CLI in `wp-env`.
 *
 * @param {string} command Command, see `scripts/screenshots/seed.php`.
 * @return {string} Output.
 */
export function seed( command ) {
	return execFileSync(
		'npx',
		[ 'wp-env', 'run', 'cli', 'wp', 'eval-file', seedFile, command ],
		{
			cwd: root,
			encoding: 'utf8',
			maxBuffer: 64 * 1024 * 1024,
			stdio: [ 'ignore', 'pipe', 'pipe' ],
		}
	);
}

/**
 * Seed state: the site URL, the connection with tokens and the demo user.
 *
 * @return {Object} State.
 */
export function seedState() {
	// The `wp-env` status lines surround the JSON.
	const line = seed( 'state' )
		.split( '\n' )
		.find( ( item ) => /^\{.*\}$/.test( item.trim() ) );

	if ( undefined === line ) {
		throw new Error( 'No seed state, is `wp-env` running?' );
	}

	return JSON.parse( line );
}

/**
 * Open an admin page of the plugin.
 *
 * @param {import('@playwright/test').Page} page    Page.
 * @param {string}                          baseURL Base URL.
 * @param {string}                          query   Query of `wp-admin/admin.php`.
 * @return {Promise<void>}
 */
export async function visitAdminPage( page, baseURL, query ) {
	await page.goto( new URL( `wp-admin/admin.php?${ query }`, baseURL ).href );
}

/**
 * Hide admin notices, pointers and the updates in the admin bar.
 *
 * @param {import('@playwright/test').Page} page Page.
 * @return {Promise<void>}
 */
export async function hideNotices( page ) {
	await page.addStyleTag( {
		content: `
			#wpbody-content :is( .notice, div.error, div.updated, .update-nag ),
			#wp-admin-bar-updates,
			.wp-pointer {
				display: none !important;
			}
		`,
	} );
}

/**
 * Give fonts and scripts a moment to finish rendering.
 *
 * @param {import('@playwright/test').Page} page Page.
 * @return {Promise<void>}
 */
export async function settle( page ) {
	await page.evaluate( () => document.fonts.ready );
	await page.waitForTimeout( 1000 );
}
