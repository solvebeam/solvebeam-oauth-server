/**
 * Playwright config for the screenshots.
 *
 * Extends the config of `@wordpress/scripts`, which logs in to WordPress
 * before the screenshots are taken. Requires a running `wp-env`.
 */
import { createRequire } from 'node:module';
import { defineConfig, devices } from '@playwright/test';

// Before the base config is loaded, which reads it.
process.env.WP_BASE_URL ??= 'http://localhost:8890';

const baseConfig = createRequire( import.meta.url )(
	'@wordpress/scripts/config/playwright.config.js'
);

export default defineConfig( {
	...baseConfig,
	testDir: '.',
	webServer: undefined,
	projects: [
		{
			name: 'chromium',
			use: {
				...devices[ 'Desktop Chrome' ],
				viewport: { width: 1280, height: 800 },
				deviceScaleFactor: 2,
			},
		},
	],
} );
