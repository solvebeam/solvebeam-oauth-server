# SolveBeam OAuth Server

An OAuth 2.1 server for the WordPress REST API. Apps and AI agents, such as MCP clients like Claude, Claude Code, ChatGPT and MCP Inspector, can connect to a WordPress site and act as the WordPress user who approved the connection. It supports PKCE, Client ID Metadata Documents and dynamic client registration.

The plugin is both sides of OAuth in one: the authorization server (login, consent, tokens) and the resource server (accepting those tokens on the REST API). It doesn't let users log in to WordPress with another provider, and it isn't an identity provider for single sign-on (no OpenID Connect ID tokens).

**Requirements:** WordPress 6.9+, PHP 8.3+, and **pretty permalinks** (anything but "Plain"). The OAuth issuer URL lives under `/wp-json/` and can't contain a `?rest_route=` query string.

## Screenshots

| | |
|---|---|
| ![Users allow an app to act as them, for one REST route](.wordpress-org/screenshot-1.png) | ![The dashboard shows the status, connections, clients and log](.wordpress-org/screenshot-2.png) |
| ![See who connected which app, and revoke connections](.wordpress-org/screenshot-3.png) | ![Each connection with its access and refresh tokens](.wordpress-org/screenshot-4.png) |
| ![Block or delete the apps that connect](.wordpress-org/screenshot-5.png) | ![Every OAuth request in the log, to troubleshoot a client](.wordpress-org/screenshot-6.png) |
| ![Check discovery the way a client does it](.wordpress-org/screenshot-7.png) | |

## How it works

All endpoints live under `/wp-json/solvebeam-oauth/v1`. The plugin doesn't need `/.well-known/` in the site root, which many shared hosts intercept.

| Endpoint | Purpose |
| --- | --- |
| `GET /oauth-protected-resource/{route}` | Protected resource metadata (RFC 9728), one per REST route, e.g. `…/oauth-protected-resource/wp/v2/users/me` |
| `GET /.well-known/openid-configuration` | Authorization server metadata |
| `POST /register` | Dynamic client registration (RFC 7591), fallback for clients without CIMD support |
| `GET/POST /authorize` | WordPress login + consent screen, returns an authorization code |
| `POST /token` | Code + PKCE verifier → access/refresh token; refresh token rotation |

The client finds all of this on its own:

1. The client calls a REST route without a token and gets a `401` with a `WWW-Authenticate: Bearer resource_metadata="…"` header pointing to the protected resource metadata of that route.
2. That document names the route's URL as the resource and the issuer `…/wp-json/solvebeam-oauth/v1`. Because the issuer has a path, clients also try `{issuer}/.well-known/openid-configuration`, which also lives under `/wp-json/`.
3. The client identifies itself (see below), sends the user to `/authorize` (WordPress login, then "Allow"), and exchanges the code for tokens.
4. Requests to that route with the bearer token run as that WordPress user, so the route's normal permission checks apply. Like application passwords, the token is checked in the `determine_current_user` filter, for REST requests only.

### Resources: which route accepts a token

Clients should send a resource indicator (RFC 8707) at `/authorize`: the URL of an existing REST route, such as `…/wp-json/wp/v2/users/me` or an MCP server's `…/wp-json/my-plugin/v1/mcp`. The MCP spec requires clients to send it. For a URL that isn't a REST route, the client gets `invalid_target`. The consent screen shows the route.

Not every client sends one: Microsoft Copilot Studio doesn't, neither at `/authorize` nor at registration, and nothing else in its requests tells which route it's for. Without a resource indicator, the token is valid for the whole REST API. The consent screen and the Connections list say so.

An access token with a resource only works on that route. On any other route, including `/batch/v1`, the token doesn't set a user at all and the request is refused with a `401`. Requests made internally while handling the request (`rest_do_request()`, embeds) run as the user, so normal capability checks apply there.

No route needs to opt in: any REST route can be a resource, and discovery works for every existing route. A plugin that offers an API, such as an MCP Adapter server, needs nothing extra.

Any logged-in user may connect a client. The token can't do more than that user can.

### Client identification

The server supports both ways the MCP spec offers for clients it has never seen before:

- **Client ID Metadata Documents (CIMD, preferred).** The `client_id` is an https URL, such as `https://claude.ai/oauth/mcp-oauth-client-metadata`, that serves the client's name and `redirect_uris` as JSON. The server fetches it at `/authorize` and checks that the document's `client_id` matches the URL exactly and that the redirect URI is listed. Once a user approved the client, it is stored, and that row also caches the document (it respects `Cache-Control: max-age`, within 5 minutes to 1 day). Clients nobody approved are fetched on each request and never stored. The metadata advertises this with `client_id_metadata_document_supported: true`. In Claude's connector dialog this is "Use Claude's published identity".
- **Dynamic Client Registration (DCR, fallback).** The client registers itself with `POST /register` and gets a `client_id` back. Without a `client_name`, the client is named after the host of its redirect URI. The client's `token_endpoint_auth_method` decides its type: with `none` it is public, with `client_secret_basic` (the default, RFC 7591 §2) or `client_secret_post` it is confidential and also gets a `client_secret`, stored as a SHA-256 hash. Other methods are refused.

At `/token`, every client must be known (registered via DCR, or a CIMD client a user approved) and not blocked. A confidential client authenticates with HTTP Basic (`client_secret_basic`, which RFC 6749 §2.3.1 requires servers to support) or with `client_id` and `client_secret` in the body (`client_secret_post`). Core's application passwords would claim the Basic header, so they are switched off for `/token`. A public client sends only its `client_id`, and may leave it out when it refreshes: the refresh token tells which client it is (RFC 6749 §6).

Safeguards for CIMD:

- Documents are fetched with `wp_safe_remote_get()`, which refuses private and loopback addresses (SSRF).
- Fetches don't follow redirects, time out after 5 seconds and are capped at 10 KB.
- The consent screen shows who published the client identity and where the user will be redirected.
- For `localhost` redirects, the consent screen shows a warning: any local app can claim to be any client that way.
- Loopback redirect URIs may use any port (RFC 8252 §7.3), because native clients pick a free port at runtime.

### Storage

Four custom tables, created and upgraded automatically (no activation hook needed):

| Table | Holds |
| --- | --- |
| `{prefix}solvebeam_oauth_clients` | Clients registered via DCR, and CIMD clients once a user approved them. `metadata` holds the full client metadata as JSON (the DCR request or the CIMD document); for CIMD clients the row also caches that document. Blocked clients can't be authorized. |
| `{prefix}solvebeam_oauth_grants` | Connections: a user's approval of a client ("Allow"), for one resource (RFC 8707), or empty for the whole REST API. Every approval is its own grant, so the same app on two devices can be revoked separately. |
| `{prefix}solvebeam_oauth_tokens` | Access tokens (1 hour) and refresh tokens (30 days), stored as SHA-256 hash only. Refresh tokens rotate on use; a used refresh token keeps working until the client uses a newer one. |
| `{prefix}solvebeam_oauth_log` | The log, see [Log](#log). Kept for 7 days. |

Authorization codes (2 minutes, single use) stay in transients. A daily cron job deletes expired tokens, revoked or expired grants after 30 days, and log entries after 7 days. Deleting a WordPress user deletes their grants.

Tokens carry a prefix (`solvebeam_oauth_access_token_`, `solvebeam_oauth_refresh_token_`). Bearer tokens without it belong to other plugins (for example a JWT plugin) and are left alone.

### Admin

**Authorizations** in the admin menu (for `manage_options`):

- **Connections:** who connected which app, to which resource, and when it was last used. Revoke one, several, or filter by app or user. **View** shows the details of a connection with all its tokens.
- **Tokens:** every access and refresh token, with its connection, when it was issued, used and expires, and its status (active, used, superseded, expired or revoked). Tokens are stored as hash only; the fingerprint shown is the start of that hash, the same one the log uses.
- **Status:** checks discovery the way a client does it, with requests from the site to itself, see [Troubleshooting a client](#troubleshooting-a-client). The dashboard shows the last result, and the same checks show up in Tools → Site Health.
- **Clients:** the known apps. Block an app (revokes its connections and refuses new ones), or delete it. **View** shows its registration, client type, token endpoint authentication method, redirect URIs, metadata and latest connections.
- **Log:** every OAuth-related request, see [Log](#log). Search on a client ID or token fingerprint to find the entries about it.

Dutch translations are included in `languages/`.

### Log

A [PSR-3](https://www.php-fig.org/psr/psr-3/) logger (`DatabaseLogger`, using `psr/log` 1, 2 or 3) writes to the log table. It's always on:

- **One entry per request** that reaches WordPress and has to do with OAuth: every `/.well-known/…` URL (also the discovery probes in the site root), every request to `/wp-json/solvebeam-oauth/v1/…`, and REST requests answered with a `401` or sent with a bearer token. It holds the method, URL, status, IP, user agent, a few request headers (`Accept`, `Authorization`, `Content-Type`, `Origin`, `MCP-Protocol-Version`, `CF-Ray`, `X-Forwarded-For`, …), the request body, the `Location` and `WWW-Authenticate` response headers and the error. Level: `info`, `warning` for 4xx, `error` for 5xx.
- **Why a request was refused:** an unknown client or redirect URI, a failed PKCE check, a client metadata document that can't be fetched, an access token for another resource, and so on.

Token diagnostics name a token by its fingerprint: the first 12 characters of its SHA-256 hash. The log entry of a refused token names it, so you can search the log for the `/token` response that issued it, or find out it was never issued here.

All entries of one request share a request ID.

### Connecting Microsoft Copilot Studio

Microsoft documents this in [Connect your agent to an existing MCP server](https://learn.microsoft.com/en-us/microsoft-copilot-studio/mcp-add-existing-server-to-agent). With this plugin:

1. In the agent, go to **Tools** → **Add a tool** → **New tool** → **Model Context Protocol**.
2. Fill in **Server name**, **Server description** and **Server URL**. The server URL is the MCP route, such as `https://example.com/wp-json/my-plugin/v1/mcp`. The orchestrator uses the description to decide when to call the server, so make it clear.
3. Set **Authentication** to **OAuth 2.0** and **Type** to **Dynamic discovery**. Copilot Studio then finds the endpoints on its own and registers itself with `POST /register`.
4. Select **Create**, then **Next**, then **Create a new connection** and **Add to agent**. Copilot Studio sends the user to the WordPress login and consent screen.

Things to know:

- **Only Streamable HTTP.** Copilot Studio no longer supports the SSE transport (since August 2025), so the MCP server must offer Streamable HTTP.
- **Use Dynamic discovery, not Dynamic or Manual.** *Manual* asks for a client ID and secret, which this plugin only hands out through dynamic client registration; there is no admin screen to create a client. *API key* isn't supported.
- **It registers as a public client.** It asks for `token_endpoint_auth_method` `none`, so it gets no `client_secret` (see [Client identification](#client-identification)). It refreshes tokens without sending its `client_id`, which RFC 6749 §6 allows.
- **No resource indicator.** The token is valid for the whole REST API, see [Resources](#resources-which-route-accepts-a-token).
- **Data policies apply.** Copilot Studio reaches MCP servers through Power Platform connectors, so a Power Platform data policy (DLP) that blocks connectors also blocks the MCP server.
- **Cloudflare may block it.** See [Cloudflare Bot Fight Mode](#cloudflare-bot-fight-mode).

### Troubleshooting a client

When a client such as Copilot Studio can't connect:

1. **Authorizations → Status.** Every check should be green. A loopback request takes the same public URL, but a firewall or CDN may still treat the client's servers differently (for example Cloudflare bot protection).
2. **Connect the client, then open Authorizations → Log.** It shows which URLs the client tried and what it got back.
3. **None of its requests in the log?** Then something in front of WordPress blocks them: a firewall, a CDN such as Cloudflare (check its security events for the client's IP or user agent), or a web server that intercepts `/.well-known/`.

#### Cloudflare Bot Fight Mode

Cloudflare's **Bot Fight Mode** (Security → Bots) blocks OAuth and MCP clients that connect from their own servers. Microsoft Copilot Studio, for example, connects from Microsoft's network (ASN 8075) without a user agent. Cloudflare answers with a **Managed Challenge**: an HTML page meant for browsers that a client can't solve. The request never reaches WordPress, so it doesn't show up in the log. In Cloudflare's security events it looks like this:

| Field | Value |
| --- | --- |
| Mitigation | Managed Challenge by Bot fight mode |
| ASN | 8075 - Microsoft Corporation |
| User agent | None |
| Path | `/wp-json/…/.well-known/openid-configuration` |

The Status checks can still be green: those requests come from the site itself, which Cloudflare treats differently.

What to do:

- **Bot Fight Mode (Free plan):** turn it off. It can't be skipped for specific paths, not even with a WAF custom rule.
- **Super Bot Fight Mode (Pro plan and up):** add a WAF custom rule with the action *Skip* → *All Super Bot Fight Mode rules* for requests whose path starts with `/wp-json/`, or only for the OAuth and MCP routes.

### Known trade-offs

- **No scopes yet.** A token means "this user, with all of their capabilities", on the route it was issued for, or on the whole REST API without one. The `scope` column on grants is reserved for this.
- **A resource indicator is optional.** Clients that don't send one, such as Copilot Studio, get a token for the whole REST API instead of one route.
- **Client secrets only through DCR.** Clients that register with a secret method get one, but there is no admin screen to create a client with a secret by hand (for example for Zapier or ChatGPT Actions).
- **No OpenID Connect.** The metadata is served as `openid-configuration` because clients look for it there, but no ID tokens are issued and the key set is empty.
- **DCR registrations accumulate**, and anyone can register a client. Delete unused ones under Authorizations → Clients. Clients using CIMD are only stored once a user approved them.
- **A used refresh token keeps working until a newer one is used.** RFC 9700 ([section 4.14.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2)) requires refresh token rotation for public clients and invalidates the previous refresh token right away. This is a deviation, comparable to the grace period of Auth0 and Okta: a client that refreshes twice at once, loses a refresh response or doesn't store the new refresh token keeps its connection. Microsoft Copilot Studio seems to need this: Entra ID never invalidates a refresh token on use. A stolen refresh token still stops working once the client refreshes.
- **An access token stays valid until it expires after a refresh.** Revoking the connection invalidates all its tokens immediately. They are kept until they expire, so the log can tell a revoked token from an unknown one.

## Development

```sh
npm install        # wp-env, Playground CLI, cloudflared
composer install   # PHPCS (WordPress standards), PHPStan, parallel-lint
```

### Static checks

```sh
composer test      # lint + phpcs + phpstan
composer phpcbf    # auto-fix coding standards
```

### Build

```sh
composer build     # build/solvebeam-oauth-server/ + build/solvebeam-oauth-server.<version>.zip
```

Two-stage rsync, as in the [SolveBeam plugin boilerplate](https://github.com/solvebeam/solvebeam-wordpress-plugin-boilerplate): stage 1 copies the source (respecting `.distignore`) and runs `composer install --no-dev`; stage 2 copies that again (respecting `.distignore`) to `build/solvebeam-oauth-server/`, generates the `.pot`, `.mo` and `.l10n.php` files and creates the ZIP with `wp dist-archive`.

### Translations

```sh
composer make-pot  # build, copy languages/ back, update the .po files from the new .pot
```

### A local WordPress

Pick one. Both mount this plugin (activated) and the dev mu-plugins from `dev/mu-plugins/`, and both set pretty permalinks. Login is `admin` / `password`. The ports differ from SolveBeam MCP's, so both can run side by side.

**WordPress Playground (no Docker, fastest):**

```sh
npm run playground   # → http://127.0.0.1:9401
```

The site runs in WebAssembly and resets on every start. Wait for `Ready!`. The very first request right after boot can fail, so just retry.

**wp-env (Docker, closer to production: Apache + MySQL):**

```sh
npm run env:start    # → http://localhost:8890
npm run env:stop
```

In the containers nothing listens on port 8890, so `dev/mu-plugins/solvebeam-oauth-server-dev-loopback.php` sends requests from the site to itself to the `wordpress` container. That keeps the Status checks green in wp-env.

### End-to-end test

`tests/e2e/oauth-flow.mjs` runs the complete flow with plain `fetch()`, so every step is visible. It plays both roles: the client (discovery, client identification, PKCE, tokens) and the user in the browser (logging in to WordPress and clicking "Allow"). The protected resource is a core route, `/wp/v2/users/me`. After the token exchange it checks that the token works there and not on another route, and that refresh tokens rotate.

It runs the flow twice:

- **`cimd`** uses a Client ID Metadata Document. That document is served by `dev/mu-plugins/solvebeam-oauth-server-dev-e2e-client.php` at a reserved `.invalid` URL, via core's `pre_http_request` filter. The plugin itself needs no test hooks, and the SSRF protection stays fully active.
- **`dcr`** registers the client via `POST /register`.

```sh
npm run test:e2e                                  # Playground (http://127.0.0.1:9401)
WP_URL=http://localhost:8890 npm run test:e2e     # wp-env
WP_URL=https://….trycloudflare.com npm run test:e2e
```

Use `WP_USER` / `WP_PASS` for other credentials. Against a site without the dev mu-plugins, such as a staging site, run only the DCR flow with `E2E_FLOWS=dcr`. Expected output includes:

```
✓ CIMD flow works end to end.
✓ DCR flow works end to end.
```

### Screenshots

The screenshots in [`.wordpress-org/`](.wordpress-org/) are generated with [Playwright](https://playwright.dev/), see [`scripts/screenshots/`](scripts/screenshots/). They need a running `wp-env`:

```sh
npm run env:start
npx playwright install chromium   # once
npm run screenshots
```

The captions are in [`captions.js`](scripts/screenshots/captions.js), the numbers match the screenshots.

The screenshots temporarily change the `wp-env` site and restore everything afterwards:

- [`seed.php`](scripts/screenshots/seed.php) copies the four tables of the plugin to `{table}_screenshots` and fills them with fictitious users, clients, connections, tokens and log entries. It sets the site name and switches the site to English, also for the consent screen, which uses the site language.
- The [screenshots plugin](scripts/screenshots/plugin/solvebeam-oauth-server-screenshots.php), mapped in `.wp-env.json`, registers fictitious MCP routes, because a resource indicator must be a REST route of the site. It is only active while the screenshots are taken.
- The other plugins are deactivated.

The raw screenshots are saved in `build/screenshots/`, then framed on a canvas with the plugin icon and the caption into `.wordpress-org/` and optimized. To adjust only the frame, run `npm run screenshots:frame`; no WordPress needed. If `wp-env` runs on another port than 8890, set `WP_BASE_URL`, for example `WP_BASE_URL=http://localhost:8898 npm run screenshots`.

If a run is interrupted, `npm run screenshots:clean` removes the demo data and restores the tables and options. To look at the demo data in the admin, run `npm run screenshots:seed`.

### Testing with online clients via a Cloudflare Quick Tunnel

Online clients connect from their own servers, so they need a public **https** URL. A [Cloudflare Quick Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/trycloudflare/) gives your local site one, without a Cloudflare account:

```sh
npm run playground          # or: npm run env:start
npm run tunnel:playground   # or: npm run tunnel:env
```

cloudflared prints a URL like `https://random-words.trycloudflare.com`.

**Why the dev tunnel mu-plugin is needed:** WordPress builds every URL from its stored `home` URL (`http://localhost…`), so without help the discovery documents would send the online client to `localhost`. `dev/mu-plugins/solvebeam-oauth-server-dev-tunnel.php` swaps in the tunnel hostname and marks the request as https, but only for `*.trycloudflare.com` and ngrok hostnames. It is mounted automatically by both environments. **Never install it on a real site.**

**Before you start a tunnel:**

- **Change the admin password.** The tunnel makes your local site public, and `admin` / `password` is the first thing anyone tries:
  ```sh
  npx wp-env run cli wp user update admin --user_pass='something-long'
  ```
  In Playground, change it in the admin under Users → Profile. Then use `WP_PASS` for the e2e test.
- **The URL changes every time you start the tunnel.**
- **Stop the tunnel (Ctrl+C) when you're done.**

**Troubleshooting:**

- **Every request returns an empty `404` from Cloudflare.** An existing `~/.cloudflared/config.yml` (from named tunnels) hijacks quick tunnels. The npm scripts avoid this by passing `--config dev/cloudflared-quick-tunnel.yml`.
- **The hostname doesn't resolve for the first minute.** Your OS may have cached the "not found" answer from before the tunnel existed. Wait a bit, or check with `dig @1.1.1.1 <host>`. Online clients aren't affected.
- **`HTTP 405` on the very first request after `npm run playground`.** Playground was still booting. Retry.

## Project layout

```
solvebeam-oauth-server.php                 plugin bootstrap: autoloader + Plugin::instance()
psr-4/                                     classes, namespace SolveBeam\WordPressOAuthServer
  Plugin.php                                 wires everything together
  DiscoveryController.php                    OAuth discovery metadata (/.well-known/…)
  RegistrationController.php                 dynamic client registration (/register)
  AuthorizationController.php                login + consent screen (/authorize)
  TokenController.php                        code/refresh token exchange (/token)
  Database.php                               custom tables (create/upgrade) + daily cleanup
  DatabaseLogger.php                         PSR-3 logger that writes to the log table
  RequestLogger.php                          one log entry per OAuth-related request
  SelfCheck.php                              discovery checks via loopback requests
  SiteHealth.php                             the self-check in Tools → Site Health
  ClientRepository.php                       clients table + Client ID Metadata Documents
  GrantRepository.php                        grants table: connections, revoke
  TokenStore.php                             codes (transients) and hashed tokens (table)
  RedirectUri.php                            redirect URI validation and matching
  BearerTokenAuthentication.php              determine_current_user, resource check, WWW-Authenticate
  Admin/                                     "Authorizations" admin menu: dashboard, status, connections, tokens, clients, log
languages/                                 translations: .pot, nl_NL .po (source) + generated .mo/.l10n.php
vendor/                                    Composer autoloader and psr/log (required at runtime)
dev/mu-plugins/solvebeam-oauth-server-dev-tunnel.php      dev-only: public tunnel URLs
dev/mu-plugins/solvebeam-oauth-server-dev-e2e-client.php  dev-only: CIMD document for the e2e test
dev/mu-plugins/solvebeam-oauth-server-dev-loopback.php    dev-only: loopback requests in wp-env, for the Status checks
dev/cloudflared-quick-tunnel.yml           keeps ~/.cloudflared/config.yml out of quick tunnels
tests/e2e/oauth-flow.mjs                   end-to-end test with plain fetch()
scripts/screenshots/                       Playwright screenshots for the README
.wordpress-org/                            plugin icon and screenshots
blueprint.json                             WordPress Playground setup
.wp-env.json                               wp-env setup
composer.json, phpcs.xml.dist, phpstan.neon.dist   static checks, build and translation scripts
.distignore, .gitattributes                excluded from the build ZIP and from git archives
```

## Abbreviations

| Abbreviation | Meaning |
| --- | --- |
| API | Application Programming Interface |
| ASN | Autonomous System Number (the network a request comes from) |
| CDN | Content Delivery Network |
| CIMD | Client ID Metadata Document(s) |
| DCR | Dynamic Client Registration (RFC 7591) |
| DLP | Data Loss Prevention (Power Platform data policies) |
| e2e | End-to-end (test) |
| HTTP(S) | Hypertext Transfer Protocol (Secure) |
| ID | Identifier |
| JSON | JavaScript Object Notation |
| JWT | JSON Web Token |
| MCP | Model Context Protocol |
| mu-plugin | Must-use plugin (WordPress) |
| OAuth | Open Authorization |
| OIDC | OpenID Connect |
| PHPCS | PHP CodeSniffer |
| PKCE | Proof Key for Code Exchange (RFC 7636) |
| PSR | PHP Standards Recommendation (PSR-3: logger interface) |
| REST | Representational State Transfer |
| RFC | Request for Comments (IETF standard) |
| S256 | SHA-256 code challenge method of PKCE |
| SHA-256 | Secure Hash Algorithm, 256 bits |
| SSE | Server-Sent Events (deprecated MCP transport) |
| SSRF | Server-Side Request Forgery |
| URI | Uniform Resource Identifier |
| URL | Uniform Resource Locator |
| WAF | Web Application Firewall |

## Links

- https://oauth.net/2.1/
- https://www.rfc-editor.org/rfc/rfc7636 (PKCE)
- https://www.rfc-editor.org/rfc/rfc7591 (Dynamic Client Registration)
- https://www.rfc-editor.org/rfc/rfc8707 (Resource Indicators)
- https://www.rfc-editor.org/rfc/rfc9728 (Protected Resource Metadata)
- https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/ (Client ID Metadata Document)
- https://modelcontextprotocol.io/specification/draft/basic/authorization
