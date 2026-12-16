# Cloudflare Access for YOURLS

Manage staff accounts in Cloudflare Access. Staff sign in once. YOURLS uses the verified email from the signed token. **Every approved user gets full admin access.**

## Requirements

- Private YOURLS (tested on 1.10.6), PHP 8.x (8.3 or later), OpenSSL and Composer 2.
- HTTPS and outbound PHP access to Cloudflare’s public signing keys, directly or through `YOURLS_PROXY`.
- Staff identities with an email claim. Access service tokens have none and are rejected; use YOURLS service accounts for automation.
- A dedicated [Cloudflare Access self-hosted application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/). Quick Tunnels support PIN testing, but the plugin rejects their shared team domain.

## Set up Cloudflare first

1. Protect `/admin/` and all subpaths, including AJAX. Protect the entire staging hostname. On public shorteners, leave ordinary short links public. Leave `/yourls-api.php` outside Access so API clients keep using YOURLS service accounts.
2. Optionally, add a WAF custom rule that blocks bookmarklet requests at Cloudflare. The plugin already refuses them (YOURLS creates a link from a plain GET to the admin with `?u=` or `?up=` and no nonce, and has no setting to disable bookmarklets). The rule stops the plain form before it reaches the origin, but an encoded parameter name such as `%75` gets past it, so it is an extra layer, not a replacement. Open the domain, then **Security → Security rules → Create rule → Custom rules**. Name the rule `Block YOURLS bookmarklets`, select **Edit expression**, enter the expression below and choose the action **Block**. If YOURLS is installed in a subdirectory, add it to both paths.

   ```
   (http.request.uri.path in {"/admin/" "/admin/index.php"} and any(http.request.uri.args.names[*] in {"u" "up"}))
   ```

3. For private statistics, cover `/keyword+`, `/keyword+all` and direct statistics URLs with the same application. Missing assertions return HTTP 403. A separate application has a different application audience tag, so the plugin rejects its tokens.
4. Select [One-time PIN](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/). In an Allow policy, list approved addresses under **Include → Emails**. Review all Allow policies. If required, [enable independent MFA](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/) and enforce it for this application. Set the application cookie's SameSite attribute to Lax or Strict. Keep the session duration short: the plugin cannot revoke a token before it expires.
5. Block direct origin access with Cloudflare Tunnel, Authenticated Origin Pulls or a firewall that admits only Cloudflare. This includes `install.php` and `upgrade.php`, which skip plugins. Forward `Cf-Access-Jwt-Assertion` unchanged. Never cache admin or statistics responses; every response the plugin sends, signed in, denied (403) or unavailable (503), carries `Cache-Control: no-store, private`.
6. Synchronise the origin clock with NTP. The plugin tolerates 60 seconds of skew in `iat` and `nbf`. Expiry is exact.

## Install and activate

1. Place the plugin in `user/plugins/yourls-cloudflare-access` and install its dependencies there:

   ```sh
   composer install --no-dev --prefer-dist --no-interaction --optimize-autoloader
   ```

2. In `user/config.php`, keep `YOURLS_PRIVATE` set to `true` and add the Access settings. No Cloudflare API token is needed.

   ```php
   define('YOURLS_CF_ACCESS_TEAM_DOMAIN', 'your-team.cloudflareaccess.com'); // lowercase, no scheme
   define('YOURLS_CF_ACCESS_AUD', 'REPLACE_WITH_THE_APPLICATION_AUD_TAG');    // 64 hex characters
   ```

3. Keep server access, back up the login settings in `user/config.php` and deactivate other login plugins.
4. Open the **protected admin URL**, sign in through Cloudflare, then as an existing YOURLS administrator. Activate **Cloudflare Access** under **Plugins**. Activation needs a valid Cloudflare sign-in on that request; a refused activation names the setting to fix.
5. In a fresh browser session, check the dashboard, the displayed email, logout, that an unapproved email is refused, private statistics, public redirects and existing API clients.

### After testing

- Remove local staff accounts. Keep service accounts for the API, with long random passwords. If none remain, define `$yourls_user_passwords = [];`. Plan a local maintenance account for core upgrades.
- API clients sign requests with a service account's signature token. Print it from the YOURLS root:

  ```sh
  php -r "require 'includes/load-yourls.php'; echo yourls_auth_signature('api-user'), PHP_EOL;"
  ```

- Rotate `YOURLS_COOKIEKEY` only if a kept account signed in through a browser. Rotation also changes every API signature token.

### Keep it active

YOURLS silently deactivates a plugin whose `plugin.php` fails to load, for example mid-deploy, and admin falls back to YOURLS passwords. After each deploy, confirm that `active_plugins` lists `yourls-cloudflare-access/plugin.php`, or automate the check:

- Validate the settings with `AccessSettings::access()`, as the plugin does on each request.
- Deactivating under **Plugins** deletes the stored signing keys and stores `uwu_cloudflare_access_deactivated`, so a check can tell a deliberate deactivation apart. Activating again clears it.
- The plugin reads no setting for this. The United Workers deployment adds `define('YOURLS_CF_ACCESS_ENFORCE', true);` so its own deploy check re-enables the plugin.

### Roll back

Restore a local administrator, then deactivate the plugin under **Plugins**. If locked out, move the plugin folder out of `user/plugins/` for a while. Keep origin protection on, and clear old login cookies when switching login methods.

## Request handling

- **Logout** checks YOURLS's own logout nonce, then signs out of Cloudflare Access too.
- **Old login cookies**: signing in through Access expires any YOURLS login cookie left in the browser.
- **Title fetching** keeps the YOURLS check that refuses private and local hosts for signed-in users too.

[Architecture diagrams](architecture.md) cover routing, token verification and signing-key refresh.

## Tests

The tests need no database. In the plugin directory, run `composer install` with development dependencies, then `composer test`.

The YOURLS integration tests load YOURLS core from the installation around the plugin. For a standalone checkout, set `YOURLS_ROOT` to a YOURLS installation with its Composer dependencies; without one, those tests are skipped.

## Linting and formatting

- `composer lint` checks code with Rector and Mago without editing files.
- `composer format` applies fixes and formatting. Review the diff and rerun tests.

For standalone checkouts, update the YOURLS paths in `mago.toml` under `source.includes` and keep `vendor`.
