# Cloudflare Access for YOURLS

Manage staff accounts in Cloudflare Access. Staff sign in once. YOURLS uses the verified email from the signed token. **Every approved user gets full admin access.**

## Requirements

- Private YOURLS (tested on 1.10.6), PHP 8.x (8.3 or later), OpenSSL and Composer 2.
- HTTPS and outbound PHP access to Cloudflare’s public signing keys, directly or through `YOURLS_PROXY`.
- Staff identities with an email claim. Access service tokens have none and are rejected; use YOURLS service accounts for automation.
- A dedicated [Cloudflare Access self-hosted application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/). Quick Tunnels support PIN testing, but the plugin rejects their shared team domain.

## Set up Cloudflare first

1. **Application:** protect `/admin/` with all subpaths, and `/keyword+`, `/keyword+all` and direct statistics URLs, with one application. On staging, protect the whole hostname. Leave short links and `/yourls-api.php` public.
2. **Policy:** use [One-time PIN](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/) and an Allow policy that lists approved emails. Add [independent MFA](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/) if required. Set the cookie's SameSite to Lax or Strict and keep sessions short: the plugin cannot revoke a token before it expires.
3. **Origin:** admit only Cloudflare (Tunnel, Authenticated Origin Pulls or a firewall), including `install.php` and `upgrade.php`, which skip plugins. Forward `Cf-Access-Jwt-Assertion` unchanged and never cache admin or statistics pages.
4. **Clock:** sync the origin with NTP. `iat` and `nbf` tolerate 60 seconds of skew; expiry is exact.
5. **Optional WAF rule:** the plugin already refuses bookmarklet requests. A rule stops the plain form at Cloudflare, but encoded names such as `%75` get past it. Under **Security → Security rules → Create rule → Custom rules**, use action **Block** with:

   ```
   (http.request.uri.path in {"/admin/" "/admin/index.php"} and any(http.request.uri.args.names[*] in {"u" "up"}))
   ```

## Install and activate

1. In `user/plugins/yourls-cloudflare-access`, run `composer install --no-dev --prefer-dist --no-interaction --optimize-autoloader`.
2. In `user/config.php`, keep `YOURLS_PRIVATE` set to `true` and add:

   ```php
   define('YOURLS_CF_ACCESS_TEAM_DOMAIN', 'your-team.cloudflareaccess.com'); // lowercase, no scheme
   define('YOURLS_CF_ACCESS_AUD', 'REPLACE_WITH_THE_APPLICATION_AUD_TAG');    // 64 hex characters
   ```

3. Back up the login settings and deactivate other login plugins.
4. Open `/admin/` through Cloudflare, log in as a YOURLS administrator and activate **Cloudflare Access** under **Plugins**. A refused activation names the setting to fix.
5. In a fresh session, test the dashboard, logout, an unapproved email, statistics, redirects and API clients.

## After activation

- **Accounts:** remove local staff accounts. Keep service accounts with long random passwords for the API, or set `$yourls_user_passwords = [];`.
- **API signature:** print a service account's token from the YOURLS root:

  ```sh
  php -r "require 'includes/load-yourls.php'; echo yourls_auth_signature('api-user'), PHP_EOL;"
  ```

- **Cookie key:** rotating `YOURLS_COOKIEKEY` changes every API signature.
- **Stay active:** YOURLS silently deactivates a plugin that fails to load, and admin falls back to passwords. Check `active_plugins` after each deploy, and validate settings with `AccessSettings::access()`. Deactivating under **Plugins** stores `uwu_cloudflare_access_deactivated` so a check can respect it. The United Workers deploy check also reads `YOURLS_CF_ACCESS_ENFORCE`.
- **Roll back:** restore a local administrator and deactivate the plugin. If locked out, move its folder out of `user/plugins/`.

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
