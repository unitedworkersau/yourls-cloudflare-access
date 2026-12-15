# Cloudflare Access for YOURLS

Sign in once through Cloudflare Access. After Cloudflare verifies the user, YOURLS opens the admin dashboard under the email address in the signed application token. Staff accounts and the list of approved emails live in Cloudflare.

**Author** Rajan Dangi <rajan.dangi@unitedworkers.org.au>

**Licence** Proprietary. See [LICENSE](LICENSE).

## Requirements

- Private YOURLS installation, tested with YOURLS 1.10.6.
- PHP 8.3 or later in the 8.x series, cURL, OpenSSL and Composer 2.
- A dedicated [Cloudflare Access self-hosted application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) with a team domain and application audience (AUD) tag.
- HTTPS and outbound access from PHP to the team's public signing keys.

## Set up Cloudflare first

1. Protect the admin path, including its children and AJAX requests. For a staging site, protect the entire hostname. On a public shortener, keep ordinary short links public. Cover private statistics routes (`/keyword+`, `/keyword+all` and direct statistics URLs) with the same Access application if staff need them. Without an assertion, private statistics requests receive HTTP 403.
2. Set the login method to [One-time PIN](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/). Create an Allow policy with **Include → Emails** and the specific approved addresses. Review every Allow policy. Anyone admitted with a valid user token for this application has full YOURLS admin permissions.
3. If a second factor is required, [enable independent MFA](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/) and enforce it for the application. Cloudflare enforces login methods. The plugin verifies the resulting user identity.
4. Protect the origin against direct access, including install and upgrade routes where YOURLS skips plugin loading. Forward the `Cf-Access-Jwt-Assertion` header unchanged. Avoid caching admin responses.
5. Record your team domain and the application's AUD tag. A temporary email-protected Quick Tunnel provides a PIN prompt but lacks a dedicated application identity you control. Its shared issuer is rejected.

## Install and activate

Place the plugin in `user/plugins/yourls-cloudflare-access`. From that directory run

```sh
composer install --no-dev --prefer-dist --no-interaction --optimize-autoloader
```

In the server's `user/config.php`, keep `YOURLS_PRIVATE` set to `true` and add the following constants, replacing both examples. Use the lowercase team domain without a scheme, and the 64-character hexadecimal application AUD. No Cloudflare management API token is needed.

```php
define('YOURLS_CF_ACCESS_TEAM_DOMAIN', 'your-team.cloudflareaccess.com');
define('YOURLS_CF_ACCESS_AUD', 'REPLACE_WITH_THE_APPLICATION_AUD_TAG');
```

1. Keep server access and a backup of the local login configuration. Disable competing login plugins.
2. Open the **protected** admin URL, complete Cloudflare login and sign in to YOURLS once with the existing administrator account. Activate **Cloudflare Access** on the Plugins page. Activation checks the assertion on the current request before switching login methods.
3. In a fresh browser session, verify that an approved user reaches the dashboard after Cloudflare sign-in. Check the displayed email, logout, denial for an unapproved user, private statistics, public redirects and existing API clients.
4. Once tested, remove local staff entries. Keep `$yourls_user_passwords = [];` defined if no local accounts remain. YOURLS checks API signatures against configured users, so retain any necessary service accounts. Arrange a local maintenance account before a core upgrade.

To roll back, restore a working local administrator and deactivate the plugin, or temporarily move its directory outside the plugin directory if locked out. Keep origin protection enabled. Clear stale local login cookies when changing login methods.

## Request handling

The plugin verifies the RS256 signature, key ID, issuer, audience, application token type, timestamps, subject and email on protected requests. It uses [Cloudflare's public keys](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) and caches only the public key set and source metadata in the YOURLS option `uwu_cloudflare_access_jwks` for one hour. An unknown key can trigger an earlier refresh after one minute.

The plugin validates the full signing-key set before replacing the cache. The current request uses the validated set immediately, including any key retirements. If YOURLS does not save the set, subsequent requests use the previous cache until it expires or a refresh succeeds. An empty cache triggers another download.

After a failed download or malformed response, the plugin records the issuer and failure time in `uwu_cloudflare_access_jwks_failure` and waits one minute before retrying. If YOURLS cannot save the failure time, the next request that needs a refresh retries immediately. Previously cached keys work until their original expiry. Requests that need a new key receive HTTP 503 during the outage.

Missing or invalid assertions receive HTTP 403. This includes an unknown key ID when a fresh or successfully refreshed key set has no matching key. Configuration errors and verification outages receive HTTP 503. No local browser password fallback, persistent YOURLS login cookie or PHP session is required. Logout clears any existing YOURLS cookie and redirects to Cloudflare's [logout endpoint](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/), which can sign the user out of other Access applications.

The YOURLS API retains its own authentication. For Cloudflare users, the Tools page replaces the signature examples with instructions to use a dedicated YOURLS service account. If the Tools template changes and the plugin cannot identify the API section, it leaves the page intact. Signature requests for the signed-in Cloudflare identity still return an empty string. Explicit requests for other accounts keep their normal YOURLS signatures. Public redirects do not fetch keys.

## Tests

Run `composer test` with PHP 8.3+. The tests generate temporary RSA keys and use a controlled clock, a simulated Cloudflare endpoint and in-memory storage to test rotation, expiry, failed writes and recovery. When installed in YOURLS, the suite also runs against its real authentication and plugin hooks without connecting to the database. From a standalone checkout, point `YOURLS_ROOT` at a YOURLS installation with its Composer dependencies to enable these cases.

The Tools tests render the installed `admin/tools.php` in separate PHP processes with a test configuration and a disconnected YOURLS database wrapper. They cover translated headings, adjacent sections and missing markup. They do not load the site's configuration or require a Cloudflare tunnel.

## Linting and formatting

Run `composer install` with development dependencies in the plugin directory. The first Mago command downloads the platform binary from GitHub.

- `composer lint` runs Rector in dry-run mode, Mago lint, Mago static analysis (`composer mago:analyze`) and the Mago formatting check. It runs all four checks and exits with a nonzero status if any fail.
- `composer format` applies Rector changes followed by Mago formatting. Review the diff and run `composer test` afterward.

Both commands target `plugin.php`, `src/` and `tests/` with PHP 8.3 settings.

Mago reads YOURLS function and database class signatures from `../../../includes/` without checking core files. For a standalone checkout, update `source.includes` in `mago.toml` to point to the matching YOURLS checkout and keep `vendor` in the list.
