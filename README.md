# Cloudflare Access for YOURLS

Sign in once through Cloudflare Access. After Cloudflare verifies the user, YOURLS opens the admin dashboard under the email address in the signed application token. Staff accounts and the list of approved emails live in Cloudflare.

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

See the [architecture diagrams](architecture.md) for request routing, token verification, signing-key refresh, and how the Tools page handles API credentials.

## Tests

Run `composer test` from the plugin directory. For a standalone checkout, set `YOURLS_ROOT` to a YOURLS installation with its Composer dependencies to enable integration tests.

## Linting and formatting

Run `composer install` in the plugin directory.

- `composer lint` runs Rector and Mago checks without changing files.
- `composer format` applies Rector fixes and Mago formatting. Review the diff and run `composer test`.

For standalone checkouts, update the YOURLS paths in `mago.toml` under `source.includes` and keep `vendor`.
