# Cloudflare Access for YOURLS

Manage staff accounts in Cloudflare Access. Staff sign in once. YOURLS uses the verified email from the signed token. **Every approved user gets full admin access.**

## Requirements

- Private YOURLS (tested on 1.10.6), PHP 8.x (8.3 or later), cURL, OpenSSL and Composer 2.
- HTTPS and outbound PHP access to Cloudflare’s public signing keys.
- A dedicated [Cloudflare Access self-hosted application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/). Quick Tunnels support PIN testing, but the plugin rejects their shared issuer.

## Set up Cloudflare first

1. Protect `/admin/` and all subpaths, including AJAX. Protect the entire staging hostname. On public shorteners, leave ordinary short links public.
2. For private statistics, cover `/keyword+`, `/keyword+all` and direct statistics URLs with the same application. Missing assertions return HTTP 403.
3. Select [One-time PIN](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/). In an Allow policy, list approved addresses under **Include → Emails**. Review all Allow policies. If required, [enable independent MFA](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/) and enforce it for this application.
4. Block direct origin access, including install and upgrade routes that skip plugins. Forward `Cf-Access-Jwt-Assertion` unchanged. Disable admin response caching.

## Install and activate

Place the plugin in `user/plugins/yourls-cloudflare-access`. From that directory, run

```sh
composer install --no-dev --prefer-dist --no-interaction --optimize-autoloader
```

In `user/config.php`, keep `YOURLS_PRIVATE` set to `true`. Replace these examples with your lowercase team domain (no scheme) and 64-character hexadecimal application audience (AUD) tag. No Cloudflare management API token is needed.

```php
define('YOURLS_CF_ACCESS_TEAM_DOMAIN', 'your-team.cloudflareaccess.com');
define('YOURLS_CF_ACCESS_AUD', 'REPLACE_WITH_THE_APPLICATION_AUD_TAG');
```

1. Keep server access, back up local login settings and disable competing login plugins.
2. Open the **protected admin URL**. Sign in through Cloudflare, then as an existing YOURLS administrator. Activate **Cloudflare Access** under **Plugins**. Activation requires a valid assertion on that request.
3. In a fresh session, check dashboard access, displayed email, logout, rejection of unapproved users, private statistics, public redirects and existing API clients.
4. Remove local staff accounts only after testing. Retain service accounts for API signatures. If no local accounts remain, define `$yourls_user_passwords = [];`. Arrange a local maintenance account before core upgrades.

**To roll back**, restore a local administrator and deactivate the plugin. If locked out, temporarily move the plugin outside `user/plugins/`. Keep origin protection enabled and clear stale login cookies when switching login methods.

## Request handling

[Architecture diagrams](architecture.md) cover routing, token verification, signing-key refresh and API credentials on the Tools page.

## Tests

In the plugin directory, run `composer install` with development dependencies, then `composer test`. For standalone integration tests, set `YOURLS_ROOT` to a YOURLS installation with its Composer dependencies.

## Linting and formatting

- `composer lint` checks code with Rector and Mago without editing files.
- `composer format` applies fixes and formatting. Review the diff and rerun tests.

For standalone checkouts, update the YOURLS paths in `mago.toml` under `source.includes` and keep `vendor`.
