# AGENTS.md

This plugin is a **thin wrapper**. Cloudflare Access is the authentication system: it signs staff in and sends a signed assertion. The plugin verifies that assertion and tells YOURLS which email is signed in. Keep it that small.

## Guardrails

- **Reuse first.** Before writing code, look for what already does the job: Cloudflare Access settings, php-jwt (`vendor/firebase/php-jwt`), or YOURLS core (`../../../includes`, documented at https://docs.yourls.org). Call YOURLS's public functions, hooks and filters (`yourls_get_option`, `yourls_update_option`, `yourls_http_get`, `yourls_status_header`, `shunt_*` filters) rather than reimplementing them.
- **Prefer deleting to adding.** Each new module, seam, cache rule or hardening must protect a concrete risk that Cloudflare, php-jwt and YOURLS leave open. State that risk in the change.
- **Plain, maintainable code.** A future maintainer should follow a sign-in from `plugin.php` to `Access::verify` in minutes.
- **Code explains itself.** Names and structure say what the code does. When code needs a comment to be understood, rename or restructure it instead. Comment only what code cannot show: a business rule, a security reason, or a YOURLS or Cloudflare quirk.
- **Tests guard behaviour.** Test through `Access::verify`, `SigningKeys::resolve` and YOURLS request cases. One test per behaviour; drop a test when another already covers its path.

## Before committing

`composer test`, `composer format` and `composer lint` (Rector and Mago) all pass. `composer install` with dev dependencies first, then restore production dependencies with `composer install --no-dev --prefer-dist --optimize-autoloader`.

## Where things are

- [GLOSSARY.md](GLOSSARY.md): domain terms. Use them in code, tests and docs.
- [architecture.md](architecture.md): request routing, verification and signing-key refresh.
