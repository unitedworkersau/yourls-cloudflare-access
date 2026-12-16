# Cloudflare Access for YOURLS

Cloudflare Access decides who can enter the application. The plugin verifies the signed application token and uses its email as the YOURLS identity for one request. Every accepted identity has full admin access. YOURLS still authenticates API clients.

## 1. Request routing

```mermaid
flowchart TD
    Browser[Staff browser] --> Edge[Cloudflare Access]
    Edge -->|Cf-Access-Jwt-Assertion| Protected[Admin or private statistics]
    Protected --> Hook["plugin.php · authenticate()"]
    Hook --> Verify["verifyRequest()"]
    Verify -->|Verified email| Account{Requested action}
    Verify -->|SignInDenied| Denied[403 Forbidden]
    Verify -->|VerificationUnavailable, bad Access settings or missing dependencies| Outage[503 Unavailable]
    Account -->|Sign in| Identity{YOURLS_USER}
    Identity -->|Unset| Login[Set email and fire login]
    Identity -->|Same email| Continue[Continue request]
    Identity -->|Different email| Denied
    Login --> Continue
    Account -->|Logout| Logout[Verify nonce and clear cookie]
    Logout -->|302| Exit[Cloudflare logout]
```

[plugin.php](plugin.php) forces admin pages to stay private through `is_private`. Its `shunt_is_valid_user` filter returns the previous result for API requests and requests outside admin and statistics. Public redirects can run without loading the plugin’s Composer dependencies or downloading keys.

- **Activation** requires a verified assertion on the activating request. Otherwise the plugin refuses activation and names the cause: a bad Access setting, a denied sign-in or unavailable verification.
- **Sign-in** reuses the verified email within the current PHP request. It creates no local staff account, PHP session or persistent YOURLS login cookie.
- **Logout** requires a valid assertion and a logout nonce bound to the verified email. The plugin rewrites the core logout link, whose nonce is shared by every user. The plugin fires `logout`, clears the YOURLS cookie and redirects to [Cloudflare’s logout endpoint](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/) at `/cdn-cgi/access/logout`. This can sign the user out of other Access applications.
- **Bookmarklets** stop at the core `bookmarklet` action until the request carries a nonce bound to the verified email. Without one, the plugin returns a confirmation page that cannot be framed. Instant (JSONP) bookmarklets receive a callback saying they are disabled.

## 2. Token verification

The configured Team domain must match the token's `iss` claim and is the only source of the signing-key set. The Application audience tag identifies the intended Access application. A Quick Tunnel can exercise the email PIN prompt, but the plugin rejects its shared Team domain. See [setup and activation](README.md#install-and-activate).

```mermaid
sequenceDiagram
    participant Hook as plugin.php
    participant Settings as AccessSettings
    participant Access
    participant Keys as SigningKeys
    participant JWT as firebase/php-jwt
    participant Claims as AccessClaims
    Hook->>Settings: access()
    Settings-->>Hook: Access built from the Access settings
    Hook->>Access: verify(assertion)
    Access->>Access: Check size, structure, RS256 and key ID
    Access->>Keys: resolve(team domain, key ID)
    Keys-->>Access: RSA public key
    Access->>JWT: decode(assertion, key)
    JWT-->>Access: Signature-verified claims
    Access->>Claims: verifiedEmail(claims, team domain, audience)
    Claims-->>Access: Validated email
    Access-->>Hook: Email for this request
```

The diagram follows a successful sign-in. [Access](src/Access.php) reads the unverified header only to check the algorithm and select a key. [AccessClaims](src/AccessClaims.php) checks that `iss` names the Team domain exactly, then the application token type, audience membership, expiry, issue time, subject and email. Issue and not-before times tolerate 60 seconds of clock skew. Expiry does not. The email comes from the signed claims. The separate email header is ignored.

| Outcome | Example | YOURLS response |
| --- | --- | --- |
| Verified email | Valid application token | Continue to the identity or logout checks |
| [SignInDenied](src/SignInDenied.php) | Missing assertion, invalid signature, rejected claims, or unknown Key ID within the refresh interval or after a successful Refresh | HTTP 403 |
| [VerificationUnavailable](src/VerificationUnavailable.php) | Required Refresh failed or is in its refresh cooldown, key set malformed or storage read threw an exception | HTTP 503 |

[AccessSettings](src/AccessSettings.php) reads the Access settings from `user/config.php` and builds `Access`, which checks the Team domain and Application audience tag formats. Requests, activation and the deploy check all validate through it, and its errors name the bad setting, never its value. The hook also returns 503 for invalid Access settings or missing dependencies. Error responses and verified responses use `Cache-Control: no-store, private`. On admin pages core then sends its own no-cache headers. For a 503 the plugin logs the exception chain. It keeps messages from its own code, such as the HTTP status of a failed key download, and logs only the class for library or storage exceptions. Tokens and stack traces are never logged.

## 3. Signing-key refresh

[SigningKeys](src/SigningKeys.php) resolves a key by Team domain and Key ID (`kid`), the only interface [Access](src/Access.php) uses. [SigningKeyCache](src/SigningKeyCache.php) owns the stored signing-key set and the last failed Refresh: their format, parsing a downloaded or stored key list, the set lifetime (3600 seconds), the refresh interval and the refresh cooldown (60 seconds each). It checks the stored set **before** the refresh cooldown, so a failed refresh leaves known keys usable until the set lifetime ends. [GLOSSARY.md](GLOSSARY.md) defines these terms.

```mermaid
flowchart TD
    Read[Read the stored set for the team domain] --> Fresh{Set under 3600 seconds old?}
    Fresh -->|Yes| Match{Key ID found?}
    Match -->|Yes| Use[Return public key]
    Match -->|No| Recent{Set under 60 seconds old?}
    Recent -->|Yes| Unknown[UnknownSigningKey · 403]
    Recent -->|No| Cooldown{Refresh failed in last 60 seconds?}
    Fresh -->|No or absent| Cooldown
    Cooldown -->|Yes| Unavailable[VerificationUnavailable · 503]
    Cooldown -->|No| Refresh[Download and validate the full set]
    Refresh -->|Failure| Record[Record failure time]
    Record --> Unavailable
    Refresh -->|Success| Save[Attempt to save validated set]
    Save --> Found{Key ID in new set?}
    Found -->|Yes| Use
    Found -->|No| Unknown
```

[SigningKeyDownload](src/SigningKeyDownload.php) downloads [Cloudflare’s signing-key set](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) from `https://<team-domain>/cdn-cgi/access/certs` with `yourls_http_get`, so `YOURLS_PROXY` applies. It does not follow redirects, gives up after 5 seconds and reads at most 128 KiB. php-jwt's `JWK::parseKeySet` parses the whole set, so one malformed key fails the Refresh. It indexes a key without a `kid` by its position and keeps the last of duplicate `kid`s; that is acceptable because the set comes only from the configured Team domain over TLS and the token header must name a `kid`. The stored set is parsed again on each lookup. A stored set that does not parse, or whose download time is not an integer between 0 and now, counts as absent, so the request refreshes. php-jwt rejects RSA keys under 2048 bits only when it checks a signature, so such a key makes verification unavailable (503).

[KeyStore](src/KeyStore.php) reads and writes stored values; a missing or non-array value reads as empty. [YourlsKeyStore](src/YourlsKeyStore.php) implements it with YOURLS options. SigningKeyCache stores two:

| Option | Persisted fields |
| --- | --- |
| `uwu_cloudflare_access_jwks` | Team domain, download time and signing-key set |
| `uwu_cloudflare_access_jwks_failure` | Team domain and last failed Refresh time |

Refreshes are not locked. When the set lifetime ends, concurrent requests may each refresh the set. Each validates its own download, so verification is unaffected.

If a write does not persist or throws, the current request still uses the newly validated set, including key retirements. Writes are logged, with the exception class, only when they throw: `yourls_update_option` returns false for an unchanged value, so a false return is not treated as an error. Later requests see whatever YOURLS persisted. If the failure time was not saved, the next request needing a refresh can refresh immediately.

## 4. Tools and API credentials

Of the hooks the plugin registers after a successful browser sign-in, two independent ones cover API credentials on the Tools page. The signature filter protects the browser identity even if a YOURLS template change prevents the notice from rendering.

```mermaid
flowchart TD
    Signed[Verified browser identity] --> Signature[auth_signature]
    Signed --> Tools[social_bookmarklet_buttons_after]
    Signature --> User{Requested username}
    User -->|Signed-in identity| Empty[Return an empty signature]
    User -->|Other account| Keep[Keep the original signature]
    Tools --> Buffer[YourlsTools buffers the page tail]
    Buffer --> Section{API section identified?}
    Section -->|Yes| Notice[Replace both examples with service account guidance]
    Section -->|No| Original[Leave the HTML unchanged]
```

YOURLS 1.10.6 has no hook for the API section. [YourlsTools](src/YourlsTools.php) locates the translated heading and requires the signature example before the next heading or `</main>`. It preserves the bookmarklets, prefix instructions, following sections and footer.

## Verification

The [test suite](README.md#tests) runs without a live Cloudflare tunnel or a database. Its YOURLS bootstrap refuses network requests through `shunt_yourls_http_request`; the failed refresh request case replaces that filter with a Cloudflare 503, so the Refresh runs through the production download. Option reads come from test filters, and storing the failure fails and is logged, as a storage error would be in production.

- [KeyFixture](tests/KeyFixture.php) supplies a controlled signing-key clock, simulated downloads and in-memory storage. Token timestamps still use the system clock.
- [Request tests](tests/request.php) run in separate PHP processes because YOURLS stores the user in a constant and terminates denied requests. The deactivation test runs `uninstall.php` in its own process too, recording the option calls it makes.
- [Tools tests](tests/run.php) render the installed `admin/tools.php` with a [test configuration](tests/tools/config.php) and [disconnected database wrapper](tests/tools/db.php). [Template variations](tests/tools/variants.php) exercise translations, missing markers and adjacent content.
