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
    Verify -->|VerificationUnavailable or setup error| Outage[503 Unavailable]
    Account -->|Sign in| Identity{YOURLS_USER}
    Identity -->|Unset| Login[Set email and fire login]
    Identity -->|Same email| Continue[Continue request]
    Identity -->|Different email| Denied
    Login --> Continue
    Account -->|Logout| Logout[Verify nonce and clear cookie]
    Logout -->|302| Exit[Cloudflare logout]
```

[plugin.php](plugin.php) forces admin pages to stay private through `is_private`. Its `shunt_is_valid_user` filter returns the previous result for API requests and requests outside admin and statistics. Public redirects can run without loading the plugin’s Composer dependencies or fetching keys.

- **Activation** requires a verified assertion on the activating request. If verification fails, the plugin refuses activation.
- **Sign-in** reuses the verified email within the current PHP request. It creates no local staff account, PHP session or persistent YOURLS login cookie.
- **Logout** requires a valid assertion and a logout nonce bound to the verified email. The plugin rewrites the core logout link, whose nonce is shared by every user. The plugin fires `logout`, clears the YOURLS cookie and redirects to [Cloudflare’s logout endpoint](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/) at `/cdn-cgi/access/logout`. This can sign the user out of other Access applications.
- **Bookmarklets** stop at the core `bookmarklet` action until the request carries a nonce bound to the verified email. Without one, the plugin returns a confirmation page that cannot be framed. Instant (JSONP) bookmarklets receive a callback saying they are disabled.

## 2. Token verification

The configured team domain determines both the expected issuer and the key endpoint. The application audience (AUD) identifies the intended Access application. A Quick Tunnel can exercise the email PIN prompt, but the plugin rejects its shared issuer. See [setup and activation](README.md#install-and-activate).

```mermaid
sequenceDiagram
    participant Hook as plugin.php
    participant Access
    participant Keys as SigningKeys
    participant JWT as firebase/php-jwt
    participant Claims as AccessClaims
    Hook->>Access: verify(assertion)
    Access->>Access: Check size, structure, RS256 and key ID
    Access->>Keys: resolve(configured issuer, key ID)
    Keys-->>Access: RSA public key
    Access->>JWT: decode(assertion, key)
    JWT-->>Access: Signature-verified claims
    Access->>Claims: verifiedEmail(claims, issuer, audience)
    Claims-->>Access: Validated email
    Access-->>Hook: Email for this request
```

The diagram follows a successful sign-in. [Access](src/Access.php) reads the unverified header only to check the algorithm and select a key. [AccessClaims](src/AccessClaims.php) checks the exact issuer, application token type, audience membership, expiry, issue time, subject and email. Issue and not-before times tolerate 60 seconds of clock skew. Expiry does not. The email comes from the signed claims. The separate email header is ignored.

| Outcome | Example | YOURLS response |
| --- | --- | --- |
| Verified email | Valid application token | Continue to the identity or logout checks |
| [SignInDenied](src/SignInDenied.php) | Missing assertion, invalid signature, rejected claims or unknown key after a successful refresh | HTTP 403 |
| [VerificationUnavailable](src/VerificationUnavailable.php) | Required key download failed, key set malformed or storage threw an exception | HTTP 503 |

The hook also returns 503 for invalid configuration or missing dependencies. Error responses and verified responses use `Cache-Control: no-store`. On admin pages core then sends its own no-cache headers. For a 503 the plugin logs the exception chain. It keeps messages from its own code, such as the HTTP status of a failed key download, and logs only the class for library or storage exceptions. Tokens and stack traces are never logged.

## 3. Signing-key refresh

[SigningKeys](src/SigningKeys.php) resolves a key by issuer and key ID (`kid`), the only interface [Access](src/Access.php) uses. [SigningKeyCache](src/SigningKeyCache.php) owns the stored signing-key set and the last failed refresh: their format, the set lifetime (3600 seconds), the refresh interval and the refresh cooldown (60 seconds each). It checks the stored set **before** the refresh cooldown, so a failed refresh leaves known keys usable until the set lifetime ends. [GLOSSARY.md](GLOSSARY.md) defines these terms.

```mermaid
flowchart TD
    Read[Read cached keys for issuer] --> Fresh{Set under 3600 seconds old?}
    Fresh -->|Yes| Match{Key ID found?}
    Match -->|Yes| Use[Return public key]
    Match -->|No| Recent{Set under 60 seconds old?}
    Recent -->|Yes| Unknown[UnknownSigningKey · 403]
    Recent -->|No| Retry{Refresh failed in last 60 seconds?}
    Fresh -->|No or absent| Retry
    Retry -->|Yes| Unavailable[VerificationUnavailable · 503]
    Retry -->|No| Fetch[Download and validate the full set]
    Fetch -->|Failure| Record[Record failure time]
    Record --> Unavailable
    Fetch -->|Success| Save[Attempt to save validated set]
    Save --> Found{Key ID in new set?}
    Found -->|Yes| Use
    Found -->|No| Unknown
```

The downloader fetches [Cloudflare’s public keys](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) from `https://<team-domain>/cdn-cgi/access/certs`. [SigningKeySet](src/SigningKeySet.php) checks every key and rejects duplicate IDs. [RsaSigningKey](src/RsaSigningKey.php) checks the RSA parameters and requires a key of at least 2048 bits.

[KeyStore](src/KeyStore.php) has three methods: `read`, `write` and `exclusive`. [YourlsKeyStore](src/YourlsKeyStore.php) implements it with two YOURLS options.

| Option | Persisted fields |
| --- | --- |
| `uwu_cloudflare_access_jwks` | Issuer, fetch time and public keys |
| `uwu_cloudflare_access_jwks_failure` | Issuer and last failed refresh time |

Refreshes run inside `exclusive()`, which [YourlsKeyStore](src/YourlsKeyStore.php) backs with a MySQL `GET_LOCK` (5 second timeout). Reads inside `exclusive()` bypass the YOURLS per-request option copy, so a request reuses a set or a failure that another request stored while it waited. If the lock is unavailable, the refresh still runs and reads stay fresh; only the single download is relaxed.

If YOURLS returns `false` on a write, or the write throws, the current request still uses the newly validated set, including key retirements. A failed write is logged with the exception class. Later requests see whatever YOURLS persisted. If the failure time was not saved, the next request needing a refresh can refresh immediately.

## 4. Tools and API credentials

After a successful browser sign-in, the plugin registers two independent hooks. The signature filter protects the browser identity even if a YOURLS template change prevents the notice from rendering.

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

The [test suite](README.md#tests) runs without a live Cloudflare tunnel. It needs the YOURLS database and stops first if it cannot connect.

- [Key store tests](tests/store.php) run against the YOURLS database inside one transaction that is rolled back. They check that a refresh holds the database lock and releases it, and that reads inside the lock see a value stored after this request first read it.
- [KeyFixture](tests/KeyFixture.php) supplies a controlled key-cache clock, simulated downloads and in-memory storage. Token timestamps still use the system clock.
- [Request tests](tests/request.php) run in separate PHP processes because YOURLS stores the user in a constant and terminates denied requests.
- [Tools tests](tests/run.php) render the installed `admin/tools.php` with a [test configuration](tests/tools/config.php) and [disconnected database wrapper](tests/tools/db.php). [Template variations](tests/tools/variants.php) exercise translations, missing markers and adjacent content.
