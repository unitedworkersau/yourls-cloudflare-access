# Cloudflare Access for YOURLS

Signs staff into the YOURLS admin with an identity Cloudflare Access has already verified, instead of YOURLS passwords.

## Signing keys

**Signing-key set**:
The public keys Cloudflare publishes for a **Team domain**, used to check that an assertion was signed by Cloudflare.
_Avoid_: JWKS, certs, cached set, key list

**Key ID**:
The identifier an assertion names to say which key in the **Signing-key set** signed it.
_Avoid_: kid (outside code)

**Refresh**:
Downloading the **Signing-key set** again from Cloudflare.
_Avoid_: fetch, reload, retry

**Set lifetime**:
How long a downloaded **Signing-key set** is trusted before it needs a **Refresh**.
_Avoid_: TTL, expiry

**Refresh interval**:
The minimum age a **Signing-key set** must reach before an unknown **Key ID** may trigger a **Refresh**; until then the unknown **Key ID** is denied.
_Avoid_: rotation window

**Refresh cooldown**:
The wait after a failed **Refresh** before another **Refresh** is attempted.
_Avoid_: retry delay, backoff

## Cloudflare Access

**Team domain**:
The Cloudflare Access account's `*.cloudflareaccess.com` host, which issues assertions and publishes the **Signing-key set**.
_Avoid_: issuer (outside code), org

**Application audience tag**:
The 64-character tag that identifies the Cloudflare Access application protecting this site; an assertion must name it.
_Avoid_: AUD (outside code and setting names)

**Access settings**:
The values in `user/config.php` that connect the site to Cloudflare Access: the **Team domain**, the **Application audience tag** and YOURLS private mode.
_Avoid_: config, configuration, setup
