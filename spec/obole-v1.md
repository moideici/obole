# The Obole v1 session token

**Status:** draft, 22 December 2026. Research prototype: not audited, not for real sessions.

This document is normative. Test vectors: [`vecteurs/vecteurs.json`](../vecteurs/vecteurs.json).

## 1. Conventions
MUST, SHOULD and MAY are those of RFC 2119. `‖` is concatenation. `BEn(x)` is the big-endian encoding of `x` on `n` bits. Quoted strings are ASCII bytes. `b64` is base64url without padding (RFC 4648, § 5); decoders MUST reject padding, foreign characters and non-zero trailing bits. Times are Unix seconds.

| Name | Definition |
|---|---|
| `Expand(k, info)` | HKDF-Expand-SHA-256 (RFC 5869), 32-byte output |
| `HKDF(ikm, info)` | HKDF-SHA-256 with an absent salt, 32-byte output |
| `AEGIS-256` | RFC 10032, with a **32-byte** tag |
| `X-Wing` | `draft-connolly-cfrg-xwing-kem` (ML-KEM-768 + X25519): 1216-byte public key, 1120-byte ciphertext |

## 2. Parameters
`P`: epoch length in seconds, `P ≥ 1` (default 3600). `W`: window, `1 ≤ W ≤ 200` epochs (default 24). The epoch of time `t` is `e(t) = ⌊t / P⌋`.

## 3. Keyring
A keyring is a list of 1 to 8 **segments**. Segment `s` starts at epoch `start_s` with a uniform 32-byte `C(start_s)` and serves until the next segment starts. Within a segment:

```
C(e+1) = Expand(C(e), "obole/v1/chaine" ‖ BE64(e))
K(e)   = Expand(C(e), "obole/v1/jeton"  ‖ BE64(e))
```

- When the current epoch is `E`, a server MUST hold no `C(e)` or `K(e)` with `e < E − W`, and MUST erase them when `E` advances. The current epoch never decreases.
- A server SHOULD refuse to advance by more than `W` epochs without operator confirmation: erasure is irreversible.
- A new segment MUST start at `E + 2` or later, so that every server can receive it in time.

### 3.1 Export
The plaintext below is encrypted as a Mercure v1 file to the receiving servers' public keys. Importers MUST reject any other shape.

```
"obole/v1/cles\n" ‖ BE32(P) ‖ BE8(W) ‖ BE64(E) ‖ BE8(n) ‖ n × ( BE64(start) ‖ BE64(position) ‖ C(position) )
```

`position` is `max(E − W, start)` for the first segment, `start` for the others. Starts are strictly increasing. Server public keys are public, so an export proves nothing about its author: importers MUST compare the SHA-256 of the exported file with a value received over an authenticated channel. This also stops the replay of an old export. Exports MUST be deleted after import: a kept export defeats erasure.

## 4. Token

```
token     = b64( BE8(e mod 256) ‖ nonce ‖ ct ‖ tag )        nonce: 32 random bytes, tag: 32 bytes
plaintext = flag ‖ BE40(expiry) ‖ session id (16) ‖ [ L (32) if flag = 1 ] ‖ data
context   = SHA-256( "obole/v1/contexte" ‖ f(site) ‖ f(name) ‖ f(usage) ),   f(x) = BE64(|x|) ‖ x
(ct, tag) = AEGIS-256.Encrypt(key = K(e), nonce, ad = context, plaintext)
```

A token is at most 3800 characters. `flag` is 0 or 1.

**Sealing** at time `t`: `e = e(t)`; require `t < expiry ≤ t + P·W`.

**Opening** at time `t`:
1. Reject if longer than 3800 characters or if `b64` decoding fails, or if shorter than 87 bytes.
2. Let `e` be the only epoch in `[e(t) − W, e(t) + 1]` congruent to the first byte. Reject if there is none, or if `K(e)` is not held.
3. Decrypt. Reject on failure.
4. Reject if `expiry ≤ t`, if `flag > 1`, or if `flag = 1` and `L` is truncated.

All rejections MUST look the same to the client.

## 5. Link
At login, over TLS:
1. The browser generates an **ephemeral** X-Wing key pair and sends `pk`.
2. The server authenticates the user, checks `pk` (FIPS 203 encapsulation-key check, canonical X25519 part), and computes `(ss, ct) = X-Wing.Encaps(pk)`.
3. Both sides derive `L = HKDF(ss, "obole/v1/lien" ‖ SHA-256(pk ‖ ct))`.
4. The server seals `L` in the token (`flag = 1`), sends `ct`, and forgets `L`.
5. The browser holds `L` as a non-extractable key **in memory only** and erases its secret key. It MUST NOT write `L` to persistent storage, IndexedDB included: browsers may store non-extractable keys in the clear.

Renewed tokens carry the same `L` and session id.

### 5.1 Reopening with a passkey (optional, client only)
The browser MAY keep `L` on disk wrapped under a WebAuthn PRF output, for a random 32-byte `salt`:

```
KEK     = HKDF(PRF(passkey, salt), "obole/v1/coffre")
wrapped = AES-256-GCM(KEK, iv = 12 random bytes, L)
```

User verification MUST be required. A fresh `salt` is drawn at each login.

## 6. Proof
Each request carries the header `Obole-Preuve: b64( BE40(date) ‖ random (16) ‖ mac )`, 71 characters:

```
mac = HMAC-SHA-256(L, "obole/v1/preuve" ‖ BE40(date) ‖ random
                      ‖ BE32(|method|) ‖ method ‖ BE32(|target|) ‖ target ‖ SHA-256(body))
```

`target` is the path and query exactly as sent, including a trailing `?`, without the fragment. A redirected request needs a new proof for its new target. A client MAY retry a redirected GET or HEAD with a new proof; it MUST NOT do so for other methods, so servers SHOULD NOT redirect them. An empty body has the hash of the empty string.

The server opens the token, then checks `mac` in constant time and `|date − t| ≤ 30`. If `flag = 1`, a request without a valid proof MUST be rejected. A linked token without a valid proof, and an unlinked token where a linked one is expected, are both rejections. A server MUST remember the first 16 bytes of accepted `mac` values for at least 61 seconds and reject repeats. This memory is per server.

### 6.1 Requests signed by a service worker
A service worker re-issues requests under the site's own origin, which defeats `SameSite`, `Origin` and `Sec-Fetch-Site`. It MUST NOT sign or re-issue a non-GET navigation unless its referrer is a page of the same origin, and MUST leave requests with credentials mode `omit` alone. Cross-site GET navigations MAY be signed, so GET MUST be free of side effects.

When several pages hold `L`, copies carry a date, the most recent wins, and a logout is a dated write.

## 7. Limits
An attacker who reads the browser's memory, or runs code in the page, can use `L`. See [`docs/5-securite.md`](../docs/5-securite.md).
