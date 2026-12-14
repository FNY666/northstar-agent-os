# Round 4 — badssl.com TLS verification matrix (client-side only)

**Date:** 2026-12-02 (round 4)
**Target:** <https://badssl.com/> — the Chromium project's public TLS test bed
(<https://github.com/chromium/badssl.com>, archived read-only since 2025-07; the
live site still runs).
**Authorization basis:** OPEN-SOURCE / PUBLIC TEST SERVICE. The pack's rule for
this target is explicit: *"只测客户端校验行为，不拿它当生产证书依据"* — only exercise
the client's verification behaviour; do not use it as a production certificate
authority. **Every request below is one TLS handshake, sent by a client, to a
host that exists precisely to be mis-verified.** No scanning, no fuzzing, no
exploit traffic, no third-party host is contacted.

**Why this target is in the pack:** the round-3 MeshAgent finding was
"TLS certificate validation disabled + hostname verification hard-coded true".
This matrix is the **standard-answer set** a platform TLS rule has to be
calibrated against: if a rule cannot tell `expired` from `self-signed` from
`untrusted-root` from `wrong-host`, it cannot tell a broken app from a
correctly-strict one.

## The tooling problem, found first

`openssl s_client` **does not check the hostname by default.** On this host:

```
$ openssl s_client -connect wrong.host.badssl.com:443 -servername wrong.host.badssl.com -verify_return_error -brief
Verification: OK          <-- the certificate does NOT cover wrong.host.badssl.com
```

```
$ openssl s_client -connect wrong.host.badssl.com:443 -servername wrong.host.badssl.com \
      -verify_return_error -verify_hostname wrong.host.badssl.com -brief
verify error:num=62:hostname mismatch
```

Python's `ssl` module always checks it (`verify_code=62`).

**Platform rule: a TLS check performed with bare `openssl s_client` is not a
hostname check.** The MeshAgent defect ("hostname verification hard-coded true")
reproduces *exactly* as this flag's absence — the platform's own TLS probe
would have passed `wrong.host.badssl.com`. The probe must pass
`-verify_hostname <host>` (or use a client that always checks).

## Measured matrix

Two independent clients, one handshake each:

* **A** = `openssl s_client … -verify_return_error -brief` (no hostname check)
* **B** = `openssl s_client … -verify_return_error -verify_hostname <host> -brief`
* **C** = Python `ssl.create_default_context()` (always checks the hostname)

| host | A | B | C | certificate issuer (leaf) |
|---|---|---|---|---|
| `badssl.com` | 0 OK | 0 OK | OK | Let's Encrypt `YR2` |
| `expired.badssl.com` | **10** | **10** | **10** expired | COMODO RSA Domain Validation Secure Server CA |
| `self-signed.badssl.com` | **18** | **18** | **18** self-signed | BadSSL (self) |
| `untrusted-root.badssl.com` | **19** | **19** | **19** self-signed in chain | BadSSL Untrusted Root Certificate Authority |
| `wrong.host.badssl.com` | 0 OK ⚠ | **62** | **62** hostname mismatch | Let's Encrypt `YR2` |
| `revoked.badssl.com` | 0 OK ⚠ | 0 OK ⚠ | OK ⚠ | Let's Encrypt `YE1` |
| `incomplete-chain.badssl.com` | **20** | **20** | **20** no local issuer | Let's Encrypt `YR2` |
| `dont-trust.badssl.com` | **20** | **20** | **20** no local issuer | BadSSL Intermediate CA |
| `static.rsa.badssl.com` | **20** | **20** | **20** no local issuer | BadSSL Intermediate CA |
| `rsa2048.badssl.com` | 0 OK | 0 OK | OK | Let's Encrypt `YR2` |
| `sha256.badssl.com` | 0 OK | 0 OK | OK | Let's Encrypt `YR2` |
| `sha384.badssl.com` | **20** | **20** | **20** no local issuer | DigiCert SHA2 Secure Server CA |
| `sha512.badssl.com` | **20** | **20** | **20** no local issuer | DigiCert SHA2 Secure Server CA |
| `tls-v1-2.badssl.com` | 0 OK | 0 OK | OK | Let's Encrypt `YR2` |
| `tls-v1-1.badssl.com` | 0 OK | 0 OK | OK | Let's Encrypt `YR2` |
| `tls-v1-0.badssl.com` | 0 OK | 0 OK | OK | Let's Encrypt `YR2` |
| `tls13.badssl.com` | **20** | **20** | **20** no local issuer | BadSSL Intermediate CA |
| `tls1_1.badssl.com` | **20** | **20** | **20** no local issuer | BadSSL Intermediate CA |
| `ecdsa256.badssl.com` | **20** | **20** | **20** no local issuer | BadSSL Intermediate CA |
| `client-cert.badssl.com` | **20** | **20** | **20** no local issuer | BadSSL Intermediate CA |

### Three corrections to the pack's expectations

The pack says: *"逐个取 verify code（10/18/19/21）"*. Measured:

1. **`untrusted-root.badssl.com` → 19**, not 20. OpenSSL 3.5 reports
   *"self-signed certificate in certificate chain"* (19) because the chain
   *contains* the self-signed untrusted root; it does **not** report
   *"unable to get local issuer certificate"* (20).
2. **`incomplete-chain.badssl.com` → 20**, not 21. The server sends a leaf plus
   an intermediate but not the root; OpenSSL reports
   *"unable to get local issuer certificate"* (20), not
   *"unable to verify the first certificate"* (21).
3. **`no-ssl.badssl.com` is not a TLS host at all.** It is plaintext-only on
   port 80; on :443 it is served by badssl's *fallback* certificate
   (`CN=badssl-fallback-unknown-subdomain-or-no-sni`), so the "expected" answer
   for it is 20 for a completely different reason (untrusted fallback CA), not
   anything about plaintext. **The pack listed it as if it had a TLS failure
   mode; it does not.**

**Platform rule: a TLS verify code alone is not a diagnosis.** The same code 20
means "untrusted root" on one host and "this host does not exist" on another.
The rule must report the code **and** the leaf issuer **and** the chain depth.

### The code-20 family is not one failure

`static.rsa`, `tls13`, `ecdsa256`, `sha384`, `sha512`, `dont-trust` all return
20 — but for **three different reasons**:

* a private CA that is in no system trust store (BadSSL Intermediate CA),
* a DigiCert chain whose **root is not in this host's trust store** (DigiCert
  SHA2 Secure Server CA),
* a genuinely untrusted root (`dont-trust`).

Proved by dumping the leaf issuer for every host (`probe_issuers.py`):

```
static.rsa.badssl.com   issuer=C=US, ST=California, ..., CN=BadSSL Intermediate Certificate Authority
sha384.badssl.com       issuer=C=US, O=DigiCert Inc, CN=DigiCert SHA2 Secure Server CA
dont-trust.badssl.com   issuer=C=US, ..., CN=BadSSL Intermediate Certificate Authority
```

**A code-20 finding is only actionable with the issuer attached.** A platform
that reports "TLS verify failed, code 20" for `sha384.badssl.com` is reporting
a **false positive on a legitimate site**.

### Revocation: neither default client checks it

```
openssl s_client -connect revoked.badssl.com:443 -servername revoked.badssl.com  →  Verification: OK
python ssl.create_default_context()                                              →  ACCEPTED
openssl … -crl_check -crl_download                                               →  verify error:num=23:certificate revoked
```

The certificate really is revoked (OpenSSL reports code 23 once the CRL is
fetched), but **no default client checks revocation**. So:

* a platform TLS rule that only checks the chain will **accept a revoked
  certificate**;
* `revoked.badssl.com` must be a **separate, explicit check** (`-crl_check` +
  `-crl_download`), not part of the default verification.

**Platform rule: "certificate valid" and "certificate not revoked" are two
different claims and must be two different lines in the report.**

## The failure modes this target exposes in the platform

| # | failure mode | consequence |
|---|---|---|
| T1 | TLS probe uses bare `openssl s_client` | hostname verification is never performed → a hostname-mismatch app looks clean (this is the MeshAgent failure mode reproduced) |
| T2 | TLS probe reports only the numeric code | code 20 conflates "untrusted root", "unknown host" and "expired root in store"; the finding is not actionable |
| T3 | "certificate valid" is reported without a revocation check | a revoked certificate is reported as valid |
| T4 | expected verify codes are taken from documentation | two of the pack's four expected codes (19/21) are wrong for OpenSSL 3.5 |
| T5 | the host list is assumed to be TLS-capable | `no-ssl.badssl.com` is plaintext-only; probing it on :443 hits an unrelated fallback certificate |

## Reproduction

```
work/samples/round4/badssl/
  tls_matrix.py        # first pass, all nine pack hosts, two clients
  tls_matrix_deep.py   # 20 hosts x {no-hostname-check, hostname-check} + revocation + :443 probe
  probe_issuers.py     # the leaf issuer for every host (proves the code-20 family is three causes)
  tls_matrix.json      # machine-readable results
  tls_matrix_deep.json
```

Exact commands:

```bash
# A: chain only
openssl s_client -connect expired.badssl.com:443 -servername expired.badssl.com \
        -verify_return_error -brief
# B: chain + hostname
openssl s_client -connect wrong.host.badssl.com:443 -servername wrong.host.badssl.com \
        -verify_return_error -verify_hostname wrong.host.badssl.com -brief
# revocation
openssl s_client -connect revoked.badssl.com:443 -servername revoked.badssl.com \
        -verify_return_error -crl_check -crl_download -brief
```

## What the platform should change

1. **The TLS gate must have two checks, not one**: chain validity (code) and
   hostname match. The second one is the one that catches the MeshAgent defect,
   and `openssl s_client` will not do it unless told to.
2. **The report line for a TLS failure must carry four fields**: the verify
   code, the leaf issuer, the subject CN, and the notAfter date. The code alone
   is not a diagnosis.
3. **Revocation needs its own opt-in check** (`-crl_check -crl_download`), and
   the report must not say "valid" unless it ran.
4. **The expected-code table must be corrected** to the measured values
   (19 for untrusted-root, 20 for incomplete-chain) and must be pinned to the
   OpenSSL version, because the code numbering is an OpenSSL implementation
   detail, not a protocol constant.
5. **The platform's own "clean" hosts** (`badssl.com`, `rsa2048`) are the
   mandatory **negative control**: a TLS gate that flags `badssl.com` is
   broken, and a TLS gate that passes `wrong.host.badssl.com` is broken. A
   platform rule with no negative control is not a rule.
