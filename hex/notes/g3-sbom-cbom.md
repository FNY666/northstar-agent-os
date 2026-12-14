# G3 — the binary SBOM/CBOM

Date: 2026-12-11. Window 14 (Hex platform gap line).

One G3 gap closed here. Every number below was measured on this host
during the work.

---

## 1. `G3-binary-sbom-cbom-four-signal` — CLOSED

> "Binary SBOM/CBOM: four-signal component ID (strings, filename,
> package metadata, code similarity) with separate confidence and
> version-confidence; CBOM finds crypto primitives by similarity and
> call-site analysis"

**Closed by** `g3.sbom.cbom.verdict` (the closing test; the whole
group is 3/3).

### What was built

| file | what it is |
|---|---|
| `tools/g3_sbom_cbom.py` | the four-signal component ID, the separated confidences, the CBOM |
| `tests/cases/g3_sbom_cbom.py` | 3 regression items, one of them the four-way teeth item |
| `hexapi/registry.py` | the tool registered as `g3.sbom_cbom` |

### THE FOUR SIGNALS

| signal | what it weighs | weight |
|---|---|---|
| `strings` | the component's own markers in the string table | 0.30 |
| `filename` | the artefact's own name | 0.15 |
| `package` | the packaging metadata (an `Info.plist`) | 0.25 |
| `code` | the component's symbols | 0.30 |

The weights are not equal, and the reason is the weakness of each
kind of evidence: a FILENAME is a claim, not a proof; PACKAGE metadata
is the component's own declaration; CODE similarity is the strongest
statement about IDENTITY.

### THE VERSION IS A SEPARATE CLAIM

This is the part the gap names explicitly, and it is the part that is
easy to get wrong. "AFNetworking 4.0.1" is TWO claims:

* AFNetworking is IN the binary -> the **component confidence**
* it is at version 4.0.1 -> the **version confidence**

They have different evidence, so they are reported separately. A
component can be confidently present with **no version at all** — the
code is unmistakably AFNetworking's, but nothing in the binary says
which release it came from. The tool reports the version-confidence of
such a component as **0.0** and does not print a version.

The test asserts that at least one component's two confidences DIFFER,
and that a component with no reported version carries a version-confidence
of zero. If the two numbers were always equal, the tool would be
reporting one number twice.

### THE RESULT ON THE REAL SAMPLE (`loon-3.3.6.ipa`)

```
components identified: 10
crypto primitives: 13
distinct confidences: 0.46 .. 1.00
components whose version-confidence differs from the component
  confidence: 10 of 10
```

The ten components and their versions, all from the frameworks' own
`Info.plist`:

| component | version | confidence |
|---|---|---|
| IQKeyboardManagerSwift | 8.0.1 | 1.000 |
| GCDWebServer | 3.5.4 | 0.925 |
| MMKV | 2.2.3 | 0.812 |
| Masonry | 1.1.0 | 0.710 |
| SSZipArchive | 2.4.3 | 0.700 |
| CocoaLumberjack | 3.9.0 | 0.655 |
| AFNetworking | 4.0.1 | 0.630 |
| SDWebImage | 5.21.2 | 0.620 |
| YYModel | 1.0.4 | 0.600 |
| Protobuf | 3.29.5 | 0.460 |

---

## 2. THE CBOM, AND WHERE THE CRYPTO ACTUALLY IS

The CBOM finds crypto primitives by TWO independent pieces of evidence:

* **similarity** — the algorithm-and-mode string (`aes-256-gcm`);
* **a call site** — a symbol that USES the primitive
  (`AES_cbc_encrypt`, `AESGCMCryptor`, `CC_MD5`).

A string alone is a mention. A call site alone is a possibility.
Together they are a finding.

### The measurement that shaped the tool

**The crypto implementation of the real app is NOT in the main binary.**
Measured on `loon-3.3.6.ipa`:

| where | what it carries |
|---|---|
| `Payload/Loon.app/Loon` (the main binary) | the algorithm NAMES: `aes-256-gcm`, `aes-256-cfb`, `aes-128-cfb`, `SHA256`, `md5String` |
| `Payload/Loon.app/Frameworks/decarDepend.framework/decarDepend` (7 MB) | the actual implementation: `_AES_cbc_encrypt`, `_CCHmac`, `_CC_MD5`, `_RSA_sign`, `_X25519_public_from_private`, `_ChaCha20_ctr32`, and Swift's `AESGCMCryptor` and CryptoKit's `AES.GCM` |

So a CBOM that scanned only the main binary would find the algorithm
NAMES and **no call sites at all** — and would therefore report
nothing, because a primitive with no call site is not a finding. The
tool scans **every embedded binary** in the artefact and merges the
evidence per primitive.

The result:

```
HMAC     mac              0.900  CCHmac, EVP_sha, HMAC, hmac
MD5      hash             0.900  CC_MD5, EVP_md5, MD5, md5String
RSA      public-key       0.900  EVP_PKEY, RSA_new, RSA_public_encrypt, RSA_sign
ECDH     key-agreement    0.800  X25519, curve25519, ecdh
GCM      mode             0.800  AESGCMCryptor, AESO3GCM, GCM
SHA-1    hash             0.800  CC_SHA1, SHA1, sha1
CBC      mode             0.700  AES_cbc_encrypt, cbc_encrypt
ChaCha20 stream-cipher   0.700  ChaCha20, chacha20
CFB      mode             0.600  CFB
CTR      mode             0.600  CTR
AES      block-cipher     0.500  the string 'aes-256' is present but NO call site uses it
PBKDF2   kdf              0.500  the string 'pbkdf2' is present but NO call site uses it
SHA-256  hash             0.500  the string 'SHA256' is present but NO call site uses it
```

The last three are reported WITH their weakness stated, which is the
point of keeping the two evidences apart: `aes-256` in the main binary
is a mode name, and the main binary has no AES call site.

Every call site above was checked against the framework's own exported
symbol table — `_AES_cbc_encrypt`, `_CCHmac`, `_CCHmacUpdate`,
`_CC_MD5`, `_RSA_sign`, `_X25519_public_from_private`,
`_$s11decarDepend13AESGCMCryptorC...`, `_ChaCha20_ctr32` — so they are
real symbols, not string coincidences.

---

## 3. THE FOUR TEETH

The teeth item reverts the property the tool claims and requires the
tool to CHANGE. Every revert is applied to a COPY of the module.

| revert | what the tool then does | what the item requires |
|---|---|---|
| the score is ignored (`confidence = 1.0`) | the confidences collapse onto ONE value | more than one distinct confidence |
| the version confidence is copied from the component confidence | a versionless component reports a confident version | a component with no reported version and a non-zero version-confidence |
| the code signal is dead | every code signal scores 0.000 | the code signal still scores something |
| the call-site analysis is dead | no primitive has a call site | some primitive still has one |

Measured:

```
revert 1 (ignore the signals): 1 distinct confidences
revert 2 (copy the confidence): 1 components report no version but carry a version-confidence
revert 3 (dead code signal): 10 code signal(s), all at 0.000
revert 4 (dead call-site analysis): 0 primitive(s) with a call site
```

---

## 4. THE TWO DEFECTS FOUND WHILE BUILDING IT

### 4.1 The filename signal matched nothing

The signal compared each declared filename shape against the whole
path list with `==`. The file in the IPA is
`Payload/Loon.app/Frameworks/AFNetworking.framework` — the component's
name is a PATH SEGMENT, not a whole path — so every comparison failed
and the signal scored **0.000 for every component**, silently.

The same silent-drop defect the network map had, in a different place.

### 4.2 The executable detection picked a `.nib`

The IPA's main executable is the file directly inside the `.app` with
no extension. The first version matched any file directly inside the
`.app`, and `FlowModelsVC.nib` matched — so the tool analysed an
11 KB nib file and reported no components and no crypto, with a
perfectly plausible-looking report.

---

## 5. THE LESSON

**A signal that is always zero is a signal that is not running.**

The filename signal looked correct, was weighed into the score with a
real weight, and contributed nothing to any component. Nothing in the
output said so — the report simply showed `filename 0.000` in a line
among the others.

The generalisation: a signal's score needs an ASSERTION that it is
ever non-zero. That is why the teeth item requires the code signal to
return something, and why the verdict item requires every component to
carry all four signals — a fourth signal that is structurally zero
still "carries" all four.
