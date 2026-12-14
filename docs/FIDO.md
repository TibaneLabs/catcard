# The FIDO2 security key

CatCard can be a **FIDO2 / U2F security key** for websites: the second factor (or the
only one) a browser asks for with WebAuthn. It speaks CTAP2 and U2F (CTAP1) over USB HID,
and derives each credential key from the active wallet and its FIDO generation. The
device also stores passkey records. **Back up both your wallet and your passkeys.**
Keep the separate [`.cpk` file](#backing-passkeys-up) for each wallet you use.

Stock has no security key; this is a CatCard addition.

| | |
|---|---|
| switch | Settings → Hardware On/Off → `Security key` (`cat_fido`, per wallet, off by default) |
| USB | an extra HID interface, usage page `0xF1D0` (FIDO), endpoints `0x83`/`0x03` |
| protocols | CTAP 2.1 (`FIDO_2_0`, `FIDO_2_1`) and U2F (`U2F_V2`) |
| user verification | the **client PIN**, typed in the browser; PIN/UV auth protocols 2 and 1 |
| passkeys | up to **50 per wallet** (mk4/mk5/Q1), in a sealed file of their own; none on the mk3 |
| algorithms | ES256 (ECDSA P-256, SHA-256, RFC 6979 nonces) and EdDSA (Ed25519, RFC 8032); U2F is ES256 only |
| attestation | `packed` self-attestation (CTAP2); a per-registration self-signed certificate (U2F) |
| sign counter | always 0 ("no counter", WebAuthn L2 §6.1.1) |
| code | `crates/catcard-fido` (protocol, host-tested), `crates/catcard-fw/src/fido.rs` (glue) |
| check | `tools/fido_check.py` (python-fido2) |

## Turning it on

Settings → Hardware On/Off → `Security key` → `On`, and confirm "computers see a FIDO
key". The device leaves the bus and comes back with the security-key interface added:
the wallet's own interface is unchanged (interface 0, same endpoints), the keyboard (if
Keyboard EMU is on) stays interface 1, and the security key comes last.

- **Per wallet**, like Keyboard EMU, and read after the PIN. A locked device never offers
  a security key, and **boot enumerates exactly as it always has**: the interface is
  added later, by a runtime re-enumeration when the wallet's settings are read. Before
  login there would be nothing to answer with anyway -- every key comes from the wallet --
  and a browser watches for a key to appear while it waits, so a key that appears after
  login is found.
- Only in the **CatCard** USB mode. Stock's identity (ckcc mode) and USB Drive never
  carry it; with the port Off there is nothing to enumerate.
- The failsafe and recovery paths never read wallet settings, so they never offer it.

Doubt reads as **off**: only a literal `"1"` under `cat_fido` turns it on.

## What a site sees, and what the person sees

Every request that needs a person takes the screen through the menu loop's host hand-off
(the same one host-wallet and ckcc requests use) and says, in plain words:

- **Security key** -- what is asking;
- the **site** (the RP ID, e.g. `github.com`), or "an older (U2F) request: the computer
  does not say which site" for U2F, which only sends a hash of it;
- for a registration, the **account** (`user.name`, else `displayName`), printable ASCII
  only, cut at 56 characters;
- **which wallet** is in force (`MASTER`, `PASSPHRASE`, `BIP85`, ... and the fingerprint
  when this session knows it) -- because each is a different security key;
- the keys that allow and refuse the request. The approval page keeps these visible
  and may shorten the details to fit.

The host hears `KEEPALIVE UPNEEDED` every 100 ms while the question is up. The wait is the
browser's: when the site's WebAuthn timeout ends, or the person cancels in the browser, the
host sends CANCEL, the screen goes and it hears `CTAP2_ERR_KEEPALIVE_CANCEL`. Nothing is
counted down on the device. Only a host that goes quiet without cancelling is answered by
the device itself, after 1 minute:
`CTAP2_ERR_USER_ACTION_TIMEOUT`. Cancel on the device: `CTAP2_ERR_OPERATION_DENIED`.

A request that arrives while the person is inside another flow waits for the menu (with
keepalives) for up to 30 s, then is answered as timed out.

`CTAPHID_WINK` shows "the computer is pointing at this one" for a second and a half.

The PIN adds its own questions, all on the same approval page, each naming the wallet:

| question | when |
|---|---|
| **Set security key PIN?** | the browser sets the first PIN (Chrome: Settings → Privacy and security → Security keys → Create a PIN) |
| **Change security key PIN?** | the browser changes it; asked *before* the old PIN is tried |
| **Register** / **Sign in** / **Manage passkeys** at *site*, "With the PIN typed on the computer." | the browser has the PIN and wants a token for that; asked *before* the PIN is tried |
| **Delete passkey?** | Settings → Hardware On/Off → Security key → Passkeys, one picked |

A passkey registration adds "Passkey: the seed alone won't restore it." to the Register
question, and a reminder to back passkeys up after it (see [Backing passkeys up](#backing-passkeys-up)).

## What is supported

| CTAP2 command | |
|---|---|
| `authenticatorGetInfo` | answered at once, without the screen |
| `authenticatorMakeCredential` | ES256 or EdDSA, the first of the platform's list this device does; `excludeList` honoured, `packed` self-attestation; `rk` stores a passkey; a PIN token sets UV |
| `authenticatorGetAssertion` | an `allowList`, or none: this wallet's passkeys for the site, newest first |
| `authenticatorGetNextAssertion` | the site's other passkeys, within 30 s |
| `authenticatorClientPIN` | getPINRetries, getKeyAgreement, setPIN, changePIN, getPinToken, getPinUvAuthTokenUsingPinWithPermissions (`mc`, `ga`, `cm`) |
| `authenticatorCredentialManagement` (0x0A, and 0x41) | metadata, enumerate sites and credentials, delete, update user |
| `authenticatorReset` | see [Reset](#reset-irreversible) |
| `authenticatorSelection` | one press |

GetInfo says: versions `U2F_V2`, `FIDO_2_0`, `FIDO_2_1`; AAGUID
`54a5d3d6-f9d6-4b05-bdac-7cc541efc8f1` (a random version-4 UUID generated once for this
firmware, 2026-09-27 -- it identifies the model, never a unit or a wallet); options `rk`
(true on mk4/mk5/Q1), `up: true`, `plat: false`, `credMgmt: true` (where `rk` is),
`clientPin` (true once this wallet has a PIN, false before), `pinUvAuthToken: true`,
`makeCredUvNotRqd: true`, and no `uv` (no built-in user verification); `pinUvAuthProtocols`
`[2, 1]`; `minPINLength` 4; `maxMsgSize` 1024; `maxCredentialCountInList` 8;
`maxCredentialIdLength` 64 (ours are 33); transports `usb`; algorithms
`[{alg: -7, type: "public-key"}, {alg: -8, type: "public-key"}]`; `remainingDiscoverableCredentials` once the wallet's
passkey file has been read this session. No `forcePINChange`: nothing here forces one.

| U2F | |
|---|---|
| `U2F_VERSION` | `U2F_V2` |
| `U2F_REGISTER` | a key handle that is also a CTAP2 credential id (always ES256: U2F is P-256) |
| `U2F_AUTHENTICATE` | `0x07` check-only, `0x03` enforce presence, `0x08` don't enforce |

Short and extended APDU encodings are both accepted.

**U2F presence works the U2F way.** A command that needs a press answers
`SW_CONDITIONS_NOT_SATISFIED` (0x6985) at once -- U2F has no keepalive -- and the device
then asks on its screen. The host keeps re-sending; once the person allows, the next
retry for the same site within 10 s succeeds.

**One key space.** A U2F key handle and a CTAP2 credential id are the same thing, bound to
the same 32-byte site hash, so a site whose U2F AppID hashes like its RP ID (or that uses
the WebAuthn `appid` extension) finds either from the other. An EdDSA credential is the
exception: U2F cannot sign with it, so to U2F it is someone else's key handle (`0x6A80`).

### Silent requests

`GetAssertion` with `up: false`, and U2F `0x07`/`0x08`, are answered without the screen,
with the UP flag clear. That is spec behaviour and what browsers use to find which of a
list of keys holds a credential; a relying party that needs presence rejects an
assertion without UP. They still need the wallet's FIDO master, so the first request of
a session may show the seed-reading progress screen (see below).

### What is refused, and how

| request | answer |
|---|---|
| neither ES256 (-7) nor EdDSA (-8) in `pubKeyCredParams` | `CTAP2_ERR_UNSUPPORTED_ALGORITHM` |
| `rk: true` on the mk3 (no passkeys) | `CTAP2_ERR_UNSUPPORTED_OPTION` |
| `rk: true` with a PIN set and no `pinUvAuthParam` | `CTAP2_ERR_PUAT_REQUIRED` (§6.1.2 step 7) |
| `uv: true` | `CTAP2_ERR_INVALID_OPTION` (no built-in user verification) |
| `up: false` on MakeCredential | `CTAP2_ERR_INVALID_OPTION` |
| a zero-length `pinUvAuthParam` | a press, then `CTAP2_ERR_PIN_NOT_SET` / `CTAP2_ERR_PIN_INVALID` (§6.1.2 step 1) |
| `pinUvAuthParam` without / with an unknown protocol | `CTAP2_ERR_MISSING_PARAMETER` / `CTAP1_ERR_INVALID_PARAMETER` |
| a token that fails its MAC, lacks the permission, is bound to another site, was spent or has lapsed | `CTAP2_ERR_PIN_AUTH_INVALID` |
| `enterpriseAttestation` | `CTAP1_ERR_INVALID_PARAMETER` |
| `rk` in GetAssertion options | `CTAP2_ERR_UNSUPPORTED_OPTION` |
| GetAssertion with nothing of this wallet's for the site | `CTAP2_ERR_NO_CREDENTIALS` (after the person answers, unless `up: false`) |
| a passkey when 50 are stored | `CTAP2_ERR_KEY_STORE_FULL` |
| `authenticatorGetNextAssertion` with nothing to continue, or after 30 s | `CTAP2_ERR_NOT_ALLOWED` |
| built-in UV subcommands (`getPinUvAuthTokenUsingUvWithPermissions`, `getUVRetries`) | `CTAP2_ERR_INVALID_SUBCOMMAND` |
| anything unknown | `CTAP1_ERR_INVALID_COMMAND` |
| no wallet (logged out, no seed, a WIF key) | `CTAP2_ERR_OPERATION_DENIED` / U2F `0x6985`, never a question |
| malformed CBOR, non-canonical CBOR | `CTAP2_ERR_INVALID_CBOR` / `CTAP2_ERR_CBOR_UNEXPECTED_TYPE` |
| a malformed CTAPHID frame | a `CTAPHID_ERROR` frame; never a hang |

The CBOR reader is strict, as CTAP 2.1 §8 says a decoder should be: shortest-form
integers and lengths, definite lengths, map keys in canonical order and never repeated,
no tags or floats, nesting at most 6 deep, UTF-8 text, nothing trailing.

### Not supported

- **Built-in user verification** (the `uv` option). The device PIN protects the whole
  wallet at login, but CTAP has no way to say so; the client PIN below is the UV.
- **Passkeys on the mk3**: its settings are raw SPI-NOR sectors with no file volume for
  the passkey file. The PIN works there; `rk` is false.
- **NFC.** The NFC chip on the mk4/Q1 is a passive tag the device writes; it cannot run
  the ISO 14443-4 card emulation CTAP-over-NFC needs.
- **BLE** (no radio), **enterprise attestation**, and every **extension**
  (`credProtect`, `hmac-secret`, `largeBlob`, `minPinLength`, ...): parsed, ignored, never
  answered.

## The security-key PIN (client PIN)

A site that wants **user verification** -- every passkey, and any site set to
"UV required" -- gets it from the **PIN typed in the browser** (CTAP 2.1 §6.5). The PIN
never crosses USB in the clear: the browser and the device agree a secret over P-256 ECDH
(a key pair made per power-up per protocol, from the UI DRBG), the browser sends
`LEFT(SHA-256(PIN), 16)` encrypted under it, and the device answers with a random 32-byte
**token** the browser then uses to MAC each request. A request carrying a valid token gets
the **UV flag**.

| | |
|---|---|
| protocols | 2 (HKDF-SHA-256, random-IV AES-256-CBC, full HMAC) preferred, then 1 (SHA-256, zero-IV AES-256-CBC, HMAC cut to 16) |
| PIN | 4 to 63 bytes of UTF-8, at least 4 code points (§6.5.1) |
| stored | per **wallet**: `cat_fidopin` in the wallet's own encrypted settings, `"R:HASH"` -- the retries left and the 16-byte hash. Nothing else |
| retries | **8**. Written down *before* a guess is judged, so a power cut mid-guess does not give it back; a right PIN puts them back to 8 |
| three wrong in a row | `CTAP2_ERR_PIN_AUTH_BLOCKED` until the device is unplugged (the count lives in RAM) |
| none left | `CTAP2_ERR_PIN_BLOCKED` for good: only a [reset](#reset-irreversible) clears it |
| tokens | one at a time, per power-up; must be used within 30 s, lives at most 10 min; `mc`/`ga` are spent by the request that uses them (§6.1.2 step 14), `cm` is not; void after a PIN change or a wallet change |
| permissions | `mc`, `ga`, `cm`; `be`, `lbw`, `acfg` are `CTAP2_ERR_UNAUTHORIZED_PERMISSION` |

A stored value that cannot be read is **not** "no PIN" (that would let anyone set a new
one): it is a PIN with no retries left, blocked until a reset. Setting a PIN raises GetInfo's
`clientPin` to true at once.

**Where this departs from the letter of CTAP, and why:**

- **Every token is asked for on the device**, before the PIN is tried (§6.5.5.7.2 says a
  device with a display asks for consent; here that is also what stops software on the
  computer from spending the eight retries -- and forcing a reset that loses every passkey
  -- with nobody at the device).
- **That press stands for the next request's presence** for 30 s: the token is begun with
  `userIsPresent: true` where §6.5.5.7.2 says `false`, so a passkey sign-in is one press on
  the device, not two. It is what §6.5.5.7.3 does for a built-in method that collects
  presence.
- **setPIN and changePIN are asked on the device.** CTAP does not require it (the browser
  collects the PIN); this device does because a computer setting or changing the PIN of a
  key in someone's pocket -- and so owning its passkeys -- is exactly what it exists to
  prevent.
- **`makeCredUvNotRqd: true`**: with a PIN set, an ordinary second-factor registration
  (`rk: false`) still needs no PIN (§6.1.2 step 10; §6.4 says authenticators SHOULD). Only
  passkeys require it. Otherwise turning a PIN on would break every site that uses the key
  as a second factor through a browser that does not ask for the PIN.
- No **"remove PIN"** anywhere: CTAP has none but a reset.

With **no PIN set**, a site that requires UV is the browser's to handle: it sees
`clientPin: false` and offers to create one (Chrome does).

## Passkeys

A **passkey** (discoverable credential, `rk: true`) is found from the site alone: the
browser sends no allow list, and the device answers with the passkeys it keeps for that
site, newest first -- the first with `numberOfCredentials`, the rest through
`authenticatorGetNextAssertion` -- and the browser shows its own account picker (this
device answers as one without a picker of its own, §6.2.2 step 11). Each answer carries
`user.id`; the name and display name only when the request was user-verified and there is
more than one to choose from (§6.2.2).

**The key is still derived, never stored.** A passkey is an ordinary credential of this
wallet (same key derivation, same MAC'd 33-byte id, below) plus a record of what the site
no longer sends: its RP ID (up to 32 bytes, shortened as §6.8.7 prescribes), rpIdHash, the
credential's 16-byte nonce, `user.id` (≤ 64 bytes), `user.name` and `displayName` (64
bytes each, cut at a character boundary), the creation order, and the algorithm -- 281
bytes. (Files written before EdDSA are version 1, 280 bytes a record with no algorithm
byte; they open as all-ES256 and are rewritten as version 2 the next time they change.) The same
site and `user.id` again replaces the old one (§6.1.2 step 17).

| | |
|---|---|
| where | the internal-flash volume, `/fido-XXXXXXXXXXXXXXXX.pk`, **one file per wallet and generation**, not in the 4 KB settings slot (which already holds every preference, note and store) |
| sealed | AES-256-CTR, then HMAC-SHA-256 over magic, IV and ciphertext, checked in constant time before decrypting; both keys HMACs of the wallet's FIDO master (`Master::passkey_key`), the file name a third |
| capacity | **50** per wallet: 14 KB of plaintext, which one heap block holds beside a request's 2 KB |
| read | into one heap block per request (what is there plus room for one more), wiped when it goes back |
| mk3 | none: no file volume. `rk: false` |

When the site supplies a credential ID in an allow list, the matching wallet and
generation can recreate the key from that ID. A passkey sign-in without an allow list
also needs the record in the file. The file is readable only with the matching wallet.

### Backing passkeys up

Use **Settings → Hardware On/Off → Security key → Back up passkeys** while the wallet
you used to create the passkeys is active. Make a new copy after adding or replacing
passkeys. Keep a copy off the device, especially if you used the Virtual Disk.

**Backup** also writes a separate passkey file next to the `.7z` when the stored
wallet is active without a passphrase and has passkeys. Wait for **Passkeys too**
and check that you have both files. If you see **Passkeys NOT saved**, only the
wallet backup succeeded. While using a passphrase wallet, a BIP-85 child or a
temporary key, use **Back up passkeys** separately for that wallet.

| | |
|---|---|
| name | `passkeys-<XFP>.cpk` or `passkeys.cpk` if the fingerprint is unknown. Further copies get a number such as `-2`. |
| format | `"CPKB"` ‖ version 1 ‖ generation (u32 LE) ‖ the sealed file, byte for byte (`passkeys::export`) |
| protection | the sealed file's own: AES-256-CTR + HMAC-SHA-256 under keys from this wallet's FIDO master. No backup password: nothing in it opens without the seed |
| contents | The records for the active wallet and generation. The FIDO PIN is separate. |

**Why not inside the `.7z`?** The archive is built in a 4 KB buffer, and the passkey file
can be 14 KB -- as hex or base64 more than the 32 KB heap could hold beside the archive.
A file of its own needs no extra memory and no second password.

### Restoring passkeys

1. Activate the same wallet, including any passphrase. Restoring the `.7z` recovers
   the stored wallet. Restore its passkeys separately.
2. Choose **Security key → Restore passkeys** and select its `.cpk` file. The device
   checks that the file belongs to this wallet before making any changes.
3. **Switch security key?** appears if the backup uses a different FIDO generation.
   A fresh wallet starts at generation 0. Each reset changes the generation. Press
   **7** only if you want to activate the backup's generation. Logins using the
   current generation will stop working here. Back them up first.
4. **Replace passkeys?** appears if the backup contains a different credential for a
   site and account already in the target generation. Press **7** to use the backup's
   version, even if it is older. Cancel to discard the entire restore.
5. Check the result. Exact duplicates are left alone. The device reports entries
   that did not fit the 50-passkey limit. If no entries fit and none are already
   present, the current generation stays active.

The device saves the target file before switching generations. If you see
**key switch failed**, the current generation remains active. Retry the restore
with the same file. The device will recognize records it already saved.

**Every passkey registration says so.** The Register question for a passkey reads
"Passkey: the seed alone won't restore it." (above the wallet line, which a small panel
drops first), and once the answer has gone back the device shows two pages, each for 8 s
or until a key: "Passkey saved / seed alone won't restore passkeys" and where to back them
up.

On the device: Settings → Hardware On/Off → Security key → **Passkeys** lists them (site
and account), and picking one asks **Delete passkey?** on the approval page.

### Credential management

`authenticatorCredentialManagement` (0x0A, and the `FIDO_2_1_PRE` alias 0x41) is what
Chrome's Settings → Security keys → *Sign-in data* uses: metadata (stored / places left),
the sites, each site's credentials (with public key, `credProtect` 1), rename
(`updateUserInformation`: the `user.id` must match; an empty name is removed) and delete.
Every request carries a token with the `cm` permission -- the PIN typed and "Manage
passkeys" allowed on the device -- and nothing more is asked. A token bound to a site sees
only that site.

## Logging

One line per request in the device log (`catlog`), with the site and the outcome, never a
PIN, hash, token, key or user id:

```text
fido: clientPin getPinUvAuthToken rp=token2.com -> ok (8 left)
fido: clientPin getPinUvAuthToken -> wrong PIN (6 left) [0x31]
fido: makeCredential rp=token2.com rk=1 uv=1 -> allowed
fido: makeCredential rp=webauthn.io rk=1 uv=0 -> refused (PIN required) [0x36]
fido: getAssertion rp=webauthn.io rk=0 uv=1 found=2 -> allowed
fido: getAssertion rp=example.com rk=0 uv=0 -> cancelled by host [0x2d]
fido: credMgmt deleteCredential -> ok
```

## The keys

```text
master     = HMAC-SHA512(key = "CatCard FIDO v1",
                         msg = chain_code ‖ private_key ‖ generation (u32, big-endian))
             over the wallet in force's BIP-32 master node m
mac_key    = master[0..32]
key_key    = master[32..64]

credential id (33 bytes) = v ‖ nonce (16 bytes, the UI DRBG) ‖ tag (16 bytes)
v          = 0x01 ES256, 0x02 EdDSA
tag        = HMAC-SHA256(mac_key, "id" ‖ v ‖ rpIdHash ‖ nonce)[0..16]
ES256 private key: the first d_i with 1 ≤ d_i < n, for i = 0, 1, ... (at most 16 tries):
  d_i      = HMAC-SHA256(key_key, "key" ‖ 0x01 ‖ rpIdHash ‖ nonce ‖ i), big-endian
EdDSA private key (the RFC 8032 seed):
  seed     = HMAC-SHA256(key_key, "key" ‖ 0x02 ‖ rpIdHash ‖ nonce ‖ 0x00)
```

The algorithm byte is under the tag's MAC, so an id cannot be relabelled to get the other
algorithm's signature out of it, and it is in the key derivation, so the two never share
an HMAC output. ES256 ids are exactly what they were before EdDSA was added: every site
already registered keeps working.

`rpIdHash` is SHA-256 of the RP ID (U2F: the application parameter). A credential id is
checked by recomputing its tag, compared in constant time; an id made by another wallet,
another generation or for another site fails and is "not ours".

**What this means for you:**

- **Keep a backup for each wallet.** A login needs the original wallet and FIDO
  generation. Discoverable sign-ins also need the [passkey records](#backing-passkeys-up).
- **A passphrase wallet is a different security key.** So is each BIP-85 child and each
  loaded XPRV: different master node, different keys. A site registered while the
  passphrase was on only accepts the device with that passphrase on. The screen names the
  wallet in force on every question for exactly this reason.
- A **WIF key** has no master node: the security key refuses to work while one is in force.
- The FIDO master is **independent of every Bitcoin key**: no BIP-32 or BIP-85 derivation
  keys HMAC with this label, and the HMAC is one-way, so FIDO keys reveal nothing about the
  wallet and vice versa.

All of it runs inside `keywork::run` (interrupts masked; `catcard-fido`'s key functions take
`&KeyWork`), and every secret is `Zeroize` + `ZeroizeOnDrop`. The derived master -- 64 bytes
that say nothing about the wallet's own keys -- is cached for the session once made,
because making it means fetching the seed (≈1.6 s of secure-element key stretch on an mk4)
and stretching the words (PBKDF2, 2048 rounds): paying that for every silent probe a
browser sends would make the key unusable. The cache is wiped when the wallet in force
changes (`pubkeys::forget`) and after a reset.

ECDSA is purecrypto 0.9.3's P-256 with RFC 6979 nonces -- deterministic, so no randomness
is involved in signing and none can leak the key -- and a constant-time windowed ladder
for the fixed-base multiplication (the 60 KB `p256-table` stays off) and a Fermat
inversion for the nonce. The only randomness is the 16-byte credential nonce, from the UI
DRBG, never the entropy pool.

### Checking the derivation

The one vector pinned in `catcard_fido::keys` (`a_vector_cross_checked_with_python_cryptography`)
was reproduced outside this code:

```python
import hmac, hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
m = hmac.new(b"CatCard FIDO v1", bytes([7]*32) + bytes([9]*32) + (0).to_bytes(4, "big"), hashlib.sha512).digest()
rp = hashlib.sha256(b"example.com").digest(); n = bytes([0x11]*16)
print((b"\x01" + n + hmac.new(m[:32], b"id\x01" + rp + n, hashlib.sha256).digest()[:16]).hex())
k = ec.derive_private_key(int.from_bytes(hmac.new(m[32:], b"key\x01" + rp + n + b"\0", hashlib.sha256).digest(), "big"), ec.SECP256R1())
print(k.sign(b"catcard fido vector", ec.ECDSA(hashes.SHA256(), deterministic_signing=True)).hex())
```

The id, the public key and the RFC 6979 signature come out byte-identical (cryptography
50.0.1).

And the EdDSA one (`an_eddsa_vector_cross_checked_with_python_cryptography`), with the
same `m`, `rp` and `n`:

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as S
print((b"\x02" + n + hmac.new(m[:32], b"id\x02" + rp + n, hashlib.sha256).digest()[:16]).hex())
k = Ed25519PrivateKey.from_private_bytes(hmac.new(m[32:], b"key\x02" + rp + n + b"\0", hashlib.sha256).digest())
print(k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw).hex())
print(k.sign(b"catcard fido vector").hex())
```

Byte-identical with cryptography 50.0.0.

## SSH

OpenSSH (8.2 on) uses a FIDO2 key for `sk-` SSH keys, and both kinds work here:

```sh
ssh-keygen -t ed25519-sk                    # EdDSA; the handle stays in ~/.ssh/id_ed25519_sk
ssh-keygen -t ecdsa-sk                      # ES256
ssh-keygen -t ed25519-sk -O resident        # mk4/mk5/Q1: a passkey, `ssh-keygen -K` brings it back
ssh-keygen -t ed25519-sk -O verify-required # the FIDO PIN at every login, too
```

The application is `ssh:` unless `-O application=ssh:...` says otherwise; it is the RP ID
the screen shows. Each login is a sign-in question on the device, which is OpenSSH's
"touch". A non-resident key needs its handle file and this wallet; a resident one, this
wallet and its passkey file. Not yet run against OpenSSH itself on a device: the CTAP2
side is host-tested with the requests `ssh-keygen` makes (`[-8]` alone, an `ssh:` RP ID).

## The sign counter is always zero

WebAuthn defines a counter of 0 as "this authenticator keeps no counter" (L2 §6.1.1), and
a relying party then skips its clone check instead of failing it. A real counter would be a
settings-flash write -- a key derivation and a sealed-file rewrite -- at every sign-in, and
on seed-derived keys it would detect nothing: a restored seed on a second device *is* a
clone, made on purpose. Some old U2F-only servers insist the counter rise; they will
refuse this key, which is the honest outcome.

## Attestation

**CTAP2: `packed` self-attestation** -- the statement is signed by the new credential's
own key, `alg: -7`, no `x5c`. It is a real, verifiable statement (WebAuthn L2 §8.2), where
`none` would be none at all; and a device attestation key would either be shared by every
CatCard (proving nothing) or unique to one (linking every site it registers with).

**U2F: a self-signed certificate per registration.** U2F must carry an X.509 certificate;
each registration gets its own v1 certificate (`CN=CatCard FIDO`, valid 2000 to 9999, a
random serial) signed by that registration's key, so no two registrations can be linked
through it. A server that checks U2F attestation against a vendor list will not find it.

## Reset (IRREVERSIBLE)

`authenticatorReset` (Chrome: Settings → Privacy and security → Security keys → Reset)
**raises this wallet's FIDO generation** (`cat_fidogen` in the wallet's settings) and
**clears its PIN** (`cat_fidopin`) in the same settings write. It then removes the
previous generation's passkey file. **Current logins will stop working on this device.**
Reset is the only way to remove a PIN or unblock one that has run out of retries.

**Back up passkeys before a reset.** A reset permanently clears the local PIN.
[Restoring a passkey backup](#restoring-passkeys) can bring back its records and
reactivate its generation, including logins for which sites supply credential IDs.
It does not restore the old PIN or reverse changes at a site.

- Only within **10 s** of the security key appearing on USB (CTAP 2.1 §6.6): the interface
  appears after login, so replug, log in, and let the browser send it. Otherwise
  `CTAP2_ERR_NOT_ALLOWED`, with no question.
- **Asked twice** on the device, each bounded as a question is (above): first confirm, then **the 7 key**
  (not confirm, so a confirm pressed twice out of habit does not do it). Cancel at either
  is `CTAP2_ERR_OPERATION_DENIED`.
- Never a default and never automatic; `tools/fido_check.py --reset` makes you type RESET.
- It is **per wallet**: other wallets (a passphrase, a BIP-85 child) are untouched.
- It is **per device**. Another CatCard holding the same wallet has its own generation.
  To retire a credential everywhere, remove it from the account at the site.
- A generation value that cannot be read is **not** read as 0 (that would revive retired
  credentials): the security key refuses to work for that wallet until a reset writes a
  new, random, generation.

## Transport

| | |
|---|---|
| interface | 1 (or 2 when Keyboard EMU is on), HID class, no subclass/protocol |
| endpoints | `0x83` interrupt IN, `0x03` interrupt OUT, 64 bytes, 5 ms |
| report descriptor | CTAP 2.1 §11.2.8.1: usage page `0xF1D0`, usage `0x01`, 64-byte in and out |
| TX FIFO | endpoint 3, 64 words, programmed only while the switch is on |
| CTAPHID | INIT (broadcast channel allocation, nonce echo, caps `CBOR`+`WINK`, MSG supported), PING, MSG, CBOR, CANCEL, WINK, KEEPALIVE, ERROR; LOCK is not offered (`ERR_INVALID_CMD`) |
| limits | messages up to 1024 bytes; 3 s between packets of one message (`ERR_MSG_TIMEOUT`); one channel processing at a time, the others `ERR_CHANNEL_BUSY` |

With the switch off, **no register of endpoint 3 is touched** -- not its FIFO, not its
control registers, not its interrupt flags -- so a device that never turns it on runs
exactly the register sequence it always did (`Otg::fido_opened`).

Memory: the CTAPHID state is a few hundred bytes in the USB task (`.bss` grew 552 bytes on
the Q1), and the PIN protocols' per-power-up state (`catcard_fido::pin::Session`: the
key-agreement keys, the token, the stateful commands' cursor) about 300 more in the UI
task's. A request leases **1 KB** from the heap while it is in flight and the UI task
leases **another 1 KB** for the answer, so a request peaks at 2 KB of heap; a request that
reads the PIN takes one 4 KB settings buffer, one that writes it (every PIN attempt) the
usual two; one that touches passkeys takes one block of up to **14 KB** for the file. None
of these is held at the same time as another, and nothing is held between requests.

## Timing

P-256 without the comb table does one fixed-base multiplication per public key and per
signature. Measured on the host it costs the same as purecrypto's secp256k1 public key,
which is ≈120 ms on an mk4/Q1 (120 MHz): so **≈120-150 ms** per public key and
**≈200-250 ms** per signature there, about 1.5× that on the mk3 (80 MHz). Per request:
GetAssertion ≈ one signature; MakeCredential ≈ a public key and a signature; U2F
REGISTER ≈ a public key and two signatures (certificate and registration). EdDSA
(purecrypto's Ed25519, no `ed25519-table`) does two fixed-base multiplications per
assertion -- the public key, which signing hashes in, and the nonce point -- and has not
been timed on a device. These are estimates to confirm on hardware. The first request of a session also pays for the
master (seed fetch and stretch, a few seconds, with its progress screen). The masked
windows pause the USB task, so keepalives stop for the length of one signature.

## Checking on hardware

`tools/fido_check.py` drives the key with python-fido2 -- Yubico's library, whose CTAP2
client refuses non-canonical CBOR and whose attestation verifiers check every signature:

```sh
python3 -m venv /tmp/fido-venv && /tmp/fido-venv/bin/pip install fido2
/tmp/fido-venv/bin/python tools/fido_check.py          # a real device: press when asked
/tmp/fido-venv/bin/python tools/fido_check.py --sim    # the same checks, at a desk
```

`--sim` runs `cargo run -p catcard-fido --example fido_sim`, the protocol code on a pipe;
it passes every step with python-fido2 2.2.1, including the PIN and passkey steps
(setPIN, retries, a passkey refused without the PIN, tokens over protocols 2 and 1, two
passkeys with UV, a discoverable sign-in through GetNextAssertion, a wrong PIN, and
credential management's list, rename and delete). On a device, confirm on the screen when
the script says so; the PIN steps run only with `--pin PIN` (which sets that PIN if none is
set). `--reset` is the irreversible reset above.

Then real sites:

1. Chrome → Settings → Privacy and security → Security keys → **Create a PIN** (the device
   asks "Set security key PIN?"), then **Sign-in data** (asks "Manage passkeys"; lists,
   deletes).
2. <https://webauthn.io>, *Advanced settings*: discoverable **required**, user verification
   **required**; register (PIN in the browser, one press), then authenticate with no
   username.
3. <https://www.token2.com/tools/fido2-demo> (or its WebAuthn test): the registration that
   said "Your device can't be used with this site" before.

What only hardware can settle: that the composite enumerates with the security key
(Windows, macOS, Linux; with and without Keyboard EMU), that endpoint 3's FIFO and
interrupt handling work as the others do, keepalive pacing under a real browser, the
sign times above, and the U2F retry loop against Chrome's `appid` path. For the PIN and
passkeys: the ECDH time (one variable-base multiplication per `getKeyAgreement`-then-token,
≈ a signature's), the settings write per PIN attempt (the "saving" screen), the passkey
file's write on the internal-flash volume, and Chrome's own flows above.
