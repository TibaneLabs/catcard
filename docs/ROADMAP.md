# Roadmap

These milestones follow the original development order. A tick means the code
exists. For device and emulator results, see [hardware validation](VALIDATION.md)
and the [changelog](../CHANGELOG.md). [Feature parity](PARITY.md) covers the
remaining differences from stock.

## Done

- Workspace, board tables for mk3, mk4, mk5 and Q1, generated linker scripts
- Signed image format: header, double-SHA256 digest, secp256k1 signing, DfuSe
- `catcard-image`: build / sign / verify / info / dfuse / boards
- Entropy accumulator, SP 800-90B health tests, HMAC-DRBG ([`ENTROPY.md`](ENTROPY.md))
- STM32 TRNG, HSI48, DWT, GPIO drivers
- Callgate: entry-point discovery from the bootloader info table, the real register
  convention in inline asm, the full `gate 18` ABI
- Boot path: clock → TRNG → entropy pool → policy check
- BIP-39: wordlist, entropy ↔ phrase, checksum, PBKDF2 seed — all 24 official English
  vectors pass in both directions
- BIP-32 derivation over secp256k1, xprv/xpub — all 17 official chain vectors
- Base58Check and Bech32/Bech32m — Bitcoin Core and BIP-173/350 vectors
- Addresses: P2PKH, P2SH-P2WPKH, P2WPKH, P2TR — BIP-49/84/86 vectors
- Deterministic ECDSA (RFC 6979, low-S, DER) and BIP-340 Schnorr
- Transaction parsing and BIP-143 sighash — the BIP-143 worked example
- SPI, SSD1306 driver, 8x8 font, text rendering, debounced keypad scanning
- SPI-NOR driver; authenticated, power-fail-safe settings store
- Panic handler that hands SRAM wiping to callgate 3
- Rust host tests (`cargo t --locked`) and board checks (`make lint`)

## M1 — Prove it runs

- [x] Install a dev-signed image on real hardware ([`FLASHING.md`](FLASHING.md))
- [x] Confirm the TRNG and entropy policy on the mk4 selftest screen
      ([first hardware boot](VALIDATION.md#first-boot-on-real-mk4-hardware--confirmed))
- [x] Read the clock configuration inherited from the bootloader
      ([SYSCLK and PLL](HARDWARE-OPEN-ITEMS.md#sysclk--pll-configuration--resolved))
- [x] Panic handler that wipes SRAM before halting (delegates to callgate 3, which can
      clear memory it is not running out of)

**Exit:** a device boots CatCard and reports a healthy entropy pool.

## M2 — Output and input

- [x] SPI driver
- [x] SSD1306 driver over `catcard-ui::Framebuffer` (mk3/mk4)
- [x] Text rendering and selftest screen
- [x] Boot splash with the cat logo and a progress bar, drawn as init proceeds
- [x] Numpad matrix scan with debounce, scan order shuffled from `domain::UI`
- [x] Feed keypress timing into the pool as `Source::UserTiming`

**Exit:** a device shows text and responds to keys.

## M3 — Storage

- [x] SPI-NOR driver: `RDID`, read, page program, 4 KB sector erase
- [x] Per-wallet settings keys and slot storage. The mk3 uses SPI-NOR sectors,
      mk4/mk5 and Q1 use LittleFS. See [settings](SECRETS-AND-SETTINGS.md).
- [ ] Rollback resistance: bind the settings sequence to an SE monotonic counter, so
      physical access cannot restore an older *authentic* slot
- [x] microSD over SDMMC, FAT32 read/write

**Exit:** settings survive a power cycle; files can be read from and written to a card.

## M4 — Secrets

- [x] `gate 18` sequencing: setup / login / fetch_secret, with attempts and the brick
      modelled (`catcard-pin`). `setup` confirmed against the real mk4 bootloader under
      the emulator — a blank secure element reports `PA_IS_BLANK` and the device says so
- [x] PIN entry UX, including anti-phishing words (`gate 16`). The suffix is refused
      until the words have been shown, which is the only thing that makes them a defence
- [x] PIN login and stored wallet retrieval
- [x] Seed generation from `EntropyPool`, stored via `gate 18/3`
- [x] Secure-element entropy via `gate 26` into the pool on mk4, mk5 and Q1
- [ ] Genuine light; brick and duress handling (both are transparent by design — a
      caller cannot tell a duress login from a real one, and the brickme PIN destroys
      the pairing secret, so `-105 I_AM_BRICK` must be handled everywhere)

**Exit:** a PIN unlocks a seed the device generated itself.

## M5 — Wallet (Bitcoin)

- [x] BIP-39: wordlist, mnemonic ↔ entropy, passphrase
- [ ] NFKD normalisation, so non-ASCII passphrases work. `Mnemonic::to_seed` currently
      **refuses** them rather than deriving a seed that diverges from every other
      wallet. Needs a normalisation table, or a decision to restrict passphrases.
- [x] BIP-32 derivation over secp256k1 (constant-time; audit the crate choice)
- [x] Address Explorer for P2PKH, P2WPKH, P2SH-P2WPKH and P2TR
- [x] Transaction parsing (borrowed, allocation-free) and BIP-143 segwit v0 sighash
- [x] BIP-341 taproot key-path sighash
- [x] PSBT v0 and v2 (BIP-174, BIP-370) parse, validate, sign, serialise
- [x] Deterministic nonces (RFC 6979); ECDSA with low-S, DER encoding, and BIP-340
      Schnorr for taproot
- [x] Multisig and output descriptors
- [x] BIP-85 derived child seeds

**Exit:** the device signs a testnet transaction correctly.

## M6 — Host connectivity

- [x] USB OTG FS device stack (`catcard-hal::otg`), polled, confirmed enumerating
      against the emulator's register-level OTG model
- [x] USB identity allocated: `0x39F2:0x0401` ([`USB.md`](USB.md))
- [ ] Decide whether the DfuSe suffix should stamp it, once our own loader exists
- [x] HID interface with two 64-byte interrupt endpoints, reachable from WebHID. This
      replaces the vendor-class/MS OS 2.0 plan — see [`USB.md`](USB.md) for why, and for
      why WebUSB stays addable beside it
- [x] Our own framing and command set (`catcard-usb`), host-tested
- [x] CCID alongside HID ([phone app integration](PHONE-APP.md))
- [ ] Document the timing requirement behind the measured `IDLE_PAUSE_CYCLES`
- [x] Paired, encrypted wallet commands ([USB](USB.md))
- [x] Host tooling enough to drive it: `tools/usbclient.py`
- [x] USB upgrades. The mk3 stages images in SPI-NOR, mk4/mk5 and Q1 use PSRAM
      (`crates/catcard-fw/src/staging.rs`).

**Exit:** a firmware update over USB, approved on the device.

## Multi-chain

`catcard_wallet::chain` specifies the curve, derivation scheme and SLIP-44 coin
type for each chain. CI tests the Bitcoin-only and multichain configurations.

- [x] Chain registry, compile-time selection, build tag
- [x] Ethereum and Solana address derivation and transaction signing on
      multichain mk4/mk5 and Q1
- [x] `HostInfo` reports the commands and chains available to a paired host

### Non-hardened ed25519

Solana uses hardened-only SLIP-0010. A future Cardano implementation would need
**BIP32-Ed25519** (Khovratovich & Law, 2017), which also supports soft derivation.

It works by keeping the private key as the *expanded* scalar pair `(kL, kR)` rather than
the 32-byte seed, which makes the keyspace linear enough to tweak:

```
soft:      Z = HMAC-SHA512(c_par, 0x02 || A_par || i)
           kL_i = kL_par + 8*Z_L        A_i = A_par + [8*Z_L]B
           kR_i = kR_par + Z_R  (mod 2^256)
hardened:  Z = HMAC-SHA512(c_par, 0x00 || kL_par||kR_par || i)
```

Because `A_i` is computable from `A_par` alone, an extended *public* key does yield
watch-only derivation — so the account model does **not** have to be Bitcoin-specific.

Three consequences that are cheaper to get right than to retrofit:

- **The signing implementation must accept an extended scalar.** Standard Ed25519
  derives its scalar from the seed by SHA-512 internally; here the scalar arrives
  pre-derived and tweaked. Most ed25519 crates do not expose that, and the ones that do
  put it behind a `hazmat`-style API. This is a crate-selection constraint for M5, not
  an afterthought.
- **Store the BIP-39 entropy, not just the derived seed.** Cardano's Icarus master-key
  generation runs PBKDF2 over the mnemonic *entropy*, not over the 64-byte BIP-39 seed.
  If our secret blob holds only the seed, that derivation is impossible after the fact.
  **Settled:** `catcard_wallet::bip39::Mnemonic` stores entropy and renders words on demand, so
  the secret encoding written at M4 carries entropy. Nothing is foreclosed.
- **Master-key generation has incompatible variants.** The original paper, Icarus, and
  Ledger's variant all differ. Whichever we implement has to be named in the UI, because
  picking the wrong one silently produces a valid wallet at the wrong addresses.

Scalar growth is bounded by truncating `Z_L` to 28 bytes, which caps derivation depth —
generously (order 2^20 levels), but it is not unlimited the way BIP-32 is.

### Everything else

- **One seed, many curves.** Both SLIP-0010 and BIP32-Ed25519 derive from BIP-39
  material, so the secret we hand the bootloader stays a single master secret. Storage
  is unaffected beyond the entropy-vs-seed point above.
- **Signing differs in kind, not just in curve.** EdDSA is deterministic by
  construction; there is no RFC-6979 equivalent to reuse and no nonce to supply. The
  signing interface has to accommodate both rather than being an secp256k1 signature
  with a swapped curve parameter.
- **Related but distinct:** Polkadot-style soft derivation uses sr25519/schnorrkel over
  Ristretto — same underlying curve, different signature scheme. Out of scope until
  someone asks for it, but it is a third shape the signing interface may have to take.
- **Unaffected:** the firmware image signature is secp256k1 and fixed by the bootloader.
  Nothing about multi-chain support touches it.

## M7 — Q1

- [x] 320×240 ST7789 display driver and colour framebuffer
- [x] QWERTY keyboard scan
- [x] QR scanner and SeedQR

## M8 — Ethereum, for wallet-extension support

- [x] Keccak-256 and EIP-55 address checksums
- [x] EIP-155 and EIP-1559 transaction review and signing
- [x] EIP-712 typed data with the domain displayed
- [x] Recoverable `(r, s, v)` signatures
- [ ] A Keyring Snap plus its companion page, since Snaps cannot reach WebUSB or WebHID
      directly

## Ongoing

- **Security review.** Every milestone that touches secrets needs one before it lands.
- **Reproducible builds.** CI checks [one image on Linux and macOS](RELEASING.md#reproducible-builds).
  Extend that comparison to the full release matrix.
- ~~**NIST CAVP DRBG vectors**~~ — done: every HMAC_DRBG SHA-256 case runs in
  `catcard-entropy/tests/cavp_hmac_drbg.rs`.
- **Entropy estimation from real captures**, to replace the conservative credit rates
  with measured ones. The tooling is in (`DebugTrng`, `tools/trng_capture.py`,
  `tools/trng_assess.py`; `ENTROPY.md` "Measuring the sources"); the captures are not.
- **SP 800-90B start-up test at boot**: New wallet enforces the startup test.
  Validate it on hardware before adding the same requirement to boot (`ENTROPY.md`).
- **Constant-time review** of every comparison and arithmetic path that touches key
  material.
