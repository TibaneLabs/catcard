# CatCard

An independent, open-source firmware for Coldcard hardware, written from scratch in
Rust. Bitcoin first, but not Bitcoin-only — see [`docs/ROADMAP.md`](docs/ROADMAP.md).

MIT licensed. Copyright © 2026 Karpeles Lab Inc.

> **Status: runs on real hardware, not ready for funds.** Dev-signed images install and
> run on every board -- mk3, mk4, mk5 and Q1. The device boots, logs in against the real
> secure element, generates and stores a seed, reads a settings store that stock firmware
> wrote, and takes its own firmware upgrades over USB. The [changelog](CHANGELOG.md)
> records which message signing paths have run on bench devices. Transaction signing,
> multisig and the Q1's QR and NFC transports still need end-to-end device testing.
>
> Do not put funds on a device running this. Keep the words of any seed you let it
> store, and expect to reinstall stock firmware.

**Want to try it?** Install it from your browser with
**[CatCard Manager](https://tibanelabs.github.io/catcard-mgr/)**: plug the device in over
USB, pick a release, and approve the install on the device's own screen. It runs entirely
in the page (WebHID, no server), switches a stock Coldcard to CatCard, updates a CatCard,
and can put official Coldcard firmware back. Nothing is installed until you approve it on
the device.

Taking a `.dfu` from a [release](https://github.com/TibaneLabs/catcard/releases), or from
CI, or building it yourself instead: [Images built for you](#images-built-for-you).

## Why

The stock Coldcard firmware derives its BIP-39 wallet seed from two chained software
PRNGs, not from the hardware TRNG the chip provides. On mk3 the resulting seed has on
the order of 22 bits of real entropy; on mk4 and later a partial mitigation raises that
to about 65. That is the immediate reason this project exists, and it is why the entropy
subsystem is the first thing built here rather than the last. See
[`docs/ENTROPY.md`](docs/ENTROPY.md).

The secondary reason is licensing. The original firmware is MIT **plus the Commons
Clause**, which is not open source. CatCard is MIT-only, which requires that it be
genuinely independent of that source — see [`CLEANROOM.md`](CLEANROOM.md).

## What you get over stock

- **Multi-source RNG.** A seed is drawn from a pool fed by every noise source the board
  has — the STM32 TRNG read directly, the bootloader's own TRNG read, the secure
  elements' TRNGs, and keypress timing — combined with SHA-512 so a weak source can fail
  to help but can never cancel a good one. Each hardware source runs continuous SP 800-90B
  health tests, public values such as the unique ID are credited zero bits, and a pool
  that has not earned its entropy refuses to produce a seed instead of carrying on.
  See [`docs/ENTROPY.md`](docs/ENTROPY.md).
- **No MicroPython.** The whole firmware is Rust, compiled to native code: no
  interpreter and no garbage collector. Private-key work runs with interrupts masked,
  which the wallet crate enforces through its types, so a host cannot time a derivation
  while it is running.
- **Better keypad responsiveness.** The pad is scanned by native code on every pass of
  the loop rather than through an interpreter. Every key is debounced separately, a key
  held from the previous screen cannot skip the next one, and each press is timestamped
  at its electrical edge (where the board supports it) so the timing feeds the RNG.
- **A drawn UI, not a text one.** Stock is text on amber. Here the menus a person lives
  in -- the main one, Derive, Utils, Sign -- are grids of drawn icons on the Q1, chains
  carry their own logos in full colour, and the screens that wait on the secure element
  show a picture rather than a word. One layout engine fits the 128x64 OLED and the Q1's
  320x240 colour screen alike, so the mono boards get the same shapes at their own size.
- **Login protections.** A scrambled number row and a login countdown, each switched on
  only after it has proved itself on the device, plus Test login. Release builds add a
  kill key and microSD 2FA; development builds leave those out, so a bench unit cannot
  erase itself.
- **Large SD cards.** Cards up to 2 TB (the SDXC ceiling) work, where stock stops at
  32 GB. Reading covers FAT12, FAT16, FAT32 and exFAT, the format most large cards come
  with, and Format writes FAT16, FAT32 or exFAT to suit the card's size, so a new card
  needs no reformatting on a computer first.
- **Optional multichain support.** One firmware covers all enabled chains. A Bitcoin-only
  build omits the other chains' code. In a multichain build (the default for `make`) the
  registry covers Bitcoin, Ethereum, Solana, Litecoin, Bitcoin Cash, Dogecoin, Tron,
  Monacoin, Namecoin and Electra Protocol, each with its own derivations and address
  formats. A multichain build also signs the unified opt-in signature hash
  (`SIGHASH_UNIFIED`, hash type bit `0x20`) where a host asks for it, checked against the
  166 vectors its specification publishes.
- **Games and cats.** Block Mine, Block Cutter and (on the Q1) Flappy Cat live under
  Utils and can be left out of a build, and the device boots to a cat.

## What it does today

- **Login.** Two-part PIN against the bootloader's gate, anti-phishing words, nickname,
  attempt counter; Test login, scrambled keys and a login countdown.
- **Wallets.** Create a seed from the entropy pool (12 or 24 words) or import one, as
  words, an XPRV node or a raw master secret -- all three shapes stock can store;
  passphrase; Import key, which takes words, an XPRV or a WIF key in for the session
  without touching the stored one; Seed XOR split and join; Codex32 (BIP-93) generate,
  import, Shamir split, recover and derive shares; SeedQR, shown and scanned back
  on the Q1. BIP-85 generates words, XPRV, WIF, password and hex children. The words,
  XPRV and WIF children can be put in force. The key vault uses stock's format, so
  keys saved by either firmware are readable by the other.
- **BIP-39 passphrases.** On Q1, imported Secure Notes passwords can contain Unicode.
  The device accepts up to 100 UTF-8 bytes and applies NFKD normalization for
  seed derivation. Keypad entry and the ckcc `pass` command remain ASCII.
  Keep the original spelling for card locks and encryption, which use the
  original bytes. Check the wallet fingerprint and first address before use.
- **Addresses.** An explorer over all four single-sig types, accounts and both chains,
  with QR codes; the account and the starting index typed rather than stepped to; a
  derivation path of your own, shown in every type it could be spent as; a CSV of index,
  path and address to the card; Verify address; registered multisig wallets; the other
  chains' formats on a multichain build.
- **Signing.** PSBT (v0 and BIP-370 v2, handed back in the version it came in) signing
  for single-sig (P2PKH, P2SH-P2WPKH, P2WPKH, bare P2PK and P2TR key path) and
  registered multisig. The device displays and checks the fee when it can verify
  the input amounts. It marks the fee unknown when it cannot. It re-derives change
  and warns about unusual change paths. Messages too: typed or read off a
  text file, signed the legacy way or under BIP-322, and a signed file checked against
  the address it names.
- **Transfer.** USB HID, a smart-card interface for phones, microSD (browse, format,
  import, export) and firmware upgrades from USB or microSD. The Q1 scans BBQr and,
  on multichain builds, BC-UR. A phone can read a signed transaction link or a
  `bitcoin:` payment URI from the NFC tag. A transaction written to the tag opens
  the same review screen as a transaction from the card or camera.
- **Storage.** An authenticated, power-fail-safe settings store, compatible with the one
  stock writes: a device that has run stock keeps its settings, notes and seed vault.
- **Security key.** Optional FIDO2 and U2F over USB. On mk4, mk5 and Q1, keep the
  [passkey backup](docs/FIDO.md#backing-passkeys-up) as well as the seed.
- **Danger zone.** View the words of the key in force, destroy the seed, or lock a
  loaded key down as the stored one — each labelled at every step.

Stock feature by stock feature, with what is left: [`docs/PARITY.md`](docs/PARITY.md).

## Supported hardware

| board | MCU | firmware base | status |
|---|---|---|---|
| `mk3` | STM32L496RG | `0x0800_8000` | runs, uses SPI-NOR for settings and upgrade staging |
| `mk4` | STM32L4S5xx | `0x0802_0000` | runs; installs over USB |
| `mk5` | STM32L4S5xx | `0x0802_0000` | runs; same image as mk4, which the header claims for both |
| `q1` | STM32L4S5xx | `0x0802_0000` | runs; colour screen, keyboard, QR scanner, PSRAM |

The bootloader below our firmware is protected flash and cannot be replaced. CatCard
builds against its fixed contract: image format, signature, and the callgate ABI for
PIN, secrets and secure-element entropy. The callgate entry point is read from the table
the bootloader publishes at `0x0800_0040` and validated before use — it moves between
bootloader versions, so it must never be hardcoded.

Bench units are locked at RDP=2, where a signed image that boots but hangs cannot be
recovered. New low-level work therefore goes behind a Debug menu entry before it goes on
the boot path; see [`docs/VALIDATION.md`](docs/VALIDATION.md).

## Build

Install Rust through rustup. The checkout pins Rust 1.100.0 and the ARM
target. Python 3 is needed for tests and for reproducible `SHIP=1` images.

```sh
rustup toolchain install --profile minimal
make                  # multichain dev images for every board in out/
make q1               # just the Q1 -> out/catcard-q1.{bin,dfu}
make mk4-mk5          # one image for both boards
make q1 BITCOIN=1     # Bitcoin only
make q1 SHIP=1        # omit USB bench features, games and threshold signing
make test lint        # host tests, formatting, project checks and Clippy
```

Each `make` build replaces the previous files for that board. **Keep default builds
on bench devices.** They include host control in USB recovery (hold CANCEL at
power-on), raw TRNG capture and a memory monitor with access to the seed and PIN.
Use `SHIP=1` to strip these features. See [`docs/USB.md`](docs/USB.md) and
[`docs/RELEASING.md`](docs/RELEASING.md) for the published build options.

`catcard-image` flattens the ELF, writes the 128-byte header at offset `0x3F80`, pads
to a 512-byte multiple, signs the double-SHA256 digest with the published developer
key, and wraps the result as DfuSe. Signing with the dev key is what makes an image
loadable by anyone; it also means the device boots it with a 25-second warning and a
red "not genuine" light, and that no dev-signed image is attributable to any author.

Getting it onto hardware: [`docs/FLASHING.md`](docs/FLASHING.md).

### Images built for you

You do not have to build anything to try this. The simplest way in is
**[CatCard Manager](https://tibanelabs.github.io/catcard-mgr/)**, which picks the right
image for the connected device, checks it, and offers it to the device over USB.

To handle the files yourself, take them from a release:

**[Releases →](https://github.com/TibaneLabs/catcard/releases)** — the newest is at the
top. Each carries twelve signed `.dfu` files and a `SHA256SUMS` to check them against.
GitHub's "latest release" link skips pre-releases, so use the list.

For something newer, CI builds all twelve variants on each push to `master` and
attaches signed `.dfu` files to the run.

**[Latest builds →](https://github.com/TibaneLabs/catcard/actions/workflows/ci.yml?query=branch%3Amaster+is%3Asuccess)**
— open the newest green run and scroll to **Artifacts** at the bottom of the summary
page. Each one downloads as a zip holding one `.dfu`.

Release and CI filenames differ. In both, `<board>` is `mk3`, `mk4-mk5` or `q1`.
The optional `-games` adds Block Mine and Block Cutter, plus Flappy Cat on Q1.

| Build | Release file | CI file |
|---|---|---|
| Multichain | `catcard-<board>[-games]-<version>.dfu` | `catcard-<board>-multichain[-games].dfu` |
| Bitcoin only | `catcard-<board>-bitcoin[-games]-<version>.dfu` | `catcard-<board>-bitcoin[-games].dfu` |

For example, `catcard-q1-7.0.0-beta1.dfu` is multichain. The corresponding CI
artifact is `catcard-q1-multichain`. Published mk4/mk5 and Q1 images include
[threshold signing](docs/TSS.md) starting with 7.0.0-beta1.

Two things to know before flashing one:

- **They are signed with the published developer key**, so the device boots them with a
  red "not genuine" light and a 25-second warning. That is what lets anyone load them;
  it also means no dev-signed image is attributable to any author.
- **They carry no debug monitor and no key injection**, unlike a local `make` build. CI
  checks that rather than assuming it, because these are downloadable by anyone.

Artifacts expire after GitHub's retention window, so an old run may list none. Build it
yourself, or use a newer run.

## Layout

```
crates/
  catcard-app        services for bundled apps
  catcard-backup     wallet backup and restore
  catcard-board      board tables: memory maps, pin assignments, peripheral presence
  catcard-fwhdr      signed image header + the digest the bootloader verifies
  catcard-callgate   bootloader callgate ABI (PIN, secrets, SE entropy, DFU)
  catcard-entropy    entropy accumulator, SP 800-90B health tests, HMAC-DRBG
  catcard-wallet     mnemonics, HD derivation, encodings, addresses, transactions,
                     PSBT review, multisig, descriptors, and the chain registry
  catcard-sign       deterministic ECDSA (RFC 6979) and BIP-340 Schnorr
  catcard-evm        Ethereum transaction and calldata parsing
  catcard-solana     Solana transactions and instructions
  catcard-tss        threshold signing
  catcard-fido       FIDO2 and U2F security key
  catcard-pin        the login sequence over callgate 18
  catcard-upgrade    staging and validating a firmware image
  catcard-usb        HID and CCID transports, pairing, descriptors, control transfers
  catcard-nfc        NFC tag and message formats
  catcard-png        streaming PNG decoder
  catcard-qr         the Q1's QR scanner protocol
  catcard-bbqr       BBQr: a payload split across QR codes, as stock writes them
  catcard-bcur       BC-UR: the same, plus the registry items wallets exchange
  catcard-sd         SD card bring-up and block reads; FAT12/16/32 and exFAT
  catcard-flash      SPI-NOR driver
  catcard-settings   authenticated, power-fail-safe settings store
  catcard-alloc      a small heap that reports failure instead of panicking
  catcard-kernel     a small preemptive kernel: real tasks, stacks, context switch
  catcard-log        a ring of bytes that outlives whatever wrote it
  catcard-hal        STM32L4/L4+ register-level drivers (RNG, SPI, DMA, GPIO, SDMMC,
                     USART, clocks)
  catcard-ui         framebuffers, SSD1306 and ST7789 drivers, fonts, text, art,
                     menus, keypad and keyboard
  catcard-fw         the firmware binary
tools/
  catcard-image      build, sign, verify and package images
  catcard-screens    render Q1 previews with synthetic data (`cargo screens --locked`)
  tss-member/        simulate threshold signing members on the host (test wallets only)
  artgen/            turn art into the indexed and deflated forms the firmware draws
  fontgen/           turn fonts into the tables the renderer walks
  reference/         independent reference implementations used to cross-check crypto
  emu/               the emulator harness, for what can be checked without a device
  usbclient.py       drive a device over USB: install, unlock, read the log
keys/
  dev-privkey.pem    the published Coldcard developer key (public by design)
```

`cargo t --locked` runs the Rust host tests in the main workspace. It excludes
`catcard-fw` and `catcard-kernel`, which require the Cortex-M target. The bundled
apps have their own workspace in `apps/`.

## Documentation

| | |
|---|---|
| [`CLEANROOM.md`](CLEANROOM.md) | what may and may not be consulted, and why |
| [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | licences that travel with the distribution |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | crate boundaries and the fixed-vs-ours split |
| [`docs/ENTROPY.md`](docs/ENTROPY.md) | the seed RNG design and the bug it replaces |
| [`docs/SECRETS-AND-SETTINGS.md`](docs/SECRETS-AND-SETTINGS.md) | how secrets and settings are stored, and read back from stock |
| [`docs/MENU.md`](docs/MENU.md) | our menu next to stock's, item by item |
| [`docs/PARITY.md`](docs/PARITY.md) | every stock feature, whether CatCard has it, and the order the gaps close |
| [`docs/HARDWARE-OPEN-ITEMS.md`](docs/HARDWARE-OPEN-ITEMS.md) | unknowns, and what would settle each |
| [`docs/VALIDATION.md`](docs/VALIDATION.md) | the hardware bring-up plan, in running order |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | development milestones and open work |
| [`docs/APPS.md`](docs/APPS.md) | bundled apps |
| [`docs/BITCAN.md`](docs/BITCAN.md) | seed words as BitCan glyphs |
| [`docs/FIDO.md`](docs/FIDO.md) | security key, passkeys and backups |
| [`docs/KEY-TELEPORT.md`](docs/KEY-TELEPORT.md) | Q1 transfers between devices |
| [`docs/TSS.md`](docs/TSS.md) | threshold wallets |
| [`docs/PHONE-APP.md`](docs/PHONE-APP.md) | USB integration for phone apps |
| [`docs/RESCUE.md`](docs/RESCUE.md) | Q1 rescue image for bench use |
| [`docs/KERNEL.md`](docs/KERNEL.md) | the task kernel and what runs under it |
| [`docs/PSRAM.md`](docs/PSRAM.md) | the Q1's PSRAM: what owns it and the write rules |
| [`docs/CALLGATE-DMA.md`](docs/CALLGATE-DMA.md) | driving the panel by DMA around a blocking callgate |
| [`docs/FLASHING.md`](docs/FLASHING.md) | the three dev loops |
| [`docs/USB.md`](docs/USB.md) | USB identity, transport, and the debug features a release strips |
| [`docs/RELEASING.md`](docs/RELEASING.md) | reproducible builds and release signing |

## Contributing

Read `CLEANROOM.md` first — it is the constraint everything else follows from. New
hardware facts must cite a source and carry a confidence tag; anything unconfirmed
belongs in `docs/HARDWARE-OPEN-ITEMS.md` as well as in the code. Run `make test lint`
locally. CI also builds and verifies the image variants. For boot changes, document
how you tested on hardware that cannot be recovered if it hangs.
