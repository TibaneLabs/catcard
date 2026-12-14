# Architecture

## The one structural fact

The bootloader cannot be replaced. It lives in the first 32 KB (mk3) or 128 KB (mk4/Q)
of flash, is protected by the STM32 Firewall, and at RDP=2 cannot even be read. It owns
the pairing secret, PIN rate-limiting, secure-element authentication, the genuine light,
DFU, and signature verification of *us*.

So CatCard is an application on a fixed platform, and every design decision falls into
one of two piles.

### Fixed — must match exactly

| what | where | source |
|---|---|---|
| Install address, flash layout | `catcard-board::memory` | `platform.md §2` |
| Image header, digest construction, signature | `catcard-fwhdr` | `firmware-signing.md` |
| Callgate entry table, register convention | `catcard-callgate::entry` | `bootloader-callgate-abi.md §0` |
| Callgate ABI, `pinAttempt_t` | `catcard-callgate` | `bootloader-callgate-abi.md`, `gate18-pin-state-machine.md` |
| GPIO assignments | `catcard-board::spec` | `gpio-peripherals.md` |
| DfuSe container | `catcard-image::dfuse` | ST UM0391 |

Getting any of these wrong produces an image that does not boot, or a callgate call the
bootloader rejects. They are implemented from the reference and pinned with tests —
including compile-time assertions where a mismatch would be silent, such as
`size_of::<PinAttempt>() == 280`.

### Ours — no external constraint

USB application protocol, settings storage format, UX, all wallet logic (BIP-32/39/85,
PSBT, descriptors, multisig, and non-Bitcoin chains including ed25519 with soft
derivation), and the seed RNG. Only the *secret
storage* (through the callgate) and the *image format* are imposed.

Where we differ deliberately from the stock design, the reason is written down:
[`ENTROPY.md`](ENTROPY.md) for the RNG, [`USB.md`](USB.md) for USB identity.

## Crates

```
                    catcard-fw  (the binary; picks a board by feature)
                     /   |   \   \
        catcard-hal ─┘   |    \   └─ catcard-ui
              │          |     └──── catcard-callgate
       catcard-entropy   |              │
              │          └── catcard-fwhdr
              └──────────────── catcard-board ◄── tools/catcard-image
```

**`catcard-board`** — const data, no MCU dependencies. Memory maps, pin assignments,
peripheral presence, `hw_compat` bits. Used from three places: the firmware, the
firmware's `build.rs` (which turns a `MemoryMap` into a linker script), and the host
image tool. That is why it has no dependencies: the linker script and the host tool's
flattening base cannot drift apart if they read the same constant.

**`catcard-fwhdr`** — the image header and the double-SHA256 digest. `no_std` with an
optional `std` feature, because both the firmware (reading its own header) and the host
tool (writing one) need it.

**`catcard-callgate`** — the bootloader ABI. Typed methods, the 280-byte attempt struct,
buffer range checks that mirror the bootloader's own, and the entry point itself.

Two properties of that interface are worth knowing before touching it, because both fail
in ways that do not look like the cause:

- **The entry address is published, not fixed.** The bootloader writes it to a table at
  `0x0800_0040` so it can move between versions and boards. `entry::validate_entry`
  checks it before we branch, since the failure mode of a wrong target is a CPU reset
  with no diagnostic.
- **It is not an AAPCS call.** `r2` carries the buffer *length*, so an `extern "C"`
  function pointer with three parameters compiles and passes garbage. It is inline asm,
  with interrupts masked — an interrupt inside firewall code resets the CPU.

**`catcard-entropy`** — accumulator, health tests, DRBG. Portable and host-tested; the
firmware only feeds it. See [`ENTROPY.md`](ENTROPY.md).

**`catcard-hal`** — register-level drivers. Deliberately not a PAC: the peripheral
surface is small, and hand-written registers keep every address next to a citation of
the manual section it came from, which is what makes clean-room provenance auditable.

**`catcard-ui`** — framebuffer and panel command sets. Knows nothing about SPI or GPIO,
so it tests on the host.

**`catcard-fw`** — the binary. The only crate that cannot build for the host, and the
only one that needs a board feature.

**`catcard-wallet`** — the wallet stack as one crate: `bip39`, `bip32`, `encoding`,
`address`, `tx`, `chain`. Portable, verified against the official BIP test vectors, and
unaware of hardware.

It was six crates. They are only ever used together, by one binary, and the boundaries
between them cost six manifests and six sets of feature flags to keep in step while
buying nothing the compiler could check. The boundaries kept elsewhere in this tree are
the ones that do carry such a property: `catcard-entropy` cannot reach the display
because it does not depend on it, `catcard-pin` cannot reach the wallet, and
`catcard-sign` stays outside `catcard-wallet` because `catcard-upgrade` verifies
firmware signatures and has no business being able to parse a transaction. That is the
test a crate boundary has to pass here — not whether the code is a different topic.

**`catcard-flash` / `catcard-settings`** — SPI-NOR and the store above it. Both take a
bus/storage trait rather than owning hardware, so their failure modes (page-boundary
wrap, programming as bitwise AND, torn writes) are modelled and tested on the host.

**`tools/catcard-image`** — flatten, header, sign, verify, package.

## Traits at the hardware seam

Four drivers take a trait instead of owning their peripheral: `DisplayBus`, `Matrix`,
`SpiDevice`, `SlotStorage`. That is not abstraction for its own sake — it is what makes
the parts most likely to be silently wrong testable without a device:

| trait | what the mock catches |
|---|---|
| `DisplayBus` | init before reset; pixel data sent as commands; window not set before a flush |
| `Matrix` | debounce, key mapping, sampling before the row settles |
| `SpiDevice` | page-boundary wrap, program-as-AND, write-protect ignored |
| `SlotStorage` | torn writes at every byte offset |

The firmware supplies the real implementations in `catcard-fw`, which is the only crate
that cannot be tested on the host.

## Board abstraction

One board feature selects a `BoardSpec` const:

```
cargo fw-mk3 / fw-mk4 / fw-q1
  → catcard-board/board-mk3 etc.
  → catcard_board::BOARD
  → build.rs generates memory.x from BOARD.memory
```

Host tools enable no board feature and use `spec::ALL` or `BoardSpec::by_name`, so one
`catcard-image` binary handles every board.

Boards carry their unknowns explicitly rather than by omission: `SpiBus::pins_confirmed`,
`SflashPins::cs: Option<Pin>`, `BoardSpec::se2: Option<Se2Pins>`. Code that needs a fact
that is not yet known does not compile against a plausible guess — it has to handle
`None`.

A pin-conflict test asserts no two peripherals claim the same GPIO on a board. That is
what surfaced the mk4 SE2-vs-numpad contradiction in `HARDWARE-OPEN-ITEMS.md`: filling in
a plausible-looking pin fails the build rather than shipping a driver that fights the
keypad for the bus.

## Image assembly

```
cargo fw-mk4
  → ELF, vector table at 0x08020000, _stext at +0x4000
catcard-image build
  → allocatable sections placed at their load addresses  (see elf.rs on why
    sections, not segments — the linker emits a header-only PT_LOAD at the
    bootloader's base address)
  → gaps filled with 0xFF (erased-flash state)
  → 128-byte header written at 0x3F80
  → padded to a 512-byte multiple; firmware_length set
  → digest = SHA256(SHA256(image with only [0x3FC0..0x4000) excised))
  → secp256k1 ECDSA, raw r‖s, into the signature slot
  → DfuSe wrapper
```

The signed bytes between the interrupt vectors and the header hold the BIP-39
Unicode decomposition table. The linker places `.nfkd` after `.vector_table`
and rejects overlap with the header. The rescue image omits wallet code.

### BIP-39 passphrases

The English mnemonic already satisfies NFKD. The wallet normalizes the UTF-8
passphrase when feeding the PBKDF2 salt. It streams the expansion and only
buffers consecutive combining marks for stable canonical ordering. The table
generator checks that 100 slots suffice for every device input up to 100 bytes.
The wallet API returns an error on a longer run and leaves the seed untouched.
ASCII passphrases follow the original direct path.

Normalization runs inside the first masked stretch step. The Unicode lookups
and combining-mark ordering take input-dependent time. Interrupt masking
hides intermediate steps but leaves the total duration observable. The
PBKDF2 round count (2048) and progress intervals remain fixed.

To regenerate and check the tables, use the official Unicode 17.0.0
[`UnicodeData.txt`](https://www.unicode.org/Public/17.0.0/ucd/UnicodeData.txt) and
[`NormalizationTest.txt`](https://www.unicode.org/Public/17.0.0/ucd/NormalizationTest.txt).
Both inputs have pinned SHA-256 digests. Firmware builds use the checked-in tables.

```sh
python3 tools/nfkd.py UnicodeData.txt
NFKD_TEST="$PWD/NormalizationTest.txt" cargo test --release -p catcard-wallet nfkd_conformance -- --ignored
```

## Testing

`cargo t --locked` runs the portable crates on the host, excluding the ARM-only
`catcard-fw` and `catcard-kernel`. Host tests cover the image format, digest,
ABI layout, entropy policy, DRBG, ELF flattening and DfuSe.

What that leaves untested until hardware exists: the register writes in `catcard-hal`,
and anything downstream of the callgate. `catcard-hal`'s host tests cover the address
arithmetic (port strides, the AFRL/AFRH split at pin 8, BSRR bit positions) — the parts
that are easy to get silently wrong — but not the writes themselves.

## Conventions

- Every hardware fact cites its source and confidence tag: `[C]` confirmed, `[I]`
  inferred, `[?]` unconfirmed. Any `[?]` reaching code also appears in
  `HARDWARE-OPEN-ITEMS.md`.
- Waits are bounded. An unbounded `while !ready {}` in a wallet's boot path turns a dead
  peripheral into a hang with no diagnosis.
- `unsafe` blocks carry a `SAFETY:` comment; `unsafe_op_in_unsafe_fn` is denied, so an
  `unsafe fn` does not get a free pass on its own body.
- Secrets are `Zeroize` + `ZeroizeOnDrop`.
- Irreversible operations (RDP lockdown, `HIGH_WATER`, brick) are named as such at every
  layer and are never the default.
