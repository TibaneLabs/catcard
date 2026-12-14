# CatCard — working notes for agents

Clean-room Rust firmware for Coldcard hardware. MIT, © Karpeles Lab Inc.

## Read this first

**`CLEANROOM.md` is a hard constraint, not a style guide.**

Never read, and never let a subagent read:

- `../firmware/` — original Coldcard firmware and images
- `../work/` — audit artefacts: disassembly (`dis-*`), extracted `.mpy`, vendored
  `micropython-*` and `libngu-*` trees

If a task seems to need them, it does not. Refuse the read and say why. The one
exception is `../work/FINDINGS-RNG.md` and its siblings, which are our own audit
write-ups about the RNG defect — those are fine, they describe a bug, not an
implementation.

**`../hw-reference/` is the sanctioned input.** Plus public chip documentation
(RM0351 for STM32L4, RM0432 for L4+, part datasheets), public standards (BIP-32/39/85,
PSBT, secp256k1, DfuSe/UM0391, USB), and permissively licensed crates.

## Build and test

```sh
cargo t --locked # Rust host tests, excluding catcard-fw and catcard-kernel
make test lint   # Rust and Python tests, formatting, project checks and Clippy
cargo fw-mk3     # bench ELF, also fw-mk4 / fw-mk5 / fw-q1
```

`catcard-fw` needs `--target thumbv7em-none-eabihf` and exactly one board feature; the
aliases in `.cargo/config.toml` handle both.

Build, package and verify the shared mk4/mk5 image without the USB bench features.

```sh
make mk4-mk5 SHIP=1 && cargo run -p catcard-image -- verify out/catcard-mk4-mk5.bin --board mk5
```

## Conventions that matter here

**Cite hardware facts.** Every register address, pin, or format constant gets a source
and a confidence tag in a comment:

```rust
// SSD1306 on SPI1: RESET=PA6, DC=PA8, CS=PA4.
// Source: hw-reference/gpio-peripherals.md §Mk3 [C]
```

`[C]` confirmed, `[I]` inferred, `[?]` unconfirmed. Anything `[?]` that reaches code
must also be listed in `docs/HARDWARE-OPEN-ITEMS.md`.

**Do not guess an unknown into a constant.** Unknowns are `Option`, or a `bool` flag
next to the value (`SpiBus::pins_confirmed`), so downstream code has to acknowledge
them. Read the callgate entry at runtime through `catcard_callgate::entry`.

**Bound every wait.** No unbounded `while !ready {}`. A dead peripheral must produce an
error, not a hang.

**`unsafe` needs a `SAFETY:` comment.** `unsafe_op_in_unsafe_fn` is denied throughout.

**Secrets are `Zeroize` + `ZeroizeOnDrop`.**

**Private-key work runs with interrupts masked.** Anything computed from a private key or
seed -- BIP-39 entropy, parsing and seed stretching, BIP-32 derivation, a private key's
public key or fingerprint, `xprv` encoding -- goes inside `keywork::run`, so no USB reply,
task or interrupt handler runs in the middle of it and a host cannot time its progress.
`catcard-wallet` enforces this: those functions take a `&KeyWork`, which firmware can only
get from `keywork::run`. Keep screens and key waits outside the closure, and keep the
operations themselves constant-time -- masking hides the inside, not the total duration.

Long work may be **sliced**, so the screen can move between slices (`bip39::Stretch`, and
the per-level walk in `receive_chain`). The rule is that every boundary is fixed in advance
-- a round count, a derivation level -- and never depends on a key, a seed or an
intermediate value. A host then learns the shape of the computation, which is in the BIP,
and nothing else. A slice that ended "when a byte was zero" would give away the byte.

**Irreversible operations are labelled at every layer** — RDP lockdown, `HIGH_WATER`,
brick — and are never a default.

## The entropy code is the point of the project

`crates/catcard-entropy` exists because the stock firmware's seed RNG is broken (see
`docs/ENTROPY.md`). Its tests are written as statements about specific failure modes.
When changing it:

- Never add an API that takes a narrow integer of "entropy".
- Never let `EntropyPool` hand out general-purpose randomness. UI and protocol
  randomness come from `HmacDrbg`, always.
- Never make `draw` infallible. Refusing is the safety property.
- Public or per-device-constant values are credited **zero** bits.

## Where things are

| | |
|---|---|
| board tables, pin maps, memory maps | `crates/catcard-board/src/spec.rs` |
| image header + digest | `crates/catcard-fwhdr` |
| bootloader ABI | `crates/catcard-callgate` |
| entropy, health tests, DRBG | `crates/catcard-entropy` |
| register drivers | `crates/catcard-hal` |
| the binary, boot path | `crates/catcard-fw/src/boot.rs` |
| linker script generation | `crates/catcard-fw/build.rs` |
| sign / verify / package | `tools/catcard-image` |

## Current state

The normal boot path runs through the splash and entropy checks to login. The firmware
includes the UI, wallet, storage and USB tasks. See `README.md` for the feature list,
`CHANGELOG.md` for release test coverage and `docs/VALIDATION.md` for hardware and
emulator results. `docs/HARDWARE-OPEN-ITEMS.md` tracks the remaining hardware questions.

**Two traps in `catcard-callgate`:**

- The entry address is *published* at `0x0800_0040`, not fixed. Never hardcode it, and
  never add it back to `BoardSpec` — it moves between bootloader versions.
- The gate is **not** an AAPCS call: `r2` is the buffer length, not `arg2`. Calling it
  through an `extern "C"` function pointer compiles and passes garbage. Interrupts must
  be masked across the call or the firewall resets the CPU.
