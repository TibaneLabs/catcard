# Releasing

Pre-releases are published from tags; nothing here is a finished wallet yet. The signing
decisions below are written down early because they are hard to change once users have
keys.

## Tagging a release

Push a tag named `vX.Y.Z` or `vX.Y.Z-alphaN` / `-betaN` / `-rcN`, on a commit CI has
already passed. `.github/workflows/release.yml` then:

1. checks the tag with `tools/release-version.sh`: its `X.Y.Z` must equal the workspace
   version in `Cargo.toml`, and the version it stamps must fit the header's 7 characters;
2. opens a draft GitHub release (a pre-release when the tag has a suffix);
3. builds the twelve release shapes in parallel -- mk3, mk4-mk5 and Q1, each with every
   chain or Bitcoin-only, each with or without the games (the same twelve CI builds) --
   with `--no-default-features`, runs the crutch-string check, signs with the dev key,
   runs `catcard-image verify`, and attaches each `.dfu`;
4. checks all twelve are there, attaches `SHA256SUMS` and publishes the release.

To rebuild an existing tag, run `gh workflow run release.yml -f tag=v7.0.0-alpha1`
with the desired tag. This uses the default branch's workflow and the tagged commit's
code and timestamp. It replaces existing assets of the same name and refreshes the
release notes. Record the original checksums first. Changes to the workflow, build
host or Rust toolchain can change the images.

The tag's suffix is folded to fit the header: `v7.0.0-alpha1` is stamped `7.0.0a1`
(`alpha` -> `a`, `beta` -> `b`, `rc` -> `r`). The firmware reports the same string on
screen and over USB: the build reads it from `CATCARD_VERSION` (`crate::VERSION`), and
refuses to compile if it is longer than 7 characters. `make <board> VERSION=...` sets
both the same way.

The header timestamp is the tagged commit's time (`SOURCE_DATE_EPOCH`). Compare it
with the previous release before tagging.

CI and the release workflow cover the automated build and verification steps below.
The workflow publishes `.dfu` files and `SHA256SUMS`. Hardware checks, a second build
host, project signatures and publication of the raw `.bin` files remain manual.

```sh
git tag -a v7.0.0-alpha1 -m "CatCard 7.0.0-alpha1" && git push origin v7.0.0-alpha1
```

## Reproducible builds

A hardware wallet whose binaries cannot be independently reproduced asks users to trust
the person who ran the compiler. The pieces already in place:

- `rust-toolchain.toml` pins Rust 1.100.0 and the target. CI and the tag workflow
  use the toolchain file in the checked-out commit. Older tags may specify `stable`.
- `Cargo.lock` is committed.
- `SOURCE_DATE_EPOCH` sets the header timestamp. CI checks that two builds on the
  same runner produce byte-identical images.
- `catcard-image` prints the digest it signed, so a rebuild can be checked against a
  published release without access to any key.
- CI compares builds with and without `RUSTFLAGS="-D warnings"`. The firmware
  linker script is supplied by `catcard-fw/build.rs`, so setting `RUSTFLAGS` leaves
  the board's memory layout in place.

### Comparing Linux and macOS

The **Compare Linux and macOS firmware** job rebuilds three multichain
images on macOS arm64. It checks the mk3 without games and the mk4/mk5 and
Q1 with games, including the compressed apps. It prints both SHA-256 hashes
and fails if any byte differs from the Linux x86_64 DFU. Verify the other
release images separately.

Cargo includes the build host in some crate identifiers, even for ARM code.
Those identifiers affect symbol names and the order of code in flash. At
`c4bedc7` the native macOS build was 512 bytes larger than the Linux build.
Changing only the host triple reported to Cargo reproduced the difference.

For shipped builds [the compiler wrapper](../tools/arm_rustc.py) replaces
Cargo's `-C metadata` value on ARM crates using the package name, version,
crate name, type and enabled features. It leaves build scripts, host tools,
dependency paths and output filenames alone. It also maps the checkout,
Cargo home and Rust toolchain paths to `/catcard`, `/cargo` and `/rust`.
This keeps source locations in the bundled apps' panic messages identical
across checkouts and machines. The locked graph must have
unique package names and versions across sources. If changing the wrapper,
bump the `catcard_repro_v2` cache marker in the Makefile and both workflows
or start with fresh Cargo targets.

To compare a checkout to its mk3 CI artifact, use Python 3, rustup and make.
Run the following from the repository root in a clean checkout.

```sh
rustup toolchain install --profile minimal
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
unset CATCARD_VERSION
make mk3 SHIP=1
shasum -a 256 out/catcard-mk3.dfu
cmp out/catcard-mk3.dfu /path/to/catcard-mk3-multichain.dfu
```

`make SHIP=1` sets the wrapper automatically. For the full release matrix
follow the workflow, including the app builds, with these settings before
running Cargo in either workspace.

```sh
export RUSTC_WRAPPER="$PWD/tools/arm_rustc.py"
export RUSTFLAGS="-D warnings --cfg catcard_repro_v2"
```

For historical tags, use the toolchain and build instructions from that tag.
In particular, the macOS mismatch observed on `v7.0.0-alpha3` with Rust 1.98.1
predates this wrapper.

CI builds (not only tags) now take `SOURCE_DATE_EPOCH` from their commit, so each CI
image's header timestamp says when its code was committed.

## Release signing

Two signatures, for two different questions.

**The dev key (`pubkey_num = 0`)** answers "will this device load it?" — and nothing
else. Every CatCard build is signed with it, because it is the only bootloader key slot
available to third parties. It is public, so it proves nothing about origin.

**A CatCard project key** would establish provenance. Keep it out of this repository
and use it out of band to sign the `.bin` and its digest. Current pre-releases
carry only the public developer signature.

When available, verify the project signature on the host. The device only knows
the six keys compiled into its bootloader, and none of them are ours.

## Version and timestamp

The header's `version` field holds 7 ASCII characters plus a NUL. The `timestamp` is
packed BCD `YYMMDDHHMMSS` and **must strictly increase** across releases — the bootloader
uses it for downgrade protection.

Because the year is two digits, the format cannot represent anything outside 2000–2099;
`catcard-image` refuses timestamps outside that range rather than silently wrapping.

## `--high-water`

Sets `install_flags & 0x01`, which makes the install record a new anti-downgrade
high-water mark on the device. **Irreversible.** Every older image, including stock
firmware, stops being accepted from then on.

Do not set it on any build users might install while CatCard is incomplete — it would
strand them on a firmware that is not yet a wallet.

The device names it: the offer screen adds `SETS ANTI-DOWNGRADE MARK` / `irreversible:
no way back`, and a yes is followed by a second question, as *Destroy seed* asks twice.
See [`FLASHING.md`](FLASHING.md#--high-water).

## Checklist

1. Run `make test lint` and check the commit passed CI.
2. Build the twelve variants in `.github/workflows/release.yml` with
   `--no-default-features` and the tagged commit's `SOURCE_DATE_EPOCH`. The
   workflow adds `tss` on mk4/mk5 and Q1, plus `multichain` and `games` as selected.
   The `cargo fw-<board>-ship` aliases build a single board with only its board feature.
3. Check that the USB bench features are absent.
   - `strings -a target/thumbv7em-none-eabihf/release/catcard-fw | grep -niE
     'debug_mem|inject_key|injected|debug memory monitor is enabled|trngcap:'`
     should print nothing, as in CI.
   - On hardware, `Identify` (`tools/usbclient.py hid`) should show none of
     `KEY_INJECTION`, `UNLOCK_PIN` or `DEBUG_MEM`. Pairing and host wallet capabilities
     can appear alongside upgrade support. A bench build advertises the two recovery
     bits only in the recovery loop, so also check the ELF as above.
4. Record the digest of each image.
5. Run `catcard-image verify <image.bin> --board <board>` on each image. Check
   that `install_flags` shows `(HIGH_WATER)` only if [`--high-water`](#--high-water)
   was intended.
6. Reproduce the build on a second machine; digests must match
7. Sign the artefacts with the project key
8. Publish `.bin`, `.dfu`, digests, project signatures, and the `SOURCE_DATE_EPOCH` used
9. Release notes state plainly that the image is dev-signed and shows the warning screen
