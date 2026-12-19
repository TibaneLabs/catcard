# Where our menu sits next to stock's

Measured against `hw-reference/menu-map-mk4-mk5-q1-v5.6.2.md`, which is a clean-room
trace of stock v5.6.2 / v1.5.2Q. The point is not to copy it item for item — we have
fewer features and one deliberate change of shape — but that **someone who knows a
Coldcard should find things where they expect them**, and where they cannot, that it be
on purpose and written down.

Three kinds of entry below: ✅ same place as stock, 🔀 deliberately different, and ❌ a
divergence we have not decided about yet. A fourth, ➖, marks a stock feature left out on
purpose.

## The main menu

Stock's is a list of up to nine items; ours is a 3×2 grid of icons on the Q1 and the same
six names as a list on the mono boards. That is the deliberate change of shape, so the
question for each item is only whether it is *reachable where a stock user would look*.

| Ours | Stock | |
|---|---|---|
| `Sign` → `Scan` (Q1), `From SD`, `By NFC`, `Message`, `Text file`, `Verify` | `Ready To Sign`; `NFC Tools` → `Sign PSBT`; `File Management` → `Sign Text File`, `Verify Sig File` | 🔀 one entry for everything signable, asking where it comes from; stock scatters the four. A PSBT that is a BIP-322 proof of reserves (one 0-sat `OP_RETURN` output, input 0 spending `to_spend`) gets the proof review instead of the spend review, from every source: the message is typed and checked against input 0, the screen says the address, the UTXO count and total and that nothing is spent, every input of ours is signed under `SIGHASH_ALL` only, the signed PSBT is written as usual and -- when every input was ours -- the finalised proof is written as `PROOF.TXT` (`<name>-proof.txt` in a batch), an armoured signed message whose signature is `pof` + the finalised PSBT |
| `Addresses` | `Address Explorer` | 🔀 shorter, to fit a tile. Stock's `Account Number` and `Start Idx` rows are keys on the address screen here (`2` and `4`), because that screen holds the state they change; `Custom Path` is a row on the list, as it is in stock. Sharing the address on screen -- the QR (confirm) and `6` → `Share by NFC` -- asks whether to attach an amount (typed in the display units) and a label, and then emits a BIP-21 `bitcoin:` URI; the bare address stays the default |
| `Notes` (Q1, `cat_secnap`) | `Secure Notes & Passwords` (Q1, `secnap`) | 🔀 shorter, and the tile is always on the Q1 main menu where stock shows the row only once the feature is on: opening it with the feature off tells the opt-in story first (own key `cat_secnap`), and `Disable Feature` turns the feature off without removing the tile. Notes, passwords (with TOTP codes), edit / delete / sort, export to SD or Virtual Disk as `notes.json` or a password-sealed `notes.7z`, import with merge. Per item: `Sign Note Text` goes through the same signer as Sign → `Message` (format, address type and path asked) and writes `<title>-signed.txt`; `Send Password` types the item into the host over Keyboard EMU (Enter offered, asked before a keystroke goes out, refused in one line while the keyboard is off or no host is listening); `Apply as BIP-39 Passphrase` applies it as a typed passphrase is applied -- fingerprint and first address shown, RAM only, no save-to-card offer |
| `Utils` | `Advanced/Tools` | ❌ different word for the same drawer |
| `Settings` | `Settings` | ✅ |
| `Scan QR` (Q1, blank device) | `Scan Any QR Code` (Q1, `has_qr`) | 🔀 a tile only on a blank device; with a wallet, the QR key opens the scanner from any menu |
| `Logout` (mk3/mk4/mk5) | `Secure Logout` (`not has_battery`) | ✅ same gate: a device with a power button does not need a menu entry to stop |
| `Help` (mk3/mk4/mk5); the help strip (Q1) | `Help` (mk4/mk5 only, `not has_qwerty`) | 🔀 a row on the mono boards, on Settings and Utils too; one short screen each, in our words. The Q1 has no Help tile: every screen with help has the strip at its foot instead -- see [Help on the Q1](#help-on-the-q1) |
| — | `Passphrase` (top level, shortcut `p`) | ❌ ours is in Settings; a stock user looks for it on the main menu |
| `Type Passwords` (`cat_kbemu` on) | `Type Passwords` (`emu` **and** `has_secrets`) | ✅ same gate, same place on the mono boards' list (before Settings); on the Q1 it is the last tile (alone on the grid's second page while the Notes tile is on), rather than a row inside Notes -- stock's row is BIP-85 password typing, which is not a Notes feature and exists on boards without Notes. A BIP-85 password child (length and index asked as under Derive → `BIP-85`) is typed into the host and never shown; on the Q1 with Secure Notes on, the notes' password items are offered beside it |
| — | `Seed Vault` | not implemented |
| `Start HSM Mode` (mk4/mk5, while a policy is stored) | `Start HSM Mode` | mk4/mk5 main list, after `Sign`; on the Q1 under Settings → Spending Policy, since its grid has no icon for it (`crate::hsm`) |
| Home menu title `Mstr [XFP]` (mk3/mk4/mk5) | `<XFP>` / `[XFP]` header item (`hmx`) | 🔀 on the mono boards the home menu's title always names the wallet in force and its fingerprint (`Mstr`, `PP`, `B85`, `B85+PP`, `Temp`; the full label in the note under it when not the root); "CatCard" only on a device with no wallet. No header row and no `Home menu XFP` setting. The Q1 names the wallet in its status bar on every screen instead |

On a device with no seed, stock's top menu is `New Seed Words` / `Import Existing` /
`Migrate Coldcard` / … / `Advanced/Tools` / `Settings`. Ours puts `New` and `Import` in
the two tiles whose jobs do not exist yet (Sign and Addresses), which is the same idea in
the grid's shape. `Notes` is dropped there too, as stock drops it: no seed, no notes.

`Import` holds stock's Import Existing: `Words` (12/18/24 asked first, and the last word
offered from the checksum-valid set alone, as stock does), `BitCan` (mk4/mk5/Q1: the same
import with each word entered as its BitCan glyph, docs/BITCAN.md), `Clone`, `TAPSIGNER` (stored,
or used for this session only), `XPRV` (stored as the master, in the stash's own node
shape), `Seed XOR` (joined, then offered for keeping) and `Codex32` (import, recover,
generate or derive shares; a secret is stored or used for the session). Stock's
`Restore Backup` row is `Utils` → `Backup` here, and its blank-device top-level `Codex32`
menu is this row. On mk4/mk5/Q1 bench builds a seventh row, `TSS shares`, puts a split
wallet's words back from `t` of its threshold-signing share files (docs/TSS.md), beside
the other ways of joining shares; stock has no counterpart.

## Settings

On the Q1, the right side of the Settings list shows the current logout timer,
display units, fee cap, SLIP-132 export switch, menu wrapping, LCD brightness
and Secure Notes state. The logout timer covers inactivity in the wallet. Open
**Idle timeout** to see the separate battery power-off timer.

| Ours | Stock | |
|---|---|---|
| `Login` → `Change PIN` | `Login Settings` → `Change Main PIN` | ✅ |
| `Login` → `Nickname` | `Login Settings` → `Set Nickname` | ✅ |
| `Login` → `Test login` | `Login Settings` → `Test Login Now` | ✅ a wrong PIN counts, as in stock; refused with fewer than 4 tries left |
| `Login` → `Scramble keys` | `Login Settings` → `Scramble Keys` (`rngk`) | 🔀 stored as our own `cat_rngk` until stock's value format is known; switched on only after a test login with the row shuffled |
| `Login` → `Login countdown` | `Login Settings` → `Login Countdown` (`lgto`) | 🔀 stored as our own `cat_lgto` (minutes), same 5 min–28 day range; a 10 s sample runs before it is saved |
| `Login` → `Kill key` (release builds) | `Login Settings` → `Kill Key` (`kbtn`) | 🔀 own key `cat_kbtn`; a digit, armed only after a test login shows the PIN lacks it; fast wipe `[I]` |
| `Login` → `MicroSD 2FA` (release builds) | `Login Settings` → `MicroSD 2FA` (`sd2fa`) | 🔀 own key `cat_sd2fa` and card file `catcard.2fa`; a token read back before it is enrolled |
| `Login` → `Trick PINs` (mk4 and later) | `Login Settings` → `Trick PINs` (§TP) | 🔀 stock's tree (below): ‹each trick›, `Add New Trick`, `Add If Wrong`, `Delete All`; per trick `Activate Wallet`, `Change PIN`, `Hide Trick`, `Delete Trick`. The list names a trick by slot, never by PIN. Delta Mode, Countdown & Brick and Add If Wrong are explained and refused (HARDWARE-OPEN-ITEMS) |
| `Spending Policy` → `Single-Signer` → `Edit Policy...`, `Word Check`, `Allow Notes` (Q1), `Related Keys`, `Last Violation`, `Remove Policy`, `Test Drive`, `ACTIVATE` | `Advanced/Tools` → `Spending Policy` → `Single-Signer` → the same (§SP1) | 🔀 a setting rather than a tool, beside Multisig; root wallet only, since the policy lives in the stored wallet's file. Stock's rows in stock's order; the enable story first. Own key `cat_sssp`, one JSON object (§"Spending Policy and hobbled mode" below) |
| `Spending Policy` → `Single-Signer` → `Edit Policy...` → `Max Magnitude`, `Limit Velocity`, `Whitelist Addresses` → `Scan QR` (Q1) / `Import from File` / ‹each address› / `Clear Whitelist` | `SpendingPolicyMenu` (§SP-POL) | 🔀 stock's rows; the magnitude is asked as whole BTC then satoshis. The same screens edit CCC's policy |
| — | `SpendingPolicyMenu` → `Web 2FA`, `↳ Test 2FA`, `↳ Enroll More` | ➖ left out: Web 2FA relies on Coinkite's closed coldcard.com service. A policy stock enrolled in it is kept as it is and never co-signs here |
| `Spending Policy` → `Co-Sign Multisig (CCC)` (no key C yet) | the same, enable flow (§SP2) | ✅ stock's story, then key C: `New 12 words` (the new-seed generator, words shown and quizzed), `Import 12 words`, `Import 24 words`, `From Seed Vault` (when it has entries). Stored under stock's own `ccc` key in stock's exact shape (§"Coldcard Co-Sign (CCC)" below). Root wallet only, as stock's `is_not_tmp` |
| `Spending Policy` → `Co-Sign Multisig (CCC)` → `[XFP] Co-Signing`, `Last Violation`, `Spending Policy`, `Export CCC XPUBs`, ‹each wallet key C is in› `M/N: name`, `Build 2-of-N`, `Load Key C`, `Remove CCC` | `CCCConfigMenu` (§SP2) | ✅ stock's rows in stock's order, behind all of key C's words (three wrong phrases in a session restart the device); a wallet row opens that wallet's own Multisig menu. `Export CCC XPUBs` is Export XPUB's `ccxp-{C_XFP}.json` for key C (account asked; card, Virtual Disk, BBQr / BC-UR on the Q1). `Build 2-of-N` is Create Airgapped with key A and key C added and M fixed at 2 |
| `Spending Policy` → `HSM Mode` → `Default Off` / `Enable` (mk4/mk5/Q1) | `HSM Mode` toggle (`hsm_available`, §ADV) | ✅ stock's `hsmcmd`, under our own `cat_hsmcmd`: whether the ckcc HSM commands are answered. Enabling asks first. Root wallet only |
| `Spending Policy` → `User Management` → ‹each user› → `Delete User` (while HSM Mode is on) | `User Management` (§U) | ✅ stock's rows: `(no users yet)` or `N user(s):`, each user's kind, `Delete User` asked first. Users are made over USB (`ckcc user`) under stock's `usr` key |
| `Spending Policy` → `Start HSM Mode` (Q1, while a policy is stored) | main menu `Start HSM Mode` (§B3) | 🔀 here on the Q1 because its main menu is a grid with no icon for the row; the mk4/mk5 have it on the main list |
| `Login` → `Calculator login` (Q1) | `Login Settings` → `Calculator Login` (`calc`) | 🔀 own key `cat_calc`; on only after a test login through the calculator screen. Stock's PIN convention (below) |

Kill key and MicroSD 2FA erase the seed on their own, so **development builds leave them
out** (the `dev` feature, on by default; `SHIP=1` drops it): no bench unit can lose its seed
to one. `make lint` still type-checks them through the release-shape clippy runs.
| `Passphrase` → `Enter passphrase`, `Restore saved` | *(top level in stock)* → `Edit Phrase`, `Restore Saved` | ❌ drawer as above; also under Derive. Once applied, `Save to card?` seals it to `catcard-passphrases.bin` (our own format: AES-256-GCM under an HMAC of the seed's entropy, so only these words open it); `Restore saved` lists entries by the fingerprint they open, applies one with the same fingerprint-and-address check as typing (and stock's warning when the fingerprint is not the saved one), or deletes it |
| `Multisig` | `Multisig Wallets` (`has_secrets`) | ✅ same drawer, same gate; the rows below follow stock's §MS |
| `Multisig` → ‹wallet› → `View Details`, `Rename`, `Delete`, `Coldcard Export`, `Electrum Wallet`, `Descriptors` → `View Descriptor` / `Export` / `Bitcoin Core` | `make_ms_wallet_menu` | ✅ same rows; the Coldcard (J1) and Electrum (K) exports are offered for BIP-67 wallets only, as stock does; every export goes to the card, the Virtual Disk or (Q1) BBQr, signed at our cosigner path when this device is a member |
| `Multisig` → `Import` | `Import` | 🔀 one row reads a descriptor file **or** a Coldcard setup file (J1) from the card or the Virtual Disk; also reached from Scan QR (Q1) and the NFC tag. Exact duplicates are refused, near-duplicates (same keys in another shape, or the same name) warned and asked |
| `Multisig` → `Export XPUB` | `Export XPUB` | ✅ `ccxp-{xfp}.json` (L), account asked |
| `Multisig` → `Create Airgapped` | `Create Airgapped` | ✅ format, account, then cosigners' `ccxp-*.json` from a file or (Q1) a BBQr scan, our key added last, M asked, the wallet stored and its setup file exported |
| `Multisig` → `Trust policy` | `Trust PSBT?` | 🔀 own key `cat_mstrust`; verify / offer / trust |
| `Multisig` → `Unsorted Multisig?` | `Unsorted Multisig?` | 🔀 own key `cat_msunsorted`; off by default, and a `multi()` wallet is refused at every import path while it is |
| `Multisig` → `Full Address View?` | `Full Address View?` | 🔀 own key `cat_msfulladdr`; off by default, and the Address Explorer then shows a registered wallet's addresses as eight characters at each end |
| — | `Skip Checks?` | not implemented |
| `Idle timeout` | `Idle Timeout` (`idle_to`, `batt_to`, in seconds) | 🔀 own key `cat_idle`, in **minutes** -- a separate key rather than the same name in another unit; same off/1/2/5/15/30/60 range. Honoured by `crate::idle`, which logs out through the same callgate as the power button. On the Q1 it first asks `Log out` or `Power off on battery`: the second is stock's battery timeout -- 30 s / 60 s / 2 / 5 / 10 / 15 / 30 min / 1 h / 4 h / Never, default 10 min -- device-wide in the pre-login settings (`cat_bto`, seconds) so it runs at the PIN prompt too, held off while the scanner is mid-scan or a progress bar moved in the last minute, and powering off through the power button's path. A wallet's old `cat_bidle` is carried over once, at login, when no device value is set |
| `Display units` | `Display Units` (`rz`) | 🔀 own key `cat_units` (`btc`/`mbtc`/`bits`/`sats`) rather than stock's decimal count; the rows show the same amount written four ways. Honoured by `crate::signtx::btc`, the only place that turns satoshis into text |
| `Max network fee` | `Max Network Fee` (`fee_limit`) | 🔀 own key `cat_fee` (percent, or `none`); 10% default, 25%, 50%, or no cap -- which is asked twice and warned, and which no unreadable value can ever become |
| `Hardware On/Off` → `USB mode`, `Virtual Disk`, `Keyboard EMU`, `Security key`, `NFC Sharing` | `Hardware On/Off` (`du` = disable-USB, `vidsk`, `nfc`, keyboard-emu) | 🔀 own keys `cat_usbm` (device-wide, pre-login) / `cat_vdsk` / `cat_kbemu` / `cat_nfc`; the disk one written as *enable* rather than stock's *disable*; **only the switches this firmware really obeys** -- `USB mode` is CatCard (default, our protocol), ckcc (stock's USB identity and protocol, so `ckcc`/HWI/Sparrow work; `docs/USB.md` "USB modes") or Off (a real soft-disconnect); the wallet's old `cat_usb` "0" still reads as Off while no mode is set; the disk gates Utils → USB Drive (which also refuses while the port is off), the keyboard adds a boot-protocol USB keyboard interface beside the wallet's and re-enumerates (off by default; `docs/USB.md`), `Security key` is ours alone (stock has none; own key `cat_fido`, per wallet, off by default): a FIDO2/U2F security key interface beside the wallet's, re-enumerating when switched (`docs/FIDO.md`; its irreversible reset is asked for by the browser, never from a menu). On mk4/mk5/Q1 the row opens a list: `On / Off` (the switch; the note says whether a security-key PIN is set, `cat_fidopin`) `Passkeys` (this wallet's discoverable credentials, one row per site and account; picking one asks "Delete passkey?" on the approval page), `Back up passkeys` (the sealed passkey file to the card or Virtual Disk as `passkeys-<XFP>.cpk`, also written beside every wallet backup) and `Restore passkeys` (a `.cpk` checked against this wallet and merged in; one from another security-key generation asks, with the 7 key, before switching to it). No "remove PIN" row: CTAP removes a PIN only by a reset. The mk3 keeps no passkeys and opens the switch directly, and NFC Sharing gates every tag use (`crate::nfc::enabled`): off, each entry point says so in one line and the tag is neither written nor read. The mk3 lists the three it can honour, `USB mode`, `Keyboard EMU` and `Security key` |
| `SLIP-132 export` | the per-export "(2)" SLIP-132 toggle on Export XPUB / wallet exports | 🔀 one setting, own key `cat_slip132`, off by default like stock's; on, the generic JSON carries `_pub` (ypub/zpub/Ypub/Zpub) beside the classic xpub. Electrum's file is SLIP-132 regardless; descriptors stay classic. SLIP-132 keys are always *read* on import |
| `NFC Push Tx` → `coldcard.com`, `mempool.space`, `Custom URL`, `Disabled` | `NFC Push Tx` → the `PUSHTX_SUPPLIERS`, `Custom URL...`, `Disable` (`ptxurl`) | 🔀 own key `cat_pushtx`; stock's rows and order, with coldcard.com the default and off an explicit choice. The link is the public PushTx format (`catcard_nfc::pushtx`), warned about on the way in as stock does, and offered -- never written unasked -- after a transaction finalises |
| `Menu wrapping` | `Menu Wrapping` (`wa`) | 🔀 own key `cat_wrap`; the cursor comes round at the ends of a list (`catcard_ui::scroll`) |
| `Secure notes` (Q1) | `Advanced/Tools` → `Secure Notes & Passwords` (Q1) | 🔀 under Settings rather than the tools drawer: it is where the feature is switched on (the opt-in story, `cat_secnap`) and switched back on after `Disable Feature`; with it on, the same screen the main-menu `Notes` tile opens |
| `Danger zone` → `Seed tools` → `View words` | `Advanced/Tools` → `Danger Zone` → `Seed Functions` → `View Seed Words` | 🔀 Danger zone under Settings rather than Advanced/Tools; also shows an XPRV or WIF key, which have no words |
| `Danger zone` → `Seed tools` → `Destroy seed` | `… Seed Functions` → `Destroy Seed` | ✅ |
| `Danger zone` → `Seed tools` → `Lock down seed` | `… Seed Functions` → `Lock Down Seed` (`is_tmp`) | ✅ same gate; a words key or an XPRV, stored in the stash's own node shape -- not a WIF key |
| `Danger zone` → `B85 Idx Values` | `Danger Zone` → `B85 Idx Values` | ✅ own key `cat_b85idx`; the BIP-85 index is capped at 9999 until this lifts it to 2^31-1, after a warning |
| Derive → `XOR split`, `XOR join` | `… Seed Functions` → `Seed XOR` | 🔀 with the other ways to reach a wallet; `XOR join` is also `Import` → `Seed XOR` on a blank device |
| Derive → `Codex32` → `Split this wallet`, `Recover`, `Import`, `Generate`, `Derive shares` | `… Seed Functions` → `Shamir Split`; `Temporary Seed` → `Codex32` (v5.6.3 / 1.5.3Q) | 🔀 beside Seed XOR, as `XOR split` is; what comes out is a temporary seed; Split, Generate and Derive shares are dropped under a spending policy, as stock drops them; also `Import` → `Codex32` on a blank device |
| Derive → `TSS wallets` (mk4/mk5/Q1, bench builds) → ‹each kept share› (`Details`, `Rebuild setup`, `Descriptor to file`, `Copy share to file`, `Restore the whole key` for a created-together wallet, `Delete this share`), `Create together`, `Import a share`, `Split this wallet`, `Restore from shares`, `What is this?` | — | 🔀 CatCard only (docs/TSS.md). Under Derive, beside `Codex32`: the other way a key is held in shares, and where an owner looks for the ways to reach or make a wallet. Each share's key core is kept in the settings of the wallet in force, and its pairwise setup in a cache on the SD card or the Virtual Disk sealed under the stored wallet's secret, so a blank device has no drawer, only Import → `TSS shares`. Every file flow offers the SD card or the Virtual Disk |
| Derive → `Import key` → `Words`, `XPRV`, `WIF key`, `TAPSIGNER`, `BitCan` (mk4/mk5/Q1) | `Temporary Seed` → `Import Words`, `Import XPRV`, `Tapsigner Backup` | ✅ in force for the session, nothing stored; `Lock down seed` keeps one |
| Derive → `New words` | `Temporary Seed` → `Generate Words` → `12 Words` / `24 Words` | ✅ the same generator as `New`, same entropy sources and optional dice/coin/mash, into the session rather than the slot |
| `Danger zone` → `Seed tools` → `SeedQR` | `… Seed Functions` → `Export SeedQR` | ✅ Q1 only; both shapes, Standard and Compact, and the scanner reads either back |
| `Danger zone` → `Sighash checks` | `Danger Zone` → `Sighash Checks` (Block / Warn) | ✅ own key `cat_sighash`, default Block; Warn is asked twice. Under Warn a non-ALL sighash on our input is named (input and type) on a warning before the review, a consolidation under one is still refused, and the signature is made over the digest the type defines |
| `Danger zone` → `Set High-Water` | `… Danger Zone` → `Set High-Water` | ✅ **irreversible**: gate 21/2 records this build's timestamp as the floor; shown, asked three times, refused when the mark is already at or above this build |
| `Danger zone` → `Bless Firmware` | `… Danger Zone` → `Bless Firmware` | ✅ gate 18/5 on the logged-in struct: commits this image's checksum and turns the genuine light green, then reads the light back (gate 4/0) and says whether it is now green |
| `Danger zone` → `DFU Upgrade` | `FactoryMenu` → `DFU Upgrade` | ✅ reads the lock flag (gate 19/2, `buf_io[0]`): locked (`2`) answers "unavailable on a locked device"; only a positive *not locked* (`0xFF`) offers the ROM loader, after a description and a second question. A failed read, any other byte, or the mk3 (no such read) refuses, and `enter_dfu` is not called |
| `Danger zone` → `Settings Space` | `… Danger Zone` → `Settings Space` | ✅ slots in use and bytes in files, against the region |
| `Wipe HSM Policy` | `Wipe HSM Policy` | always listed (stock: only while a policy is stored); says so when there is none |
| — | `Debug Functions`, `I Am Developer.`, `Seed Vault` toggle, caches, `AE Start Index`, `MCU Key Slots`, `Wipe LFS`, `Nuke Device` | not implemented, or elsewhere |
| `About` → page 3 | `Advanced/Tools` → `View Identity` | 🔀 different name and drawer; the third About page is the identity: firmware and build time, hardware, bootloader version string, SE presence, bag number (read only), master fingerprint, the genuine light as the secure element reports it ("green" / "red", gate 4/0), the chip lock ("locked" / "not locked", gate 19/2, mk4 on), and the anti-downgrade mark as a date ("oldest firmware allowed"). The serial the gate exposes is the STM32 UID on page 2 |
| `Debug` | `Advanced/Tools` → `Danger Zone` / `I Am Developer.` | 🔀 asked for here deliberately. Eleven rows since 2026-11-13: `Boot report`, `TRNG startup test`, `Selftest`, `PRNG status`, `microSD`, `Logs`, `Save log to SD`, `Warm Reset`, `Factory Reset`, `Settings store`, `Settings to SD`. The bring-up screens (TRNG words, bootloader replies, NFC / keyboard / QR / sweep tests, USB, clocks, RTC, kernel, scroll test, colours, keypad, PSRAM, SPI-NOR, the nickname preview, dump / restore state) were removed to make room |
| `Debug` → `Warm Reset` | `I Am Developer.` → `Warm Reset`; `Danger Zone` → `Debug Functions` → `Warm Reset` | ✅ same drawer; ours asks first and says the PIN is asked for again |
| `Debug` → `Factory Reset` | — | 🔀 CatCard only; stock has no factory reset. Asked twice, then: keep this firmware or pick a `.dfu` to install; the current PIN; the PIN cleared to blank; the image read in and checked; the settings store overwritten with DRBG output and formatted empty (LittleFS v2.0 with a `/settings` directory, or every mk3 settings sector erased); then the install, which reboots, or a power-off (Q1) or logout. Irreversible from the PIN on. On mk4/mk5/Q1 the install after the PIN is cleared is unproven (`HARDWARE-OPEN-ITEMS.md`); when the bootloader refuses it the reset still completes without it |
| `Debug` → `TRNG startup test` | — | 🔀 CatCard only; the SP 800-90B start-up health test over 1,024 bytes from every random source, with a verdict per source, whether the entropy policy would be met with it enforced, and how long the reads took. A throwaway pool; nothing is drawn or stored. It is how the test is proven before it moves onto the boot path (`docs/ENTROPY.md`) |
| — | `Buried Settings` → the rest | not implemented; `Menu wrapping` is above |
| *(Hardware On/Off → `Keyboard EMU`)* | `Keyboard EMU` (top-level Settings row; adds `Type Passwords`) | 🔀 under Hardware On/Off with the other USB switches; used by the main menu's `Type Passwords`, Notes → `Send Password` and the BIP-85 password child's "type into host" (Confirm on its screen), all through one screen that offers Enter and asks before typing |

Every preference above is kept in the **wallet in force's own** settings file, under our
own `cat_*` key rather than stock's -- the reference names stock's keys but not the shape
of their values, and a value written in a shape stock misread could log a stock device out
every minute or leave it with no fee cap. Each is read once at login (`crate::prefs`) and
any unreadable or out-of-range value reads as the safe default. On the mk3 the same file
lives in the SPI-NOR's thirty-two slots (`catcard_settings::norslots`), so the rows are
there too; what the mk3 lacks is what its hardware lacks -- `Virtual Disk` and `NFC
Sharing` under Hardware On/Off, `NFC Push Tx`, `Kill key` / `MicroSD 2FA` (the fast wipe,
callgate 23, is mk4+), `Chains` only in a multichain build, and `Debug → Settings to SD`.

### PSBT fees and review pages

For a payment, **Max network fee** compares the fee with the amount sent after
subtracting change. For a consolidation that sends nothing outside the wallet,
it uses the total input value. A 1,000 sat fee on 100,000 sat of inputs returned
as 99,000 sat of change is 1%.

The review shows whole percentages rounded down. The warning and cap use the
exact ratio. A fee just over 5% shows `5% HIGH` on Q1 and `(5%) HIGH` on the
mono boards. A fee just over 10% exceeds the default cap. **No cap** keeps the warning. If a foreign input cannot be priced,
the screen says `Fee UNKNOWN` and the percentage cap cannot be checked.

The Q1 first shows **Sending**, **Change** and **Fee** with the values on the
right. Output numbers start at one and continue across pages. Warnings are
orange and always explained in text.

Confirm scrolls to the bottom of a page, then advances to the next page.
Only the last page offers **sign**. Cancel on any page declines the entire request.

## Utils (stock: Advanced/Tools)

| Ours | Stock | |
|---|---|---|
| `Export wallet` | `Export Wallet` | 🔀 Generic JSON and the six vendors that read it, plus Descriptor, Key Expression, Export XPUB, Dump Summary, Address CSV (stock writes that one from the explorer; it is here too because it is an export). Still to write: Bitcoin Core (B), Electrum + Blue Wallet (C), Wasabi (D), Unchained (E), and the account-numbered descriptor variants — Bull Bitcoin, Zeus, Samourai pre/post-mix (F) |
| *(Derive → `BIP-85`)* | `Derive Seeds (BIP-85)` | 🔀 under Derive, not here: the same list -- words, XPRV, WIF, a password of a chosen length, 32 or 64 bytes hex -- and the words, XPRV and WIF children can be put in force from it; a password child can be typed into the host (stock's "(6) = type over USB") while Keyboard EMU is on |
| `Browse files`, `Format` | `File Management` → `List Files`, `Format SD Card`, `Format RAM Disk` | ❌ stock nests these; ours are flat. `Format` is one row for every medium: it asks which -- the SD card (slot A or B on the Q1) or the Virtual Disk where the board has one -- and a board with a single slot and no Virtual Disk (mk3) goes straight to the card. Selecting a file in the listing offers `Delete file` — asked first, and irreversible; the file picker used mid-signing does not offer it |
| `Browse files` → a file → `Share by NFC`, `Share as BBQr` | `File Management` → `NFC File Share`, `BBQr File Share`, `QR File Share` | 🔀 reached from the file rather than from a drawer that then asks for one; the card or the Virtual Disk, bounded by the tag (8 kB, "too large" otherwise); BBQr on the Q1 types the file (`P` for a PSBT, `U` for text, `B` for anything else). No plain `QR File Share`: BBQr is the one animated format here |
| `SD card` → the card's details (maker, product, serial, date, size, format), `Card password`, `Encryption` | — | 🔀 CatCard only, no stock counterpart: one row for the card in the slot. `Card password` is the card's own hardware lock (CMD42): set, change, remove, unlock, force-erase. `Encryption` encrypts the whole card to this device (AES-128-XTS): encrypt, unlock for the session, remove. Every password can be typed or made from the passphrase in force and the card's own CID, so each card gets its own and nothing but the passphrase needs remembering |
| `NFC Tools` → `Sign PSBT`, `Show Address`, `Sign Message`, `Verify Sig File`, `File Share`, `Import Multisig`, `Push Transaction`, `Import Words` | `NFC Tools` → the same, plus `Verify Address`; `Temporary Seed` → `Import Words` → `Import via NFC` | 🔀 stock's drawer, less `Verify Address` (the explorer verifies and shares from the address it shows) and with the words import in it rather than under Temporary Seed. Sign Message puts the armoured signature back on the tag; a signed PSBT that is not yet final comes back on the tag too; Import Multisig hands what arrived straight to the importer, recognised by the one detector the scanner and the card use; every row refuses in one line while NFC Sharing is off |
| *(Sign → Message, Text file, Verify; Addresses → Verify an address)* | `File Management` → `Sign Text File`, `Verify Sig File`; `NFC Tools` → `Verify Address` | 🔀 message signing and checking under the one Sign; verify an address sits with the addresses it checks, rather than in a tag drawer — the tag is reached from whichever screen has something to put on it. A scanned or received `bitcoin:` URI carrying stock's `wallet=NAME` narrows the ownership search to the registered multisig wallet with exactly that name ("no wallet named …" / "more than one wallet named …" otherwise), as stock does; nothing written here carries `wallet=`. `Message` and `Text file` ask the address type -- the four single-key types, or a registered multisig wallet (mk4/mk5/Q1), which signs a cosigner's share -- then the format from those the type allows (legacy / BIP-322 simple / BIP-322 full; nested segwit has legacy and full, taproot simple and full) and the path (default: the first address of the matching account on the network in force, or a custom one), and the confirmation screen names the format chosen; `Text file` reads the three-line request form (message, path, address format) Sparrow and stock's docs use, and writes `<name>-signed.txt` beside it; on the Q1 a scanned text offers `Sign as message` and the result can be shown as BBQr. `Verify` reads a signed `.txt` or an export's `.sig` sidecar, hashing each file the sidecar names and reporting OK / CHANGED / missing per file before the signature verdict; it reads legacy, BIP-322 simple, full and proof-of-reserves signatures (a proof's verdict says how many UTXOs and their total; a multisig cosigner's share reports "cosigner 1 of M" rather than a verdict) |
| `USB Drive` | `Settings` → `Hardware On/Off` → `Virtual Disk` | ❌ different drawer -- but the switch is stock's: with `Virtual Disk` off (or `USB mode` Off), this refuses to start |
| `Analyze RNG`, `Games` | — | 🔀 ours alone; `View TRNG Words` is a Debug entry now |
| `Delete PSBTs` | `Settings` → `Delete PSBTs` (toggle) and `File Management` | 🔀 an action, not a toggle: lists the `*.psbt`, `*.txn`, `SIGNED.PSB`, `FINAL.TXN` files in the root of the chosen storage, asks, overwrites each with zeros to its length, then unlinks it |
| `Upgrade Firmware` | `Upgrade Firmware` → `From MicroSD`, `From VirtDisk` | ✅ stock's own name, in stock's drawer; asks SD card or Virtual Disk, then browses for the `.dfu`. The offer screen (here and for a USB upload) asks the bootloader (gate 21/1) whether the image is older than this device allows, and warns "WILL BE REFUSED" when it is. No `Show Version` under it: About has that |
| `Help` (mk3/mk4/mk5) | — | 🔀 what the drawer holds, in one screen; on the Q1 the help strip opens the same |
| `Backup` → `Save backup`, `Verify backup`, `Restore backup`, `Clone Coldcard` | `Backup` → `Backup System`, `Verify Backup`, `Restore Backup`, `Clone Coldcard` | ✅ same drawer, same four rows. Save offers stock's three protections — twelve words (the default), a typed passphrase, or cleartext (asked twice, never the default) — and writes `backup-<XFP>.7z` to the card or the Virtual Disk. Verify decrypts, parses and compares the fingerprint against the wallet in force without changing anything; ours goes further than stock's CRC-only check. Restore and Verify read from either storage and detect a cleartext file rather than asking for a password. A backup can also be loaded for the session only, from Derive → `Import key` → `Coldcard backup` (stock's Temporary Seed → Coldcard Backup) |
| `Backup` → `Key Teleport` → `Receive`, `Send`, `Multisig PSBT` (Q1) | `Key Teleport (start)` on the main menu and `Advanced/Tools`; `File Management` → `Teleport Multisig PSBT` | 🔀 one list row beside `Clone Coldcard`, the other device-to-device move, rather than a main-menu tile: the Q1's main and Utils menus are icon grids and a row without art turns a grid into a list, so a tile waits for an icon. `Multisig PSBT` is in the same list rather than under File Management (whose PSBT rows here are the Sign grid's). Stock's wire format byte for byte (`R`/`S`/`E` BBQr, `keyteleport.com` NFC link), so it interoperates with a stock Q1; stock's warnings before anything is sent. A teleport code caught by `Scan QR` or tapped in by NFC goes straight to the receive. See `docs/KEY-TELEPORT.md` |
| `WIF Store` → per key: `Reveal WIF`, `Sign MSG`, `Descriptors`, `Delete key`; `Generate new key`, `Import from SD`, `Export All`, `Clear All` | `WIF Store` → per key: `Detail`, `Descriptors`, `Addresses`, `Sign MSG`, `Delete`; `Import WIF`, `Export All`, `Clear All` | ✅ same drawer and rows; the addresses are on the key's own screen rather than a row under it, and `Generate new key` is ours. `Sign MSG` signs legacy as the chosen address type; `Descriptors` are `wpkh` / `sh(wpkh)` / `pkh` over the public key with BIP-380 checksums; `Export All` writes the keys in plain text behind two warnings; `Clear All` asks twice and cannot be undone |
| *(Derive → `Import key`, `New words`)* | `Temporary Seed` | 🔀 under Derive, with the other ways to change the key in force |
| — | `Paper Wallets`, `Danger Zone` | not implemented, or elsewhere |
| *(Settings → `Spending Policy`)* | `Spending Policy` | 🔀 a setting here, not a tool; see the Settings table |

`Upgrade Firmware` has no icon, so on the Q1 it is the one cell that shows its name
alone — and, as the seventh entry, it is alone on the grid's second page.

### Recovering an interrupted wallet export

For a signed export to SD or the Virtual Disk, CatCard prepares both files in memory.
It writes and flushes the `.sig` before creating the file it names. If either name is
taken, CatCard tries a numbered pair such as `wallet-2.json` and `wallet-2.sig`.

On a write error CatCard tries to remove the files it just created. If cleanup fails,
the screen says `check partial files`. A card removed mid-write or a power loss can
leave a lone signature, an incomplete file or filesystem damage. FAT and exFAT cannot
commit this pair atomically. The Virtual Disk loses everything on power-off.

Keep the pair together under the original names. Choose `Sign` → `Verify`, select
the storage and open `Export sidecar .sig`. Use the export only if the result is
`All good`, the expected file is listed as `OK` and you recognise the signing address.
If either file is missing or a check fails, export again to working storage. Remove
only copies you know are incomplete, using `Utils` → `Browse files`. Some exports
are unsigned by design. Repeat an interrupted unsigned export before using it.

## Preview the Mk and Q1 screens

Run `cargo screens --locked` and open `out/screens/index.html`. The default
is Q1. For the 128×64 OLED, use `cargo screens --locked -- out/mk4 --board mk4`
and open `out/mk4/index.html`. Use the selector or arrow keys to switch
examples. Choose `mk3` or `mk5` for the other boards.

Use `--list` to see scene names. Repeat `--filter` to select matching
names. For example, `cargo screens --locked -- --filter review --scale 2`
renders the Q1 review at twice its native size. The default scale is 1.

The previews use the firmware's drawing functions and RGB565 palettes with fixed sample data.
The example addresses have invalid checksums. The tool runs entirely on the
host and does not read any wallet or device data.

Run `cargo test --locked -p catcard-screens` to render every preview twice
and decode each PNG back to panel pixels. This checks image generation. Check
display timing, key handling and camera readability on a Q1.

## Help on the Q1

The mono boards keep stock's shape: a `Help` row on the main menu (blank or not), Settings
(blank or not) and Utils. The Q1 has none of those rows. Help there is a **strip** along
the foot of the screen -- `? Help` in the small face (7×14), dim, centred, one line of 16
rows under the grid or list, which lays itself out in the 208 rows above it. It is not a
row: the arrows, digits and ENTER do what they did before, and the cursor never lands on
it. On the icon grid it holds still while the pages slide, with the page dots.

| Key | With the focus on the menu | With the focus on the strip |
|---|---|---|
| `TAB` | focus to the strip (drawn inverted) | focus back to the menu, where it was |
| `?` (SHIFT or SYMBOL + `/`) | opens the help | opens the help |
| ENTER | the row under the cursor, as ever | opens the help |
| CANCEL, an arrow | as ever | focus back to the menu; nothing else happens |

The help is the same scrolling document the mono boards' rows open, and leaving it
returns to the same screen with the cursor where it was. **Every menu has one**:
`menu::menu_of` pairs each menu with its help, so a menu cannot be added without it. The
full-screen features that are menus of their own -- Key Teleport, SD card, Spending
Policy (with the HSM rows under it), Trick PINs, Key vault, WIF Store, Notes, Multisig --
arm theirs while they run, and every list inside them carries the strip; there the help
opens in the list's place and ENTER or CANCEL puts the list back. A transaction under
review never has the strip, whichever feature it was reached from.

## Going back

Back (`x`, CANCEL, or the left arrow outside a grid) always returns to the screen the
current one was **opened from**, with the row that opened it still selected and scrolled
into view -- whichever way it was reached. Notes opened from the main menu's tile goes
back to the main menu on the Notes tile; opened from Settings, back to Settings on
`Secure notes`. Settings → Login → Trick PINs, then back twice, lands on Settings with
`Login` selected. A feature that runs to completion (a signing flow, an export, a
setting's picker) hands back to the menu that opened it in the same way. Back on the main
menu does nothing.

The run loop keeps the way back as a small stack (`menu::Nav`, `catcard_ui::nav`): one
level per menu opened, three bytes each (the screen, the selected row), eight levels deep,
the oldest dropped first past that. A remembered row is clamped to the menu as it is when
shown again, since a setting can hide a row meanwhile. Two exceptions:

- **A wallet made or destroyed** (New, Import, a restore, a join kept, Destroy seed)
  lands on the main menu at the top with nothing behind it: every menu on the way back
  belonged to the device as it was.
- **About's pages** turn in place: the splash and the chip page replace each other rather
  than stacking, and Cancel on the chip page steps back a page. Leaving the last page
  (identity) leaves About.

A computer's request, an upgrade offer, a pairing prompt or HSM mode takes the screen
without moving the way back; HSM mode, when it ends, lands on the main menu.

## What to do about the ❌ rows

`Scan QR` works: the module is configured once at boot and slept, and the LAMP key
lights its illumination while held, as stock does when idle. The wire protocol is in
`catcard-qr`, tested against the reference's own worked example.

They are not all worth fixing. The tile labels are short because a 107-pixel cell holds
ten characters of the face they are drawn in, and `Advanced/Tools` is eighteen. But
`Passphrase`, `Destroy seed` and `Upgrade Firmware` are the three where a stock user
would genuinely hunt, and the last two matter most: one destroys a wallet and the other
replaces the firmware.

`Upgrade Firmware` is done: it was `Debug` → `Install from SD`, which is a drawer a
stock user has no reason to open, and it is now `Utils` → `Upgrade Firmware` under
stock's own name. It is the widest tile label on the Q1, which is the cost of using
stock's wording and worth paying for the one entry that replaces the firmware.

## Questions a computer asks (over USB)

Not menu rows: screens that take over whatever is showing, the way a USB upgrade offer
does, when a computer asks inside the encrypted channel (`docs/USB.md` §"Host-wallet
commands"). They appear once the device is unlocked, from the main menu's loop; Cancel
at any step answers the computer "declined". Stock has no equivalent -- its USB protocol
is not implemented here and was not studied.

| Screen | What it asks | |
|---|---|---|
| `Computer asks` → `for this wallet's addresses. Share?` | yes / no, then the **account** (the Address Explorer's field; empty is 0), then on a multichain build **`Chains`**: this wallet's chains in Settings → Chains order, each with its logo and an on/off box, all on to begin with; OK flips a row where it stands (the same toggle list Settings → Chains draws), and `Share these` under the list goes on; then `Share these?` with the account and the number of chains | 🔀 never asks for address types: every script type a UTXO chain supports goes, each with its account xpub; an account chain sends its one address and key. What was shared is remembered for that USB session only |
| `Computer asks` → `you to sign a <chain> transaction` | yes / no, then **the ordinary review** for the chain -- the same screens as Sign from SD, QR or NFC (Bitcoin's with Spending Policy, fee cap, sighash policy and the proof-of-reserves review; EVM's with the signing address added; Solana's) | 🔀 only the keys the computer listed, each under an account or at a path shared this session, can sign; an input of ours it did not list stays unsigned and the review says so. After signing, no destination question: `Sent back` `to the computer` |
| `Computer asks` → `for the <chain> address at` and the path | read to the end, then OK, then **`Share address`**: a box `Allow during session` (off) and `Share it`, the cursor on `Share it` | 🔀 one address and its public key, no extended key. With the box ticked, that USB session's later requests for an address by path are answered with no screen at all; nothing else is allowed by it, and it ends with the session. A computer may also ask for the address to be shown (`Address` → `Same as the computer shows?`), which is always a screen |
| `Computer asks` → `you to sign a <chain> message` | yes / no, then the message's own review -- the text, `will be signed by`, the address, the path, and how. Bitcoin: Sign → Message's confirmation, in the format the computer named (legacy, BIP-322 simple or full). Ethereum: `personal_sign`, or typed data (EIP-712) as pages of `name` / value with the signer on the last. Tron: `signMessageV2`. Solana: an off-chain message, with the application's name under the address for the older envelope | 🔀 only a key shared this session signs; text the screen cannot show whole or faithfully is refused before it is asked. `Sent back` `to the computer` |

## Spending Policy and hobbled mode

Stock's single-signer Spending Policy (SSSP) is a per-transaction **magnitude** cap, a
**velocity** limit in blocks, an address **whitelist** and optionally web-2FA; once
`ACTIVATE`d the device is **hobbled** -- signing and addresses only -- and an SE2 trick
PIN is the way back (firmware-features.md §8; help-and-warning-screens.md §12). Ours is
the same feature over our own storage, with these points decided where the reference is
silent, each marked `[I]` in the code:

- **Storage.** One JSON object under our own `cat_sssp` key in the *stored* wallet's
  settings file: `mag` (satoshis, 0 = no cap), `vel` (blocks, 0 = off), `last` (the height
  of the last allowed spend), `words`, `notes`, `okeys`, `active`, `addrs` (at most 25, the
  bound stock gives its whitelist), `viol` (the last refusal). A value under the key that
  will not read is **damaged**, never "off": the device is hobbled and signs nothing until
  the unlock PIN takes it out. The engine and every bound are host-tested in
  `catcard-settings::policy`.
- **Enforcement at signing** (`policy::enforce`, before the review). Magnitude compares
  what leaves the wallet, change excluded (the review's `Sending` figure). Whitelist means
  every non-change output with value pays a listed address (bech32 compared case-blind; an
  `OP_RETURN` with no value is not a payment). Velocity is measured by the transaction's
  own `nLockTime` when it names a **block height** -- the anti-fee-sniping convention every
  wallet follows, and the number stock's "block-height velocity" has to be measured by on
  a device with no chain; a PSBT with no height lock, or a time lock, is refused under a
  velocity limit rather than measured against a guess. The height of an allowed spend is
  recorded **before** the signature is made, so a transaction that then fails to sign has
  still used its window. A refusal names the rule, is shown, and is recorded as
  `Last Violation`.
- **Hobbled mode** is a filter over the ordinary menus (`policy::hobbled_row`, host-tested
  over the labels), not a second tree. Main: `Sign`, `Addresses`, `Scan QR`, `Utils`,
  `Settings`, `Help`, `Logout`; `Notes` under Allow Notes; `Derive` and `Type Passwords`
  under Related Keys. Utils: the file, export, card and NFC rows, `Upgrade Firmware` and
  `Help`; `WIF Store` under Related Keys; no `Backup`, and `SD card` without its `Encryption` row. Settings: `About`
  and `Help`, and `Passphrase` under Related Keys (`Help` is a row only on the mono boards;
  the Q1's help strip writes nothing and stays) -- stock's hobbled menu has no Settings
  drawer at all; ours keeps the two rows that write nothing. Derive (Related Keys):
  `Passphrase`, `Import key`, `New words`, `Key vault`, `Back to root`; no BIP-85, no XOR.
  Under the menus, `settings::save_wallet` **refuses every wallet-settings key** while
  hobbled except the policy's own object and a file's identity keys, so a row the filter
  missed (Notes' edit screens, the WIF store's inner rows) still cannot change anything.
- **The way back is stock's: a "policy unlock" trick PIN** (`TC_FW_DEFINED`, argument
  `TCA_SP_UNLOCK`; trick-pin-slot-format.md §1.4). `ACTIVATE` asks for one -- through the
  same add flow as `Trick PINs` → `Add New Trick`, saved in the secure element before the
  policy is written -- unless one is already listed. Typed at the PIN prompt (pad or
  calculator), the login reports it, the device says nothing and asks for the PIN again;
  the main PIN then boots un-hobbled with the policy suspended (`Settings → Spending
  Policy` offers `Remove Policy`). `Remove Policy` deletes the listed unlock PINs with the
  policy, as stock forgets its bypass PIN. `Policy Unlock & Wipe` is offered under
  `Trick PINs`. Activation **without** an unlock PIN is allowed after stock's warning and
  a second confirmation: no way back but destroying the seed. A policy with no rule set
  cannot be activated. mk4 and later only, as the policy is.
- **Test Drive** hobbles the session with `EXIT TEST DRIVE` last on the main menu; the
  policy is enforced but records neither a violation nor a spend height, and nothing is
  written as active.
- **Word Check**, when on, asks the first and last seed words before the policy is
  changed, a toggle flipped, or the policy removed; the words are compared inside
  `keywork::run`, both of them whatever the first says. It cannot be turned on for a wallet
  with no words.
- **Web 2FA** is left out on purpose: it relies on Coinkite's closed coldcard.com
  service. There is no row for it.

## Coldcard Co-Sign (CCC)

Stock's CCC puts a second seed, **key C**, on the device as one key of a 2-of-N multisig:
key A is the device's seed, key B a backup elsewhere. Key C signs only a transaction that
meets its spending policy -- the same engine as the single-signer one, magnitude, velocity
and whitelist -- so within the policy the device spends alone (A + C) and outside it A
needs B (ccc-key-storage.md; help-and-warning-screens.md §12).

- **Storage is stock's.** Unlike `cat_sssp`, CCC is kept under stock's own `ccc` key in
  the root wallet's settings, because the reference gives the value exactly:
  `{"secret": <uppercase hex of key C's words-type stash, trailing zeros stripped>,
  "c_xfp": <fingerprint, little-endian number>, "c_xpub": <master xpub>, "pol": {"mag",
  "vel", "block_h", "web2fa", "addrs"}}`. `mag` below 1000 is bitcoin, from 1000 up
  satoshis, as stock reads it; ours writes satoshis, or a decimal of bitcoin below 1000
  sat. A device moved between stock and CatCard keeps its co-signer. A value that will
  not read is damaged: nothing is co-signed and `Remove CCC` is offered. The last refusal
  is our own `cat_ccc_viol` (stock's `lfr` shape is not in the reference).
- **Key C's words are the lock.** Opening the configuration asks for all of them; the
  phrase is re-encoded and compared with the stored key byte for byte (not the first and
  last words -- that is the single-signer Word Check). Three wrong phrases in one session
  restart the device. Key C in the Seed Vault skips the words, with stock's warning to
  delete it there, and again on the way out.
- **Co-signing** runs after the review is accepted, on every signing path. It engages
  when the root wallet is in force and a registered multisig wallet the inputs spend from
  has key C as a cosigner. A review warning (an odd sighash, a fee over the warning
  level) or a Web 2FA rule refuses; then the whitelist, magnitude and velocity as for the
  single-signer policy. Passing records the lock-time height as `block_h` (only ever
  upward) before key C signs each of our inputs beside key A. Failing says why, records
  it, and offers to sign without the co-signature.
- **Load Key C** makes key C the session's temporary seed ("Key C from CCC"): one way,
  since CCC's screens need the root wallet. **Remove CCC** forgets key C and its policy
  (the value becomes `null`, which stock reads as off); if key C is in registered wallets,
  a second step, `4`, deletes them too.

## Calculator login (Q1)

With `Settings → Login → Calculator login` on, the screen before the PIN is a working
integer calculator (`+ - * /`, parentheses, `_` as a digit separator, ENTER evaluates,
DELETE erases). The PIN goes in by stock's convention (input.md §"Q1 Calculator Login"),
each line classified in this order:

1. **the whole PIN** on one line -- prefix, then `-`, `_` or a space, then suffix
   (`12-3456`, `1234_5678`, `12 34`) -- logs in. A wrong one shows as the line's value
   (`12-34` shows `= -22`, `12_34` shows `= 1234`) followed by `# N tries remain`, so it
   reads as an ordinary sum;
2. **the prefix** and a dangling `-` or `_` (`12-`) shows the two anti-phishing words as
   the answer, for the owner to check before typing the whole PIN;
3. anything else is a sum.

Each part is held to the PIN's 2 to 6 digits, so a line with a longer part is only ever a
sum. As in stock, a subtraction of two small numbers *is* a PIN attempt on this screen.
The setting goes on only after a successful test login through the calculator, like
Scramble keys. The kill key (release builds) is honoured for the suffix of a whole-PIN
line, the one place the screen knows a digit is a PIN digit.

## Trick PINs (mk4 and later)

`Settings → Login → Trick PINs`, stock's tree (menu-map §TP, help-and-warning §11). A trick
PIN is typed at the ordinary prompt; its effect happens inside the bootloader before the
login answers, and the login then looks like the real one. Fourteen slots in the second
secure element, reached through gate 22; a duress wallet takes the next one or two slots
for its secret. The mk3 has no second secure element and no row.

- **The list** is kept as `slot:flags:arg` under our own `cat_tp` in the stored wallet's
  encrypted file -- **never a PIN**, where stock's list holds them -- so each row is
  `#slot Behaviour`, with `!` on the ones that erase or brick. A duress session (a
  different wallet, a different file) sees an empty list. Opening the list calls no gate:
  from a trick session every gate 22 call makes the bootloader erase the real seed.
- **Add New Trick**: `Brick Self`; `Wipe Seed` → `Wipe & Reboot`, `Silent Wipe` (answers as
  a wrong PIN), `Wipe -> Wallet` (then a duress wallet), `Wipe & Stop` (logs in to an empty
  device); `Duress Wallet` → `BIP-85 Wallet #1`-`#3` (12 or 24 words, as the seed is;
  `tc_arg` 2001-2003 / 1001-1003) or `XPRV Wallet` (BIP-85 XPRV child 1001 -- **ours**, not
  stock's legacy XPRV derivation, which the reference does not give); `Login Countdown` →
  `Just Countdown` or `Wipe, Countdown`, 5 minutes to 28 days, then the PIN is asked again;
  `Look Blank`; `Just Reboot`; `Policy Unlock`, `Policy Unlock & Wipe`. Each is explained on
  one screen before it is armed. **Every one that erases or bricks says IRREVERSIBLE and is
  asked twice**, and the summary before saving says it a third time. The PIN is typed as a
  login is (prefix, its words, suffix), must have the PIN's shape, may not be the main PIN
  (checked without spending an attempt) or an existing trick; a hidden trick's PIN is
  listed again instead, as stock does. The slot is read back before it is listed.
- **Per trick**: `Activate Wallet` (duress only: works in the decoy for the session, to fund
  it), `Change PIN` (same slot and effect), `Hide Trick` (off the list, still in force),
  `Delete Trick` (asks first whether a duress wallet's funds were moved, and warns that a
  policy unlock's policy can then never change). `Delete All` removes every trick, hidden
  ones too, with the same extra questions.
- **Not offered**, each explained where stock has the row: `Delta Mode`, `Countdown & Brick`
  and `Add If Wrong` -- how each is stored is not in the reference (HARDWARE-OPEN-ITEMS).
- **At login** (`trickpin::after_login`): the policy unlock and a countdown ask for the PIN
  again; `Look Blank` logs in as a device with no wallet; a delta PIN another firmware set
  up logs into the real wallet with every new signature spoiled and every seed-revealing
  screen (`View words`, `SeedQR`, `Save backup`, `Clone Coldcard`, `XOR split`,
  `Trick PINs`) turned into a silent wipe. A duress login reports nothing and nothing on
  screen differs.

## Pairing a computer (USB)

Not a menu row: a screen a host brings up. When a host pairs the encrypted USB channel
(`docs/USB.md`, "The encrypted channel"), the device shows a six-digit code and asks —
"Pair with this computer?" over the code on the Q1; the code in the large face with the
question under it on the mono boards — with yes / no. The host tool prints the same code.
Compare them: the same code on both means no relay in between; a different one means say
no. Both people have to say yes for the session to pair, it is done afresh on every
connection, and nothing is remembered — there is no "Paired computers" list.

It takes the screen from wherever the main loop is, the way the firmware-upgrade offer
does (an offer on the screen is answered first). Only after the PIN; one prompt at a time;
it goes away on its own after two minutes, or when the host gives up. Stock has no
equivalent: its USB channel is not paired.

**Pairing blocked** is the other screen a host can bring up: a computer took device keys
and dropped three handshakes without revealing its own, which is what a relay re-rolling
the code looks like. It says how many attempts were abandoned; OK or Cancel dismisses it
and lets pairing go on, and until then every pairing attempt is refused. An honest host
only causes it by crashing mid-handshake.
