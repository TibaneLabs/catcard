//! Which wallet the device is working in.
//!
//! A Coldcard is not one wallet. The seed in the secure element is the root, and from it
//! the owner can reach others: a BIP-39 passphrase gives a different wallet from the same
//! words, and BIP-85 gives a whole separate seed derived from the same backup. Stock calls
//! the one in force the *current key*, and everything follows it -- the addresses the
//! explorer shows, the descriptors an export writes, the keys a PSBT is signed with.
//!
//! So it is held here rather than at the screens that set it. A screen that derived its
//! own idea of the wallet would be a screen that disagrees with the one next to it, and
//! the disagreement would show up as an export for a wallet the owner is not in.
//!
//! # Nothing here is stored
//!
//! The selection lives in RAM for the session and is gone on reboot, exactly as the
//! passphrase is. That is deliberate and matches stock: the device comes up in the root
//! wallet, which is the one whose backup the owner has.
//!
//! # A temporary seed is one of them
//!
//! [`Source::Temporary`] is a key the owner brought in for this session -- joined Seed XOR
//! parts, a vault entry, a BIP-85 XPRV or WIF child -- used as if it were the master.
//! Unlike the other two it is not derived from the root at all, so the bytes have to live
//! somewhere: they are here, beside the selection, and the menu's key helpers return them
//! instead of reading the secure element.
//!
//! It is one of three shapes ([`Loaded`]): BIP-39 entropy, which is a whole wallet with
//! words; an XPRV, which is a whole HD wallet with no words; or a WIF key, which is one
//! key and nothing below it. What a screen can do depends on which -- there are no words
//! to split in an XPRV, and no account to derive under a WIF key -- so each asks.
//!
//! What is still missing from stock's version is a *vault*: somewhere to keep several and
//! choose between them, and the option to make one permanent. This holds exactly one, and
//! forgets it on reboot like everything else here.
//!
//! Source: hw-reference/menu-map-mk4-mk5-q1-v5.6.2.md §B3, §S1 [C]

use zeroize::Zeroize as _;

/// Where the wallet in force comes from.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Source {
    /// The seed the secure element holds: the wallet whose words are backed up.
    Root,
    /// A BIP-85 child of it -- a separate seed, from the same backup, at this index.
    ///
    /// `words` is how many the child has: any length BIP-39 defines. A word count
    /// rather than a menu row's kind, because the menu offers five and `derive::Kind`
    /// can only say two -- and what identifies this wallet is the number in the
    /// derivation path, not which row was pressed to get here.
    Bip85 { words: u32, index: u32 },
    /// A key from outside, in force for this session only.
    ///
    /// The bytes are in [`TEMP`] rather than in the variant: they are a wallet, which has
    /// no business being `Copy`, being compared with `==`, or being returned by value from
    /// [`in_force`] to whoever asks what wallet this is.
    Temporary,
    /// A threshold-signing wallet this device is a member of (`crate::tss`). It has no
    /// private key here, only its public half ([`tss`]): addresses and exports come from
    /// that, and every signature is made together with the other members. Its settings
    /// are those of the wallet that keeps its share (`crate::settings::wallet_key`).
    #[cfg(all(feature = "tss", not(feature = "board-mk3")))]
    Tss,
}

/// What shape a loaded key is. See the module notes.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Loaded {
    /// BIP-39 entropy: 16 to 32 bytes.
    Words,
    /// A BIP-32 root: the chain code, then the key -- 64 bytes, in the stash's order.
    Xprv,
    /// One private key, 32 bytes.
    Wif,
}

/// The loaded key's bytes, how many are real, and what they are.
///
/// Foreground only, single core, and wiped whenever the selection leaves it.
static mut TEMP: [u8; 64] = [0; 64];
static mut TEMP_LEN: usize = 0;
static mut TEMP_KIND: Loaded = Loaded::Words;

/// How the temporary seed was made -- `XOR`, `BIP85`, whatever the vault recorded.
///
/// The *kind* only. It is what the Seed Vault writes beside an entry, so an owner can
/// tell two keys apart without the parameters that would make the entry a second copy
/// of the key itself.
static mut TEMP_METHOD: heapless::String<16> = heapless::String::new();

/// The method with `+PP` after it, for the bar when a passphrase is on top. Built once
/// with the method, because [`label`] runs on every frame and hands out `&'static str`.
static mut TEMP_METHOD_PP: heapless::String<20> = heapless::String::new();

/// The selection in force. Foreground only, single core.
static mut SOURCE: Source = Source::Root;

/// The TSS wallet in force: its public half, as its share record's header says, and where
/// the record is in the list of the wallet that keeps it. Public, so nothing to wipe;
/// dropped whenever the selection leaves it.
#[cfg(all(feature = "tss", not(feature = "board-mk3")))]
static mut TSS: Option<(catcard_tss::Summary, usize)> = None;

/// The TSS wallet in force, if one is: its header, and its index in the keeping wallet's
/// list.
#[cfg(all(feature = "tss", not(feature = "board-mk3")))]
pub(crate) fn tss() -> Option<&'static (catcard_tss::Summary, usize)> {
    if in_force() != Source::Tss {
        return None;
    }
    // SAFETY: foreground only; the only writers are `set_tss` and `set`, which hold no
    // borrow across their writes.
    unsafe { (*core::ptr::addr_of!(TSS)).as_ref() }
}

/// Work in the TSS wallet `summary` (at `index` in the keeping wallet's list) from now on.
/// No passphrase applies to it: a passphrase is a BIP-39 thing, and this key has no words.
#[cfg(all(feature = "tss", not(feature = "board-mk3")))]
pub(crate) fn set_tss(summary: catcard_tss::Summary, index: usize) {
    crate::passphrase::clear_for_key_change();
    set(Source::Tss);
    // SAFETY: as in `tss`.
    unsafe { *core::ptr::addr_of_mut!(TSS) = Some((summary, index)) };
}

/// Whether the secure element's slot holds a wallet, once something has looked.
///
/// **The bootloader's `ZERO_SECRET` flag is not this.** Observed on a Q1 whose seed had
/// been destroyed: the slot's seventy-two bytes are zero, and the login still reports the
/// secret as in use -- the flag says a secret was *written*, not that one is there to
/// work in. The menu asks this instead, so a device with nothing in it offers New and
/// Import rather than Sign and Addresses. See docs/HARDWARE-OPEN-ITEMS.md.
static mut STORED_SEED: Option<bool> = None;

/// Record what the stored secret turned out to be. Called wherever one is read or written.
pub(crate) fn note_stored_seed(present: bool) {
    // SAFETY: foreground only; the borrow ends within this statement.
    unsafe { *core::ptr::addr_of_mut!(STORED_SEED) = Some(present) };
}

/// What the firmware itself knows about the slot, if it has looked.
fn stored_seed() -> Option<bool> {
    // SAFETY: as in `note_stored_seed`.
    unsafe { *core::ptr::addr_of!(STORED_SEED) }
}

/// Whether there is no wallet in the slot, given what the login said.
///
/// **What this firmware has seen beats what the flag says.** The bootloader's
/// `PA_ZERO_SECRET` answers "has a secret ever been written", and it is settled at
/// login: writing one through `gate 18` does not clear it in the struct handed back, so
/// a device that has just made a seed still reports the flag it booted with. That is
/// why the main menu went on offering *New* and *Import* after a wallet existed, and
/// why restarting appeared to fix it.
///
/// So the order is evidence first: the firmware has read the slot, or written one and
/// read it back ([`note_stored_seed`]), and either of those is a look at the thing
/// itself. The flag decides only where it has never looked.
///
/// Source: observed on a Q1, 2026-09-23 -- see docs/HARDWARE-OPEN-ITEMS.md.
pub(crate) fn no_stored_wallet(login_said_none: bool) -> bool {
    match stored_seed() {
        Some(present) => !present,
        None => login_said_none,
    }
}

/// Whether there is a stored wallet to lose -- what a screen about to overwrite the slot
/// has to know.
///
/// Both answers, because they mean different things and only one of them is about a
/// wallet. The bootloader's flag says whether a secret was ever *written*; a seed
/// destroyed since leaves the slot zeroed with that flag still set (see
/// [`note_stored_seed`]). A device in that state was warning that a new seed would
/// destroy the one stored -- when there was nothing there to destroy.
pub(crate) fn stored_wallet(login: &catcard_pin::Login) -> bool {
    !no_stored_wallet(!matches!(
        login.step(),
        catcard_pin::Step::In { zero_secret: false }
    ))
}

/// What the device is working in.
pub(crate) fn in_force() -> Source {
    // SAFETY: foreground only; the menu is the sole writer and holds no borrow across it.
    unsafe { *core::ptr::addr_of!(SOURCE) }
}

/// Whether this is the plain root wallet -- no derivation and no passphrase.
///
/// The passphrase counts: a passphrase wallet is as separate from the root as a BIP-85
/// child is, and an owner who has one set is not in the wallet they backed up.
pub(crate) fn is_root() -> bool {
    in_force() == Source::Root && !crate::passphrase::is_set()
}

/// What shape the loaded key is, if one is in force.
pub(crate) fn loaded() -> Option<Loaded> {
    // SAFETY: foreground only; the only writer is `load`.
    (in_force() == Source::Temporary).then(|| unsafe { *core::ptr::addr_of!(TEMP_KIND) })
}

/// The loaded key's bytes, if it is `kind`.
fn loaded_bytes(kind: Loaded) -> Option<&'static [u8]> {
    if loaded() != Some(kind) {
        return None;
    }
    // SAFETY: foreground only; the only writer is `load`, which holds no borrow across
    // the write, and the length is never longer than the array.
    unsafe {
        let len = *core::ptr::addr_of!(TEMP_LEN);
        let all: &'static [u8; 64] = &*core::ptr::addr_of!(TEMP);
        Some(&all[..len])
    }
}

/// The loaded seed's entropy, if a words key is in force.
pub(crate) fn temporary() -> Option<&'static [u8]> {
    loaded_bytes(Loaded::Words)
}

/// The loaded XPRV's chain code and key, if one is in force.
pub(crate) fn temporary_xprv() -> Option<(&'static [u8; 32], &'static [u8; 32])> {
    let b = loaded_bytes(Loaded::Xprv)?;
    Some((b[..32].try_into().ok()?, b[32..64].try_into().ok()?))
}

/// The loaded WIF key, if one is in force.
pub(crate) fn temporary_wif() -> Option<&'static [u8; 32]> {
    loaded_bytes(Loaded::Wif)?.try_into().ok()
}

/// Work from `entropy` as if it were the stored seed, for this session.
///
/// Refuses a length BIP-39 has no words for: everything downstream turns this back into
/// a phrase, and a seed that cannot be written down is not one anybody can keep.
pub(crate) fn set_temporary(entropy: &[u8], method: &str) -> bool {
    if catcard_wallet::bip39::words_for_entropy(entropy.len()).is_none() {
        return false;
    }
    load(Loaded::Words, &[entropy], method);
    true
}

/// Work in an XPRV -- `chain_code`, then `key` -- for this session.
///
/// A passphrase is a BIP-39 thing: it changes the seed the words stretch to, and an XPRV
/// has no words. So one in force is dropped here rather than left looking as though it
/// applied. Refuses a key outside the curve order.
pub(crate) fn set_temporary_xprv(chain_code: &[u8; 32], key: &[u8; 32], method: &str) -> bool {
    if !catcard_wallet::bip32::is_valid_secret(key) {
        return false;
    }
    crate::passphrase::clear_for_key_change();
    load(Loaded::Xprv, &[chain_code, key], method);
    true
}

/// Work in a single private key for this session. As for an XPRV, the passphrase goes.
pub(crate) fn set_temporary_wif(key: &[u8; 32], method: &str) -> bool {
    if !catcard_wallet::bip32::is_valid_secret(key) {
        return false;
    }
    crate::passphrase::clear_for_key_change();
    load(Loaded::Wif, &[key], method);
    true
}

/// Put `parts`, end to end, in force as a `kind` key made by `method`.
fn load(kind: Loaded, parts: &[&[u8]], method: &str) {
    // SAFETY: as in `loaded_bytes`.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(TEMP);
        slot.zeroize();
        let mut len = 0;
        for p in parts {
            slot[len..len + p.len()].copy_from_slice(p);
            len += p.len();
        }
        *core::ptr::addr_of_mut!(TEMP_LEN) = len;
        *core::ptr::addr_of_mut!(TEMP_KIND) = kind;
        let m = &mut *core::ptr::addr_of_mut!(TEMP_METHOD);
        m.clear();
        let _ = m.push_str(&method[..method.len().min(m.capacity())]);
        let pp = &mut *core::ptr::addr_of_mut!(TEMP_METHOD_PP);
        pp.clear();
        let _ = pp.push_str(m.as_str());
        let _ = pp.push_str("+PP");
    }
    set(Source::Temporary);
}

/// How the wallet in force came to be, as the Seed Vault records it.
///
pub(crate) fn method() -> &'static str {
    match in_force() {
        // Nothing here made the stored seed, and nothing here can ask. It is also the
        // one wallet the vault has no reason to hold.
        Source::Root => "Master",
        Source::Bip85 { .. } => "BIP85",
        #[cfg(all(feature = "tss", not(feature = "board-mk3")))]
        Source::Tss => "TSS",
        // SAFETY: as in `loaded_bytes`; the only writer is `load`.
        Source::Temporary => {
            let m: &'static heapless::String<16> = unsafe { &*core::ptr::addr_of!(TEMP_METHOD) };
            if m.is_empty() { "Imported" } else { m.as_str() }
        }
    }
}

/// Work in `source` from now on.
pub(crate) fn set(source: Source) {
    // Leaving the temporary seed is the only chance to wipe it: nothing else holds a
    // copy, and a seed that outlived its selection would be a wallet in force that no
    // screen names.
    if source != Source::Temporary {
        // SAFETY: as in `loaded_bytes`.
        unsafe {
            (*core::ptr::addr_of_mut!(TEMP)).zeroize();
            *core::ptr::addr_of_mut!(TEMP_LEN) = 0;
        }
    }
    #[cfg(all(feature = "tss", not(feature = "board-mk3")))]
    if source != Source::Tss {
        // SAFETY: as in `tss`.
        unsafe { *core::ptr::addr_of_mut!(TSS) = None };
    }
    // SAFETY: as in `in_force`.
    unsafe { *core::ptr::addr_of_mut!(SOURCE) = source };
    forget_cached_wallet();
}

/// A new source or a new BIP-39 passphrase changes the wallet in force.
pub(crate) fn forget_cached_wallet() {
    // Everything cached belongs to the wallet that was in force a moment ago -- the
    // derived keys, and the settings file, which is a different file per wallet.
    crate::pubkeys::forget();
    crate::settings::forget_key();
    // And the chains it shows, which are that wallet's too.
    #[cfg(feature = "multichain")]
    crate::chains::forget();
}

/// Go back to the root wallet, dropping any passphrase with it.
///
/// Both at once, because "return to the root" means the wallet whose words are written
/// down, and leaving a passphrase in force would land somewhere else that merely looks
/// like it on the way past.
pub(crate) fn to_root() {
    crate::passphrase::clear_for_key_change();
    set(Source::Root);
}

/// The word the status bar shows for what is in force.
///
/// Short, because the bar has room for little. It names the *strongest* thing about the
/// current key: a BIP-85 child with a passphrase on top is still, first, a child.
///
/// A temporary seed is named by **how it was made** -- `TRNG Words`, `XOR`, `BIP85` --
/// rather than by being temporary. "TEMP" told the owner the one thing they already knew
/// from having just loaded it, and not the thing that tells two loaded keys apart.
pub(crate) fn label() -> &'static str {
    match (in_force(), crate::passphrase::is_set()) {
        (Source::Root, false) => "MASTER",
        (Source::Root, true) => "PASSPHRASE",
        (Source::Bip85 { .. }, false) => "BIP85",
        (Source::Bip85 { .. }, true) => "BIP85+PP",
        #[cfg(all(feature = "tss", not(feature = "board-mk3")))]
        (Source::Tss, _) => "TSS",
        (Source::Temporary, false) => method(),
        (Source::Temporary, true) => {
            // SAFETY: as in `loaded_bytes`; the only writer is `load`.
            let pp: &'static heapless::String<20> =
                unsafe { &*core::ptr::addr_of!(TEMP_METHOD_PP) };
            if pp.is_empty() {
                "TEMP+PP"
            } else {
                pp.as_str()
            }
        }
    }
}

/// [`label`] in a few letters, for the mono boards' home-menu title, where it sits beside
/// the fingerprint in a line of eighteen characters: `Mstr [0123ABCD]`.
#[cfg(not(feature = "board-q1"))]
pub(crate) fn short_label() -> &'static str {
    match (in_force(), crate::passphrase::is_set()) {
        (Source::Root, false) => "Mstr",
        (Source::Root, true) => "PP",
        (Source::Bip85 { .. }, false) => "B85",
        (Source::Bip85 { .. }, true) => "B85+PP",
        #[cfg(all(feature = "tss", not(feature = "board-mk3")))]
        (Source::Tss, _) => "TSS",
        (Source::Temporary, false) => "Temp",
        (Source::Temporary, true) => "Tmp+PP",
    }
}
