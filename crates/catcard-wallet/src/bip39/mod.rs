//! BIP-39 mnemonics.
//!
//! Converts between wallet entropy and a human-transcribable phrase, and derives the
//! 64-byte seed everything else hangs off.
//!
//! # What is stored
//!
//! A [`Mnemonic`] holds **entropy**, not the derived seed, and renders words on demand.
//! That is deliberate and it is the format CatCard writes through the bootloader:
//!
//! - The seed is a one-way function of the entropy, so entropy can produce the seed but
//!   not the reverse. Storing only the seed would permanently foreclose anything that
//!   needs the entropy — including Cardano's Icarus master-key generation, which runs
//!   PBKDF2 over the mnemonic entropy rather than over the BIP-39 seed. CatCard intends
//!   to support ed25519 chains with soft derivation, so that door has to stay open.
//! - Entropy is smaller (16–32 bytes vs 64) and is what the user actually backed up.
//!
//! See `docs/ROADMAP.md` § "Multi-chain".
//!
//! # Passphrases and normalisation
//!
//! BIP-39 specifies NFKD normalisation of both the phrase and the passphrase. The
//! English wordlist is pure ASCII, for which NFKD is the identity, so phrases are fine.
//! The salt uses the NFKD form of the UTF-8 passphrase, including compatibility
//! decomposition, Hangul and canonical ordering of combining marks. All device
//! inputs (up to 100 bytes before normalization) fit the fixed scratch buffer.

mod nfkd;
pub mod wordlist;

#[cfg(test)]
mod test_vectors;

use purecrypto::hash::{Digest, HmacSha512, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use wordlist::{BITS_PER_WORD, MAX_WORD_LEN, word};

/// Largest entropy BIP-39 allows: 256 bits.
pub const MAX_ENTROPY_LEN: usize = 32;
/// Smallest entropy BIP-39 allows: 128 bits.
pub const MIN_ENTROPY_LEN: usize = 16;
/// Words in the longest phrase.
pub const MAX_WORDS: usize = 24;
/// The derived seed is always 512 bits.
pub const SEED_LEN: usize = 64;

/// PBKDF2 iteration count fixed by BIP-39.
pub const PBKDF2_ROUNDS: u32 = 2048;
/// Salt prefix fixed by BIP-39; the passphrase is appended to it.
pub const SALT_PREFIX: &[u8] = b"mnemonic";

/// Upper bound on a rendered phrase: 24 words of at most 8 bytes, plus 23 separators.
pub const MAX_PHRASE_LEN: usize = MAX_WORDS * MAX_WORD_LEN + (MAX_WORDS - 1);

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// Entropy must be 16, 20, 24, 28 or 32 bytes.
    BadEntropyLen { len: usize },
    /// A phrase must be 12, 15, 18, 21 or 24 words.
    BadWordCount { count: usize },
    /// A word is not in the English wordlist. Carries its position, so the UI can point
    /// at it; it deliberately does not carry the word itself.
    UnknownWord { position: usize },
    /// The phrase parses but its checksum is wrong — a typo or a transcription error.
    BadChecksum,
    /// The decomposed passphrase contains over 100 consecutive non-starters.
    TooManyCombiningMarks,
}

#[cfg(feature = "std")]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::BadEntropyLen { len } => write!(
                f,
                "entropy is {len} bytes; BIP-39 allows 16, 20, 24, 28 or 32"
            ),
            Error::BadWordCount { count } => write!(
                f,
                "phrase has {count} words; BIP-39 allows 12, 15, 18, 21 or 24"
            ),
            Error::UnknownWord { position } => {
                write!(f, "word {} is not in the wordlist", position + 1)
            }
            Error::BadChecksum => write!(f, "phrase checksum does not match"),
            Error::TooManyCombiningMarks => {
                write!(f, "too many consecutive combining marks in passphrase")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// Valid entropy lengths, in bytes, and the word count each produces.
pub const SIZES: [(usize, usize); 5] = [(16, 12), (20, 15), (24, 18), (28, 21), (32, 24)];

/// Words a given entropy length produces.
pub const fn words_for_entropy(entropy_len: usize) -> Option<usize> {
    // ENT/32 checksum bits appended, then split into 11-bit groups:
    // words = (ENT + ENT/32) / 11
    match entropy_len {
        16 => Some(12),
        20 => Some(15),
        24 => Some(18),
        28 => Some(21),
        32 => Some(24),
        _ => None,
    }
}

/// Entropy a given word count implies.
pub const fn entropy_for_words(words: usize) -> Option<usize> {
    match words {
        12 => Some(16),
        15 => Some(20),
        18 => Some(24),
        21 => Some(28),
        24 => Some(32),
        _ => None,
    }
}

/// The most words that can complete a phrase: 128, for a 12-word phrase.
///
/// The last word carries `11 - ENT/32` free entropy bits and `ENT/32` checksum bits, so
/// given the first `n-1` words exactly `2^(11 - ENT/32)` of the 2048 words check out:
/// 128 for 12 words, 64 for 15, 32 for 18, 16 for 21, 8 for 24.
pub const MAX_LAST_WORDS: usize = 128;

/// Every word that completes `prefix` into a phrase whose checksum is valid.
///
/// `prefix` is the first `n-1` words as wordlist indices, for a phrase of `n` words;
/// the candidates are written to `out`, ascending, and their count returned. The set is
/// what a restore screen offers for the final word -- the other 1920 words cannot be it,
/// so listing them is one more chance to pick the wrong one.
///
/// Private-key work: it runs over the entropy of a wallet being typed in, so it takes
/// the [`KeyWork`](crate::KeyWork) token like the rest of this module.
///
/// Source: BIP-39 §"Generating the mnemonic" [C] -- the checksum is the first `ENT/32`
/// bits of `SHA-256(entropy)`, appended before the split into 11-bit words.
pub fn last_words(
    prefix: &[u16],
    out: &mut [u16; MAX_LAST_WORDS],
    _kw: &crate::KeyWork,
) -> Result<usize, Error> {
    let n = prefix.len() + 1;
    let entropy_len = entropy_for_words(n).ok_or(Error::BadWordCount { count: n })?;
    if prefix.iter().any(|&i| i as usize >= wordlist::WORD_COUNT) {
        return Err(Error::UnknownWord { position: 0 });
    }
    let cs_bits = entropy_len / 4; // ENT/32, with ENT = entropy_len * 8
    let free_bits = BITS_PER_WORD - cs_bits;

    // The entropy as far as the prefix spells it: `11 * (n-1)` bits, left-aligned, and
    // the last word's free bits still to come. Built once; only the tail changes below.
    let mut entropy = Zeroizing::new([0u8; MAX_ENTROPY_LEN]);
    let mut acc: u32 = 0;
    let mut acc_bits = 0usize;
    let mut written = 0usize;
    for &i in prefix {
        acc = (acc << BITS_PER_WORD) | i as u32;
        acc_bits += BITS_PER_WORD;
        while acc_bits >= 8 {
            let shift = acc_bits - 8;
            entropy[written] = ((acc >> shift) & 0xff) as u8;
            written += 1;
            acc_bits -= 8;
        }
    }
    // What is left over is the head of the last byte: `acc_bits` bits, and the last
    // word's free bits complete it. 11(n-1) + free = 8 * entropy_len, so they always
    // land exactly on the byte boundary.
    debug_assert_eq!(acc_bits + free_bits, 8);
    debug_assert_eq!(written + 1, entropy_len);
    let head = ((acc << (8 - acc_bits)) & 0xff) as u8;

    let mut count = 0usize;
    for free in 0u32..(1 << free_bits) {
        entropy[written] = head | free as u8;
        let digest = Sha256::digest(&entropy[..entropy_len]);
        let cs = (digest[0] >> (8 - cs_bits)) as u32;
        out[count] = ((free << cs_bits) | cs) as u16;
        count += 1;
    }
    Ok(count)
}

/// A BIP-39 mnemonic, stored as entropy.
///
/// Zeroed on drop; this is wallet-recovery material.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Mnemonic {
    entropy: [u8; MAX_ENTROPY_LEN],
    #[zeroize(skip)]
    entropy_len: usize,
}

impl Mnemonic {
    /// Build from raw entropy.
    ///
    /// The entropy must come from [`catcard_entropy::EntropyPool`], which refuses to
    /// produce anything until it has verifiably collected enough — this function
    /// deliberately has no opinion about the quality of what it is handed.
    pub fn from_entropy(entropy: &[u8], _kw: &crate::KeyWork) -> Result<Self, Error> {
        if words_for_entropy(entropy.len()).is_none() {
            return Err(Error::BadEntropyLen { len: entropy.len() });
        }
        let mut this = Self {
            entropy: [0; MAX_ENTROPY_LEN],
            entropy_len: entropy.len(),
        };
        this.entropy[..entropy.len()].copy_from_slice(entropy);
        Ok(this)
    }

    pub fn entropy(&self) -> &[u8] {
        &self.entropy[..self.entropy_len]
    }

    pub fn word_count(&self) -> usize {
        words_for_entropy(self.entropy_len).expect("length validated at construction")
    }

    /// The checksum byte: the leading `ENT/32` bits of `SHA-256(entropy)`, in the high
    /// bits of the returned byte.
    fn checksum(&self) -> u8 {
        let digest = Sha256::digest(self.entropy());
        let bits = self.entropy_len / 4; // ENT/32 bits, ENT in bits = len*8
        let mask = if bits == 8 { 0xff } else { !(0xffu8 >> bits) };
        digest[0] & mask
    }

    /// Word indices, written into `out`. Returns the number written.
    ///
    /// The concatenation `entropy || checksum` is split into 11-bit big-endian groups.
    pub fn word_indices(&self, out: &mut [u16; MAX_WORDS]) -> usize {
        let n = self.word_count();
        let cs = self.checksum();

        let mut acc: u32 = 0;
        let mut acc_bits: usize = 0;
        let mut produced = 0usize;

        // Feed entropy bytes then the checksum byte; emit a word each time 11 bits are
        // available.
        let total_bits = self.entropy_len * 8 + self.entropy_len / 4;
        let mut consumed_bits = 0usize;

        for &byte in self.entropy().iter().chain(core::iter::once(&cs)) {
            let take = 8.min(total_bits - consumed_bits);
            acc = (acc << 8) | byte as u32;
            acc_bits += 8;
            consumed_bits += take;

            while acc_bits >= BITS_PER_WORD && produced < n {
                let shift = acc_bits - BITS_PER_WORD;
                out[produced] = ((acc >> shift) & 0x7ff) as u16;
                acc_bits -= BITS_PER_WORD;
                produced += 1;
            }
            if consumed_bits >= total_bits {
                break;
            }
        }
        produced
    }

    /// The words, in order.
    ///
    /// Deliberately without a [`KeyWork`](crate::KeyWork): this feeds the screen, which
    /// paints between key presses with interrupts on, and it cannot run masked without
    /// masking the whole of a view-words screen. The work is a table lookup per word --
    /// fixed-index reads of the wordlist, no arithmetic over the entropy -- and the
    /// [`Mnemonic`] it reads from was itself made inside the masked region.
    pub fn words(&self) -> impl Iterator<Item = &'static str> + '_ {
        let mut idx = [0u16; MAX_WORDS];
        let n = self.word_indices(&mut idx);
        (0..n).map(move |i| word(idx[i] as usize))
    }

    /// Render the phrase into `out`, space-separated. Returns the byte length.
    ///
    /// `out` must be at least [`MAX_PHRASE_LEN`] bytes to hold any phrase.
    pub fn render(&self, out: &mut [u8]) -> usize {
        let mut at = 0usize;
        for (i, w) in self.words().enumerate() {
            if i > 0 {
                out[at] = b' ';
                at += 1;
            }
            out[at..at + w.len()].copy_from_slice(w.as_bytes());
            at += w.len();
        }
        at
    }

    /// Parse and validate a phrase.
    ///
    /// Words are separated by ASCII whitespace; leading, trailing and repeated
    /// separators are tolerated, since they are transcription noise rather than an
    /// error in the secret.
    pub fn parse(phrase: &str, _kw: &crate::KeyWork) -> Result<Self, Error> {
        let mut indices = [0u16; MAX_WORDS];
        let mut count = 0usize;

        for word in phrase.split_ascii_whitespace() {
            if count == MAX_WORDS {
                return Err(Error::BadWordCount { count: count + 1 });
            }
            let idx = wordlist::index_of(word).ok_or(Error::UnknownWord { position: count })?;
            indices[count] = idx;
            count += 1;
        }

        let entropy_len = entropy_for_words(count).ok_or(Error::BadWordCount { count })?;

        // Reassemble the bit string, then split off the checksum.
        let mut entropy = [0u8; MAX_ENTROPY_LEN];
        let mut acc: u32 = 0;
        let mut acc_bits = 0usize;
        let mut written = 0usize;
        let mut checksum_actual = 0u8;

        for &i in &indices[..count] {
            acc = (acc << BITS_PER_WORD) | i as u32;
            acc_bits += BITS_PER_WORD;
            while acc_bits >= 8 {
                let shift = acc_bits - 8;
                let byte = ((acc >> shift) & 0xff) as u8;
                acc_bits -= 8;
                if written < entropy_len {
                    entropy[written] = byte;
                    written += 1;
                } else {
                    checksum_actual = byte;
                }
            }
        }
        // Any bits left over are the tail of the checksum, left-aligned.
        if acc_bits > 0 {
            checksum_actual = ((acc << (8 - acc_bits)) & 0xff) as u8;
        }

        let this = Self {
            entropy,
            entropy_len,
        };

        // Compare in constant time: a timing signal on the checksum would leak which
        // prefix of a mistyped phrase was correct.
        use purecrypto::ct::ConstantTimeEq;
        if this.checksum().ct_eq(&checksum_actual).into() {
            Ok(this)
        } else {
            Err(Error::BadChecksum)
        }
    }

    /// Derive the 64-byte BIP-39 seed.
    ///
    /// `PBKDF2-HMAC-SHA512(phrase, "mnemonic" || passphrase, 2048)`. The passphrase is
    /// the "25th word": a different one yields a completely different, equally valid
    /// wallet, and there is no way to tell a wrong one from a right one.
    /// The passphrase is NFKD normalized. More than 100 consecutive non-starters
    /// after decomposition returns [`Error::TooManyCombiningMarks`] and leaves
    /// `out` untouched. There is no limit on the length of an ASCII passphrase.
    ///
    /// This runs 2048 HMAC-SHA512 rounds and takes on the order of a second on this
    /// hardware; it is not something to call in a UI loop.
    pub fn to_seed(
        &self,
        passphrase: &str,
        out: &mut [u8; SEED_LEN],
        kw: &crate::KeyWork,
    ) -> Result<(), Error> {
        let mut stretch = Stretch::begin(self, passphrase, kw)?;
        while !stretch.step(PBKDF2_ROUNDS, kw) {}
        stretch.finish(out, kw);
        Ok(())
    }
}

/// The seed stretch, run a few rounds at a time.
///
/// [`Mnemonic::to_seed`] is the same computation in one call, and is what most callers
/// want. This exists for the one that cannot afford to disappear for two seconds: the
/// firmware runs the rounds masked in slices and redraws a busy indicator between them, so
/// the panel keeps moving while the key stretch runs.
///
/// **Splitting the work does not leak it.** The slices end at round counts the caller picks
/// in advance — nothing about where a slice stops depends on the phrase, the passphrase or
/// any intermediate value — so a host that watches the device answer between slices learns
/// the iteration count BIP-39 already publishes, and nothing else. Each slice itself runs
/// under a [`KeyWork`](crate::KeyWork), as every round of it did before.
///
/// The running state is the secret: `u` is a PBKDF2 intermediate and `phrase` is the
/// mnemonic itself, so both are wiped when this is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Stretch {
    /// The rendered phrase, the HMAC key for every round.
    phrase: [u8; MAX_PHRASE_LEN],
    len: usize,
    /// U_i, the last round's output.
    u: [u8; SEED_LEN],
    /// The running exclusive-or of every U so far.
    acc: [u8; SEED_LEN],
    /// Rounds still to run.
    left: u32,
}

impl Stretch {
    /// Run U1 and get ready for the rest.
    pub fn begin(
        mnemonic: &Mnemonic,
        passphrase: &str,
        _kw: &crate::KeyWork,
    ) -> Result<Self, Error> {
        // Keep the rendered mnemonic in the zeroizing state even if normalization fails.
        let mut stretch = Self {
            phrase: [0; MAX_PHRASE_LEN],
            len: 0,
            u: [0; SEED_LEN],
            acc: [0; SEED_LEN],
            left: PBKDF2_ROUNDS - 1,
        };
        stretch.len = mnemonic.render(&mut stretch.phrase);

        // U1 = PRF(P, salt || INT_32_BE(1)). Stream the salt to allow expansion
        // well beyond the device input limit without truncating the passphrase.
        let mut mac = HmacSha512::new(&stretch.phrase[..stretch.len]);
        mac.update(SALT_PREFIX);
        nfkd::normalize(passphrase, |part| mac.update(part))?;
        mac.update(&1u32.to_be_bytes());
        stretch.u = mac.finalize();
        stretch.acc = stretch.u;
        Ok(stretch)
    }

    /// Rounds still to run; zero once the seed is ready.
    pub fn left(&self) -> u32 {
        self.left
    }

    /// Run up to `rounds` more rounds. Returns true when there are none left.
    pub fn step(&mut self, rounds: u32, _kw: &crate::KeyWork) -> bool {
        for _ in 0..rounds.min(self.left) {
            let mut mac = HmacSha512::new(&self.phrase[..self.len]);
            mac.update(&self.u);
            self.u = mac.finalize();
            for (o, x) in self.acc.iter_mut().zip(self.u.iter()) {
                *o ^= x;
            }
        }
        self.left -= rounds.min(self.left);
        self.left == 0
    }

    /// Take the seed. Whatever has been run so far is what comes out, so callers step
    /// until [`step`](Self::step) returns true first; the type cannot enforce that without
    /// making the partial state unreachable for the caller that wants to keep going.
    pub fn finish(mut self, out: &mut [u8; SEED_LEN], _kw: &crate::KeyWork) {
        *out = self.acc;
        self.zeroize();
    }
}

/// Compares in constant time.
///
/// Two mnemonics are equal when they carry the same entropy. The comparison runs over
/// the whole fixed buffer regardless of length, so it leaks nothing about where two
/// candidates first differ — relevant anywhere a mnemonic is checked against a stored
/// one (recovery confirmation, duress-wallet checks).
impl PartialEq for Mnemonic {
    fn eq(&self, other: &Self) -> bool {
        use purecrypto::ct::ConstantTimeEq;
        // Length is not secret: it is visible from the word count on screen.
        let same_len = self.entropy_len == other.entropy_len;
        let same_bytes: bool = self.entropy.ct_eq(&other.entropy).into();
        same_len & same_bytes
    }
}

impl Eq for Mnemonic {}

impl core::fmt::Debug for Mnemonic {
    /// Never prints the words or the entropy.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Mnemonic({} words, redacted)", self.word_count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_vectors::{PASSPHRASE, VECTORS};

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn phrase_of(m: &Mnemonic) -> String {
        let mut buf = [0u8; MAX_PHRASE_LEN];
        let n = m.render(&mut buf);
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    // -- the official vectors, in both directions --------------------------------

    #[test]
    fn official_vectors_entropy_to_phrase() {
        for (ent, expect_phrase, _) in VECTORS {
            let m = Mnemonic::from_entropy(&unhex(ent), &crate::KeyWork::host()).unwrap();
            assert_eq!(&phrase_of(&m), expect_phrase, "entropy {ent}");
        }
    }

    #[test]
    fn official_vectors_phrase_to_entropy() {
        for (expect_ent, phrase, _) in VECTORS {
            let m = Mnemonic::parse(phrase, &crate::KeyWork::host()).unwrap();
            assert_eq!(hex(m.entropy()), *expect_ent, "phrase {phrase}");
        }
    }

    #[test]
    fn official_vectors_seed_derivation() {
        for (ent, _, expect_seed) in VECTORS {
            let m = Mnemonic::from_entropy(&unhex(ent), &crate::KeyWork::host()).unwrap();
            let mut seed = [0u8; SEED_LEN];
            m.to_seed(PASSPHRASE, &mut seed, &crate::KeyWork::host())
                .unwrap();
            assert_eq!(hex(&seed), *expect_seed, "entropy {ent}");
        }
    }

    #[test]
    fn vectors_cover_every_supported_length() {
        let mut seen: Vec<usize> = VECTORS.iter().map(|(e, _, _)| unhex(e).len()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, vec![16, 24, 32], "vector coverage changed");
        // 20 and 28 bytes are legal but absent from the published vectors; they are
        // covered by the round-trip test below instead.
    }

    // -- round trips -------------------------------------------------------------

    #[test]
    fn round_trip_every_entropy_length() {
        for (len, words) in SIZES {
            let entropy: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                .collect();
            let m = Mnemonic::from_entropy(&entropy, &crate::KeyWork::host()).unwrap();
            assert_eq!(m.word_count(), words);

            let phrase = phrase_of(&m);
            assert_eq!(phrase.split(' ').count(), words);

            let back = Mnemonic::parse(&phrase, &crate::KeyWork::host()).unwrap();
            assert_eq!(back.entropy(), &entropy[..]);
        }
    }

    #[test]
    fn all_zero_and_all_ones_entropy_round_trip() {
        for fill in [0x00u8, 0xff] {
            for (len, _) in SIZES {
                let e = vec![fill; len];
                let m = Mnemonic::from_entropy(&e, &crate::KeyWork::host()).unwrap();
                assert_eq!(
                    Mnemonic::parse(&phrase_of(&m), &crate::KeyWork::host())
                        .unwrap()
                        .entropy(),
                    &e[..]
                );
            }
        }
    }

    // -- rejections --------------------------------------------------------------

    #[test]
    fn bad_entropy_lengths_are_rejected() {
        for len in [0usize, 1, 15, 17, 31, 33, 64] {
            assert_eq!(
                Mnemonic::from_entropy(&vec![0; len], &crate::KeyWork::host()),
                Err(Error::BadEntropyLen { len })
            );
        }
    }

    #[test]
    fn bad_word_counts_are_rejected() {
        assert!(matches!(
            Mnemonic::parse("abandon abandon abandon", &crate::KeyWork::host()),
            Err(Error::BadWordCount { count: 3 })
        ));
        assert!(matches!(
            Mnemonic::parse("", &crate::KeyWork::host()),
            Err(Error::BadWordCount { count: 0 })
        ));
        // 13 words: a legal count plus one.
        let long = core::iter::repeat_n("abandon", 13)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            Mnemonic::parse(&long, &crate::KeyWork::host()),
            Err(Error::BadWordCount { count: 13 })
        ));
        // More than the maximum must not overflow the fixed buffer.
        let huge = core::iter::repeat_n("abandon", 64)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            Mnemonic::parse(&huge, &crate::KeyWork::host()),
            Err(Error::BadWordCount { .. })
        ));
    }

    #[test]
    fn unknown_words_report_their_position() {
        let (_, phrase, _) = VECTORS[0];
        let mut w: Vec<&str> = phrase.split(' ').collect();
        w[5] = "notaword";
        assert_eq!(
            Mnemonic::parse(&w.join(" "), &crate::KeyWork::host()),
            Err(Error::UnknownWord { position: 5 })
        );
    }

    #[test]
    fn a_single_wrong_word_fails_the_checksum() {
        // The whole point of the checksum: a transcription slip must not silently
        // produce a different, valid-looking wallet.
        let (_, phrase, _) = VECTORS[0];
        let mut w: Vec<&str> = phrase.split(' ').collect();
        // "about" -> "abandon", both in the list, so only the checksum can catch it.
        assert_eq!(w[11], "about");
        w[11] = "abandon";
        assert_eq!(
            Mnemonic::parse(&w.join(" "), &crate::KeyWork::host()),
            Err(Error::BadChecksum)
        );
    }

    #[test]
    fn swapped_words_fail_the_checksum() {
        let (_, phrase, _) = VECTORS[2];
        let mut w: Vec<&str> = phrase.split(' ').collect();
        w.swap(0, 1);
        assert_eq!(
            Mnemonic::parse(&w.join(" "), &crate::KeyWork::host()),
            Err(Error::BadChecksum)
        );
    }

    #[test]
    fn whitespace_is_tolerated() {
        let (ent, phrase, _) = VECTORS[0];
        let messy = format!("  {}  ", phrase.replace(' ', "   "));
        assert_eq!(
            hex(Mnemonic::parse(&messy, &crate::KeyWork::host())
                .unwrap()
                .entropy()),
            *ent
        );
        // Newlines and tabs too -- phrases get transcribed from paper.
        let across_lines = phrase.replacen(' ', "\n", 3).replacen(' ', "\t", 2);
        assert_eq!(
            hex(Mnemonic::parse(&across_lines, &crate::KeyWork::host())
                .unwrap()
                .entropy()),
            *ent
        );
    }

    #[test]
    fn case_is_not_tolerated() {
        // Uppercase would change the PBKDF2 input and so the seed; better to reject.
        let (_, phrase, _) = VECTORS[0];
        assert!(Mnemonic::parse(&phrase.to_uppercase(), &crate::KeyWork::host()).is_err());
    }

    // -- passphrase --------------------------------------------------------------

    #[test]
    fn passphrase_changes_the_seed() {
        let m = Mnemonic::from_entropy(&unhex(VECTORS[0].0), &crate::KeyWork::host()).unwrap();
        let (mut a, mut b) = ([0u8; SEED_LEN], [0u8; SEED_LEN]);
        m.to_seed("", &mut a, &crate::KeyWork::host()).unwrap();
        m.to_seed("TREZOR", &mut b, &crate::KeyWork::host())
            .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn empty_passphrase_is_valid() {
        let m = Mnemonic::from_entropy(&unhex(VECTORS[0].0), &crate::KeyWork::host()).unwrap();
        let mut seed = [0u8; SEED_LEN];
        assert!(m.to_seed("", &mut seed, &crate::KeyWork::host()).is_ok());
        assert!(seed.iter().any(|&b| b != 0));
    }

    #[test]
    fn stretching_in_slices_gives_the_same_seed_as_one_call() {
        // The firmware runs the stretch in slices so it can redraw between them. A slice
        // size that changed the answer would be a wallet whose addresses depend on how
        // busy the screen was -- so check the awkward sizes: one round at a time, a size
        // that does not divide 2048, and one larger than the whole job.
        let kw = crate::KeyWork::host();
        let m = Mnemonic::from_entropy(&unhex(VECTORS[0].0), &kw).unwrap();
        let mut want = [0u8; SEED_LEN];
        m.to_seed(PASSPHRASE, &mut want, &kw).unwrap();
        for rounds in [1u32, 7, 64, 100, PBKDF2_ROUNDS * 2] {
            let mut s = Stretch::begin(&m, PASSPHRASE, &kw).unwrap();
            let mut slices = 0;
            while !s.step(rounds, &kw) {
                slices += 1;
                assert!(slices < PBKDF2_ROUNDS, "stepping never finished");
            }
            assert_eq!(s.left(), 0);
            let mut got = [0u8; SEED_LEN];
            s.finish(&mut got, &kw);
            assert_eq!(hex(&got), hex(&want), "slices of {rounds} changed the seed");
        }
    }

    #[test]
    fn unicode_passphrases_use_nfkd_before_stretching() {
        // Independent Python unicodedata.normalize("NFKD", passphrase) followed by
        // hashlib.pbkdf2_hmac("sha512", mnemonic, b"mnemonic" + normalized, 2048).
        let kw = crate::KeyWork::host();
        let m = Mnemonic::from_entropy(&[0; 16], &kw).unwrap();
        let mut seed = [0; SEED_LEN];
        let expanded = format!("{}a", "\u{fdfa}".repeat(33)); // 100 bytes become 1090
        for (passphrase, expected) in [
            (
                "pässwörd",
                "f159596e1a257152783ecca3910131fb6496ae4616d76f9b4e060d0e2fead51e2ab2af2c4bb340ce6c683466324af2654b9e31bc05c93ad05025c46a83424485",
            ),
            (
                "㍍ガバヴァぱばぐゞちぢ十人十色",
                "ba553eedefe76e67e2602dc20184c564010859faada929a090dd2c57aacb204ceefd15404ab50ef3e8dbeae5195aeae64b0def4d2eead1cdc728a33ced520ffd",
            ),
            (
                "각㌀ﾊﾟⅣ𝛑Á\u{323}",
                "df9934886a50543484e13cf092e7e1d958d3b24217eb122b096634a712136bd8143092ab2cc31bca53af10eadb37d4304af82ef860cf609bfb36280aa1a9a314",
            ),
            (
                expanded.as_str(),
                "6cc2c4c3e79b7771fcc46603972ead04559f3064d2e7c59c32f2cc930d90f34ccc84993804b5125fa7317d27ecaed64728d3600aa31fc86897be7f33e8e1e64d",
            ),
        ] {
            m.to_seed(passphrase, &mut seed, &kw).unwrap();
            assert_eq!(hex(&seed), expected);
        }
    }

    #[test]
    fn normalization_never_truncates() {
        // U+0344 decomposes to two non-starters, filling all 100 scratch slots.
        let kw = crate::KeyWork::host();
        let m = Mnemonic::from_entropy(&[0; 16], &kw).unwrap();
        let mut marks = "\u{344}".repeat(50);
        let mut seed = [0; SEED_LEN];
        m.to_seed(&marks, &mut seed, &kw).unwrap();
        assert_eq!(
            hex(&seed),
            "adb234c520e7865be5a8d3945f9627c0935364e286e8264fe0efa9b3920394433684a796cdb6d643ea95cad78c6eee42f56c5fb0559f5292b465582b69fc0a75"
        );
        let before = seed;
        marks.push('\u{301}');
        assert!(matches!(
            Stretch::begin(&m, &marks, &kw),
            Err(Error::TooManyCombiningMarks)
        ));
        assert_eq!(
            m.to_seed(&marks, &mut seed, &kw),
            Err(Error::TooManyCombiningMarks)
        );
        assert_eq!(seed, before);
    }

    // -- properties --------------------------------------------------------------

    #[test]
    fn distinct_entropy_gives_distinct_phrases() {
        let mut a = [0u8; 32];
        let m1 = Mnemonic::from_entropy(&a, &crate::KeyWork::host()).unwrap();
        a[31] = 1;
        let m2 = Mnemonic::from_entropy(&a, &crate::KeyWork::host()).unwrap();
        assert_ne!(phrase_of(&m1), phrase_of(&m2));
    }

    #[test]
    fn one_bit_of_entropy_changes_many_words() {
        // Avalanche through the checksum only affects the last word; the rest comes
        // from a direct bit-slice, so a low-order flip should still move >= 1 word.
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        b[0] = 0x80;
        let (m1, m2) = (
            Mnemonic::from_entropy(&a, &crate::KeyWork::host()).unwrap(),
            Mnemonic::from_entropy(&b, &crate::KeyWork::host()).unwrap(),
        );
        let w1: Vec<_> = m1.words().collect();
        let w2: Vec<_> = m2.words().collect();
        assert_ne!(w1[0], w2[0]);
    }

    #[test]
    fn debug_does_not_leak_the_secret() {
        let m = Mnemonic::from_entropy(&unhex(VECTORS[0].0), &crate::KeyWork::host()).unwrap();
        let s = format!("{m:?}");
        assert!(!s.contains("abandon"), "Debug leaked words: {s}");
        assert!(!s.contains("00000000"), "Debug leaked entropy: {s}");
        assert!(s.contains("12 words"));
    }

    #[test]
    fn phrase_buffer_bound_holds_for_the_longest_phrase() {
        // MAX_PHRASE_LEN sizes a stack buffer in to_seed; if it were too small the
        // render would panic on some input.
        let m = Mnemonic::from_entropy(&[0xff; 32], &crate::KeyWork::host()).unwrap();
        let mut buf = [0u8; MAX_PHRASE_LEN];
        let n = m.render(&mut buf);
        assert!(n <= MAX_PHRASE_LEN);
        assert_eq!(m.word_count(), 24);
        // The theoretical worst case: 24 of the longest words.
        const { assert!(MAX_WORDS * MAX_WORD_LEN + (MAX_WORDS - 1) <= MAX_PHRASE_LEN) };
    }

    #[test]
    fn word_indices_match_the_rendered_words() {
        let m = Mnemonic::from_entropy(&unhex(VECTORS[2].0), &crate::KeyWork::host()).unwrap();
        let mut idx = [0u16; MAX_WORDS];
        let n = m.word_indices(&mut idx);
        let rendered: Vec<&str> = m.words().collect();
        assert_eq!(n, rendered.len());
        for (i, w) in rendered.iter().enumerate() {
            assert_eq!(word(idx[i] as usize), *w);
        }
    }

    #[test]
    fn size_tables_agree() {
        for (ent, words) in SIZES {
            assert_eq!(words_for_entropy(ent), Some(words));
            assert_eq!(entropy_for_words(words), Some(ent));
        }
        assert_eq!(words_for_entropy(17), None);
        assert_eq!(entropy_for_words(13), None);
    }
}

#[cfg(test)]
mod last_word_tests {
    use super::*;
    use test_vectors::VECTORS;

    fn indices(phrase: &str) -> Vec<u16> {
        phrase
            .split_ascii_whitespace()
            .map(|w| wordlist::index_of(w).unwrap())
            .collect()
    }

    /// The published phrases all end in a word the filter offers, and every word it
    /// offers really does complete the phrase.
    #[test]
    fn every_vectors_last_word_is_offered_and_every_offer_checks_out() {
        let kw = crate::KeyWork::host();
        for (_, phrase, _) in VECTORS {
            let idx = indices(phrase);
            let (last, prefix) = idx.split_last().unwrap();
            let mut out = [0u16; MAX_LAST_WORDS];
            let n = last_words(prefix, &mut out, &kw).unwrap();
            assert!(out[..n].contains(last), "{phrase}");
            for &w in &out[..n] {
                let mut full: Vec<&str> = prefix.iter().map(|&i| word(i as usize)).collect();
                full.push(word(w as usize));
                let joined = full.join(" ");
                assert!(Mnemonic::parse(&joined, &kw).is_ok(), "{joined}");
            }
        }
    }

    /// 2^(11 - ENT/32) candidates: 128, 64, 32, 16 and 8 for the five lengths.
    #[test]
    fn the_candidate_count_is_fixed_by_the_word_count() {
        let kw = crate::KeyWork::host();
        for (words, expect) in [(12, 128), (15, 64), (18, 32), (21, 16), (24, 8)] {
            let prefix = vec![0u16; words - 1];
            let mut out = [0u16; MAX_LAST_WORDS];
            let n = last_words(&prefix, &mut out, &kw).unwrap();
            assert_eq!(n, expect, "{words} words");
            // Ascending and distinct: the free bits are the word's high bits.
            assert!(out[..n].windows(2).all(|p| p[0] < p[1]));
        }
        // And nothing else is offered: a word outside the set does not parse.
        let prefix = vec![0u16; 11];
        let mut out = [0u16; MAX_LAST_WORDS];
        let n = last_words(&prefix, &mut out, &kw).unwrap();
        let rejected = (0..2048u16).filter(|w| !out[..n].contains(w)).count();
        assert_eq!(rejected, 2048 - 128);
        for w in (0..2048u16).filter(|w| !out[..n].contains(w)).take(50) {
            let mut full = vec!["abandon"; 11];
            full.push(word(w as usize));
            assert_eq!(
                Mnemonic::parse(&full.join(" "), &kw).err(),
                Some(Error::BadChecksum)
            );
        }
    }

    /// A prefix that is not one short of a BIP-39 length has no last word to offer, and a
    /// prefix holding an index off the end of the wordlist is refused rather than read
    /// past.
    #[test]
    fn a_prefix_of_the_wrong_length_or_content_is_refused() {
        let kw = crate::KeyWork::host();
        let mut out = [0u16; MAX_LAST_WORDS];
        for bad in [0usize, 5, 12, 13, 24, 30] {
            let prefix = vec![0u16; bad];
            assert!(matches!(
                last_words(&prefix, &mut out, &kw),
                Err(Error::BadWordCount { .. })
            ));
        }
        let mut prefix = vec![0u16; 11];
        prefix[3] = 2048;
        assert!(matches!(
            last_words(&prefix, &mut out, &kw),
            Err(Error::UnknownWord { .. })
        ));
    }
}
