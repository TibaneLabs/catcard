//! Unicode 17.0.0 NFKD, UAX #15. The generated tables contain full recursive
//! decompositions and canonical combining classes. See tools/nfkd.py for the
//! pinned data source, format and bounds. No allocator or device-side recursion.

use super::Error;
use zeroize::Zeroizing;

// A named static so catcard-fw can put this large table in signed flash
// between the interrupt vectors and the header. Host builds use normal rodata.
static CATCARD_NFKD_MAP: [u8; include_bytes!("nfkd.dat").len()] = *include_bytes!("nfkd.dat");
const CLASSES: &[u8] = include_bytes!("ccc.dat");
const LONGEST: usize = 18; // U+FDFA
const MARKS: usize = 100; // one per UTF-8 input byte, checked by tools/nfkd.py

// Only called on the compiled-in tables. Every value fits a u32.
fn uleb(bytes: &mut &[u8]) -> u32 {
    let mut value = 0;
    for shift in (0..32).step_by(7) {
        let byte = bytes[0];
        *bytes = &bytes[1..];
        value |= u32::from(byte & 127) << shift;
        if byte < 128 {
            break;
        }
    }
    value
}

/// Decode at most one block (128 records). Zero length means no mapping.
/// Each block begins with its exclusive code point limit and its size in bytes.
fn lookup(mut table: &[u8], cp: u32, out: &mut [u32]) -> usize {
    while !table.is_empty() {
        let limit = uleb(&mut table);
        let size = uleb(&mut table) as usize;
        let (mut block, rest) = table.split_at(size);
        table = rest;
        if cp >= limit {
            continue;
        }

        let mut next = 0;
        out.fill(0);
        while !block.is_empty() {
            // Header = gap from the previous range, followed by a 3-bit tag.
            let header = uleb(&mut block);
            let first = next + (header >> 3);
            if first > cp {
                return 0;
            }
            next = first + 1;
            let tag = header & 7;
            let len = match tag {
                0..=2 => tag + 1,
                3 => 4 + uleb(&mut block),
                // A range of singleton mappings, constant (4) or ascending (5).
                _ => {
                    next += 1 + uleb(&mut block);
                    1
                }
            } as usize;
            // ZigZag signed delta from the last value in the same output column.
            for value in &mut out[..len] {
                let n = uleb(&mut block);
                let delta = ((n >> 1) as i32) ^ -((n & 1) as i32);
                *value = value.wrapping_add_signed(delta);
            }
            if cp < next {
                if tag == 5 {
                    out[0] += cp - first;
                }
                return len;
            }
        }
    }
    0
}

fn decompose(cp: u32, out: &mut [u32; LONGEST]) -> usize {
    // Unicode Standard §3.12, Hangul syllable decomposition into L, V and optional T.
    if (0xac00..0xd7a4).contains(&cp) {
        let index = cp - 0xac00;
        out[0] = 0x1100 + index / (21 * 28);
        out[1] = 0x1161 + index / 28 % 21;
        out[2] = 0x11a7 + index % 28;
        return if index.is_multiple_of(28) { 2 } else { 3 };
    }
    let n = lookup(&CATCARD_NFKD_MAP, cp, out);
    if n == 0 {
        out[0] = cp;
        return 1;
    }
    n
}

fn class(cp: u32) -> u32 {
    let mut result = [0];
    if lookup(CLASSES, cp, &mut result) == 0 {
        return 0;
    }
    result[0]
}

/// Send normalized UTF-8 to the salt one scalar at a time. Only non-starters
/// need buffering, even when the normalized salt is much larger than the input.
// Release the scratch frame before HMAC finalization on the firmware stack.
#[inline(never)]
pub(super) fn normalize(text: &str, mut write: impl FnMut(&[u8])) -> Result<(), Error> {
    if text.is_ascii() {
        write(text.as_bytes());
        return Ok(());
    }

    let mut parts = Zeroizing::new([0; LONGEST]);
    let mut marks = Zeroizing::new([0u32; MARKS]);
    let mut count = 0;
    let mut utf8 = Zeroizing::new([0; 4]);
    let mut emit = |cp| {
        let c = char::from_u32(cp).expect("valid Unicode table");
        write(c.encode_utf8(&mut *utf8).as_bytes());
    };
    for c in text.chars() {
        let n = decompose(c as u32, &mut parts);
        for &cp in &parts[..n] {
            let ccc = class(cp);
            if ccc == 0 {
                for &mark in &marks[..count] {
                    emit(mark >> 8);
                }
                count = 0;
                emit(cp);
            } else {
                // Stable insertion sort by combining class across input boundaries.
                // Pack the class below the scalar so equal classes retain their order.
                if count == MARKS {
                    return Err(Error::TooManyCombiningMarks);
                }
                let mut at = count;
                while at > 0 && marks[at - 1] & 255 > ccc {
                    marks[at] = marks[at - 1];
                    at -= 1;
                }
                marks[at] = (cp << 8) | ccc;
                count += 1;
            }
        }
    }
    for &mark in &marks[..count] {
        emit(mark >> 8);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use purecrypto::hash::{Digest, Sha256};

    fn normalized(input: &str) -> String {
        let mut output = Vec::new();
        normalize(input, |bytes| output.extend_from_slice(bytes)).unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn orders_initial_and_decomposed_marks_stably() {
        assert_eq!(
            normalized("\u{301}\u{323}Å\u{323}\u{301}Z"),
            "\u{323}\u{301}A\u{323}\u{30a}\u{301}Z"
        );
        assert_eq!(normalized("가각힣𝔸Ⓐﬁ🦀"), "가각힣AAfi🦀");
    }

    fn digest(input: &[u8]) -> String {
        Sha256::digest(input)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn unicode_17_tables_match_the_conformance_run() {
        assert_eq!(
            digest(&CATCARD_NFKD_MAP),
            "ef30235d0b41be898a923ee723833c541e5487c7d16d1bb180947422fc4bcabb"
        );
        assert_eq!(
            digest(CLASSES),
            "18ddec6e3024bbe2b05b0ecf34dfe32b49a3d0e86ad5906568b7ec1a6c58b006"
        );
    }

    // https://www.unicode.org/Public/17.0.0/ucd/NormalizationTest.txt
    // NFKD_TEST=... cargo test --release -p catcard-wallet nfkd_conformance -- --ignored
    #[test]
    #[ignore = "requires Unicode 17.0.0 NormalizationTest.txt"]
    fn nfkd_conformance() {
        let data = std::fs::read_to_string(std::env::var("NFKD_TEST").unwrap()).unwrap();
        assert_eq!(
            digest(data.as_bytes()),
            "5019ffd530751a741900c849c0e010332f142a3612234639bd200b82138a87db"
        );
        let mut listed = vec![false; 0x110000];
        let mut part_one = false;
        for line in data.lines() {
            let row = line.split('#').next().unwrap().trim();
            if row.starts_with('@') {
                part_one = row == "@Part1";
            } else if !row.is_empty() {
                let forms: Vec<String> = row
                    .split(';')
                    .take(5)
                    .map(|col| {
                        col.split_whitespace()
                            .map(|cp| char::from_u32(u32::from_str_radix(cp, 16).unwrap()).unwrap())
                            .collect()
                    })
                    .collect();
                if part_one {
                    listed[forms[0].chars().next().unwrap() as usize] = true;
                }
                for form in &forms {
                    assert_eq!(normalized(form), forms[4], "{row}");
                }
            }
        }
        // Every other scalar must be unchanged by normalization.
        for c in char::MIN..=char::MAX {
            if !listed[c as usize] {
                let text = c.to_string();
                assert_eq!(normalized(&text), text);
            }
        }
    }
}
