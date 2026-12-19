use crate::canvas::{INK, Level, PAPER};
use crate::face::Face;
/// Five ink columns and seven rows in a 6×8 cell. Only the alphabet
/// emitted by the Bitcoin amount formatter is needed here.
struct Amount;

fn glyph(c: u8) -> Option<&'static [u8; 7]> {
    Some(match c {
        b'0' => &[14, 17, 19, 21, 25, 17, 14],
        b'1' => &[4, 12, 20, 4, 4, 4, 31],
        b'2' => &[14, 17, 1, 2, 4, 8, 31],
        b'3' => &[30, 1, 1, 14, 1, 1, 30],
        b'4' => &[2, 6, 10, 18, 31, 2, 2],
        b'5' => &[31, 16, 16, 30, 1, 1, 30],
        b'6' => &[6, 8, 16, 30, 17, 17, 14],
        b'7' => &[31, 1, 2, 4, 8, 8, 8],
        b'8' => &[14, 17, 17, 14, 17, 17, 14],
        b'9' => &[14, 17, 17, 15, 1, 2, 12],
        b'.' => &[0, 0, 0, 0, 0, 6, 6],
        b' ' => &[0; 7],
        b'B' => &[30, 17, 17, 30, 17, 17, 30],
        b'T' => &[31, 4, 4, 4, 4, 4, 4],
        b'C' => &[14, 17, 16, 16, 16, 17, 14],
        b'm' => &[0, 0, 26, 21, 21, 21, 21],
        b'b' => &[16, 16, 22, 25, 17, 17, 30],
        b'i' => &[4, 0, 12, 4, 4, 4, 14],
        b't' => &[0, 8, 30, 8, 8, 9, 6],
        b's' => &[0, 0, 15, 16, 14, 1, 30],
        b'a' => &[0, 0, 14, 1, 15, 17, 15],
        _ => return None,
    })
}

impl Face for Amount {
    fn line_height(&self) -> usize {
        8
    }
    fn advance(&self, _: u8) -> usize {
        6
    }
    fn coverage(&self, c: u8, x: usize, y: usize) -> Level {
        if x < 5 && y < 7 && glyph(c).is_some_and(|rows| rows[y] & (16 >> x) != 0) {
            INK
        } else {
            PAPER
        }
    }
}

/// Fall back for the entire string if the number and unit cannot both
/// be drawn. The review still checks the final width before drawing.
pub(crate) fn amount(text: &str, available: usize) -> &'static dyn Face {
    if text.len() <= available / 6 && text.bytes().all(|c| glyph(c).is_some()) {
        &Amount
    } else {
        crate::mk::FONTS.small
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::width_of;

    fn pixels(face: &dyn Face, c: u8) -> Vec<Level> {
        (0..face.line_height())
            .flat_map(|y| (0..face.advance(c)).map(move |x| face.coverage(c, x, y)))
            .collect()
    }

    #[test]
    fn distinct_digits() {
        let f = &Amount;
        for c in b'0'..=b'9' {
            let bits = pixels(f, c);
            assert!(bits.contains(&INK));
            for other in b'0'..c {
                assert_ne!(bits, pixels(f, other));
            }
        }
    }

    #[test]
    fn all_units_fit_and_fallback_uses_one_face_for_the_whole_value() {
        for text in [
            "0.09879000 BTC",
            "123.45678 mBTC",
            "12345.67 bits",
            "9870 sats",
        ] {
            let width = text.len() * 6;
            let f = amount(text, width);
            assert_eq!((width_of(f, text), f.line_height()), (width, 8));
            for c in text.bytes() {
                assert_eq!(pixels(f, c).contains(&INK), c != b' ');
            }
            assert_eq!(amount(text, width - 1).advance(b'0'), 4);
        }
        assert_eq!(amount("1 other", 126).advance(b'0'), 4);
    }
}
