//! OLED-only numerals. Keep the shared BDF conversions and Q1 faces unchanged.
use crate::canvas::{INK, Level, PAPER};
use crate::face::Face;
use crate::font::peep7x14;

/// The 7×14 face with four replacement digits. Six bits per row,
/// with the same left bearing and baseline as the surrounding text.
pub(crate) struct Body;

impl Face for Body {
    fn line_height(&self) -> usize {
        14
    }
    fn advance(&self, _: u8) -> usize {
        7
    }

    fn coverage(&self, c: u8, x: usize, y: usize) -> Level {
        let rows: &[u8; 10] = match c {
            b'0' => &[30, 33, 33, 35, 37, 41, 49, 33, 33, 30],
            b'7' => &[63, 1, 2, 2, 4, 30, 8, 8, 16, 16],
            b'8' => &[12, 18, 18, 18, 12, 18, 33, 33, 33, 30],
            b'9' => &[30, 33, 33, 33, 33, 31, 1, 2, 4, 24],
            _ => return peep7x14::FONT.coverage(c, x, y),
        };
        if (1..=6).contains(&x) && (1..=10).contains(&y) && rows[y - 1] & (64 >> x) != 0 {
            INK
        } else {
            PAPER
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixels(face: &dyn Face, c: u8) -> Vec<Level> {
        (0..face.line_height())
            .flat_map(|y| (0..face.advance(c)).map(move |x| face.coverage(c, x, y)))
            .collect()
    }

    #[test]
    fn only_the_four_mk_digits_change_in_the_body_face() {
        for c in b' '..=b'~' {
            assert_eq!(
                pixels(&Body, c) != pixels(&peep7x14::FONT, c),
                b"0789".contains(&c),
                "{c}"
            );
        }
        let f = &Body;
        for c in b'0'..=b'9' {
            let bits = pixels(f, c);
            assert!(bits.contains(&INK));
            for other in b'0'..c {
                assert_ne!(bits, pixels(f, other));
            }
        }
    }
}
