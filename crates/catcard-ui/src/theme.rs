//! Q1 text colours occupy unused palette entries. All are visible on one-bit displays.
pub use crate::canvas::INK;
use crate::canvas::Level;
use crate::st7789::{AMBER, BLACK, SLATE, rgb565};

/// Labels, captions and hints: present, readable, quieter than the content.
pub const SECONDARY: Level = 10;
/// A line that divides a page: under a title, between parts.
pub const RULE: Level = 11;
/// Light grey for empty PIN slots and change.
pub const SLOT: Level = 12;
/// The one thing on a page that must not be missed: tries running out.
pub const ACCENT: Level = 13;

/// Q1 selection and payment highlights use the bootloader's amber.
pub const FOCUS: Level = 14;

const SECONDARY_RGB: u16 = rgb565(22, 44, 22);
const RULE_RGB: u16 = rgb565(8, 16, 8);
/// `#C8C8C8`: on white, a place rather than a mark.
const SLOT_RGB: u16 = rgb565(0xC8 >> 3, 0xC8 >> 2, 0xC8 >> 3);
/// The cats' orange, the same entry the menu icons use (`menuicons::PALETTE[7]`).
const ACCENT_RGB: u16 = crate::art::menuicons::PALETTE[7];

/// Share the background and text colours across the two content palettes.
const fn with_roles(base: [u16; 16]) -> [u16; 16] {
    let mut p = base;
    // Icon pixels at index zero are transparent. Leave all drawn colours intact.
    p[0] = BLACK;
    p[SECONDARY as usize] = SECONDARY_RGB;
    p[RULE as usize] = RULE_RGB;
    p[SLOT as usize] = SLOT_RGB;
    p[ACCENT as usize] = ACCENT_RGB;
    p[FOCUS as usize] = AMBER[15];
    p
}

/// Lists and documents: [`SLATE`] with the roles in place of five of its steps.
///
/// Nothing drew those steps as a ramp -- the faces are one bit, so text never lands
/// between ink and paper -- and the levels screens did use as greys (the scrollbar's
/// track at 4, the help strip's label at 9) are below them.
pub const LIST: [u16; 16] = with_roles(SLATE);

/// Typing screens, approvals and the icon grid: the icons' palette with the roles in its
/// unused entries. The art draws in 1 to 9 and 15; 10 to 14 were black and unused.
pub const PAGE: [u16; 16] = with_roles(crate::art::menuicons::PALETTE);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::art::menuicons::PALETTE;

    /// A role means one colour, whichever page it is drawn on.
    #[test]
    fn both_palettes_agree_on_every_role() {
        for role in [SECONDARY, RULE, SLOT, ACCENT, FOCUS, INK] {
            assert_eq!(LIST[role as usize], PAGE[role as usize], "level {role}");
        }
        // And the background is the same colour, so moving between them is not a flash.
        assert_eq!(LIST[0], PAGE[0]);
        assert_eq!(PAGE[0], BLACK);
    }

    /// The roles took only levels the art leaves free.
    #[test]
    fn the_art_keeps_its_colours() {
        for i in (1..10).chain([15]) {
            assert_eq!(PAGE[i], PALETTE[i], "art level {i}");
        }
        for (i, &c) in PALETTE.iter().enumerate().take(15).skip(10) {
            assert_eq!(c, 0, "level {i} was in use by the art");
        }
    }

    /// Every role lights on the OLED, which lights a level of 8 or more.
    #[test]
    fn every_role_draws_on_one_bit() {
        for role in [SECONDARY, RULE, SLOT, ACCENT, FOCUS] {
            assert!(role >= 8);
        }
    }
}
