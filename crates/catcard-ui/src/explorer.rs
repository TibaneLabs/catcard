//! Address controls for the non-scrolling Mk explorer.
use crate::canvas::{Canvas, INK};
use crate::icons;
use crate::mk::{CANCEL, CONFIRM, FONTS};
use crate::text::{centred, draw_text, width_of};
fn center(c: &mut impl Canvas, y: usize, s: &str, big: bool) {
    let f = if big { FONTS.body } else { FONTS.small };
    debug_assert!(width_of(f, s) <= 128);
    draw_text(c, f, centred(f, s, 128), y, s);
}

/// The arrows move between addresses and types, so this page cannot
/// scroll. Reserve the bottom row for actions even on a fixed account.
pub struct Explorer<'a> {
    pub title: &'a str,
    pub format: Option<&'a str>,
    pub path: &'a str,
    pub address: &'a str,
    pub types: bool,
    pub accounts: bool,
    /// None for chains without a change branch.
    pub change: Option<bool>,
    pub export: Option<&'static str>,
}

impl Explorer<'_> {
    pub fn draw(&self, c: &mut impl Canvas) {
        c.clear();
        let f = FONTS.small;
        if let Some(format) = self.format {
            center(c, 0, self.title, false);
            center(c, 7, format, false);
        } else {
            center(c, 0, self.title, width_of(FONTS.title, self.title) <= 128);
        }
        crate::widgets::draw_path(c, f, 14, self.path, INK);
        center(c, 21, self.address, true);
        let mut row = |y, left: &str, right: &str| {
            let x = 126 - width_of(f, right);
            debug_assert!(2 + width_of(f, left) + 4 <= x);
            draw_text(c, f, 2, y, left);
            draw_text(c, f, x, y, right);
        };
        row(
            35,
            "up/down addr",
            if self.types { "left/right type" } else { "" },
        );
        row(
            42,
            if self.accounts { "1/3 account" } else { "" },
            match self.change {
                Some(false) => "0 change chain",
                Some(true) => "0 receive chain",
                None => "",
            },
        );
        row(
            49,
            if self.accounts { "2 set account" } else { "" },
            "4 set index",
        );
        icons::draw_key_hint(c, f, 2, 58, CONFIRM, "QR");
        if let Some(export) = self.export {
            center(c, 58, export, false);
        }
        icons::draw_key_hint(
            c,
            f,
            126 - icons::key_hint_width(f, CANCEL, "back"),
            58,
            CANCEL,
            "back",
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mono128x64;
    #[test]
    fn explorer_keeps_actions_in_view_without_scrolling() {
        let f = FONTS.small;
        for (fixed, export) in [
            (false, Some("6 to card")),
            (false, Some("6 export")),
            (true, Some("6 NFC")),
            (true, None),
        ] {
            let mut fb = Mono128x64::new();
            Explorer {
                title: "Native segwit",
                format: None,
                path: "m/84h/1h/2147483647h/0/2147483647",
                address: "tb1qw50...000000",
                types: true,
                accounts: !fixed,
                change: Some(fixed),
                export,
            }
            .draw(&mut fb);
            let mut expected = Mono128x64::new();
            if !fixed {
                draw_text(&mut expected, f, 2, 49, "2 set account");
            }
            draw_text(&mut expected, f, 82, 49, "4 set index");
            icons::draw_key_hint(&mut expected, f, 2, 58, CONFIRM, "QR");
            if let Some(text) = export {
                center(&mut expected, 58, text, false);
            }
            icons::draw_key_hint(&mut expected, f, 103, 58, CANCEL, "back");
            for y in 49..64 {
                for x in 0..128 {
                    assert_eq!(fb.get(x, y), expected.get(x, y), "{export:?} at {x},{y}");
                }
            }
        }
    }

    #[test]
    fn qr_gains_a_second_pixel_per_module_without_dropping_address_text() {
        let fit =
            crate::widgets::qr_text_fit((FONTS.body, FONTS.small), 1, 25, 42, 128, 64).unwrap();
        assert_eq!((fit.scale, fit.quiet, fit.blocks), (2, 3, 3));
        assert!(fit.text_x >= fit.qr_x + 62);
    }
}
