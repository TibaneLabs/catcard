//! Q1 display conventions shared by the firmware and the host screen renderer.

use crate::canvas::{Canvas, Inset, Level, PAPER};
use crate::icons::KeyMark;
use crate::scroll::{self, Fonts, ScrollView, Size};
use crate::st7789::WIDTH;

/// Reserved status rows, including the separator.
pub const BAR_H: usize = 16;
pub const STRIP_INK: Level = crate::theme::SECONDARY;
// Q1 labels match the printed keys. Source: hw-reference/gpio-peripherals.md §Q/Q1 [C].
pub const CONFIRM: KeyMark = KeyMark::Word("ENTER");
pub const CANCEL: KeyMark = KeyMark::Word("CANCEL");

/// The body and title use the same large face. Small text fits dense values.
pub const FONTS: Fonts<'static> = Fonts {
    title: &crate::font::peep10x20::FONT,
    body: &crate::font::peep10x20::FONT,
    small: &crate::font::peep7x14::FONT,
    gap: 2,
    margin: 6,
    colour: true,
    scrollbar: 6,
};

/// The computer can request multiple samples during this pairing.
pub fn rng_approval() -> crate::approval::Approval<'static> {
    crate::approval::Approval {
        head: "Share RNG samples?",
        art: Some(&crate::art::menuicons::ANALYZE_RNG),
        main: "Raw random bytes for the paired computer",
        small: &[
            "No seed or keys. No wallet uses these bytes.",
            "Your choice lasts for this session.",
        ],
        yes: (CONFIRM, "share"),
        no: (CANCEL, "refuse"),
    }
}

/// Write a label and right-aligned value in the fixed-pitch review or menu
/// face. Always keep both strings whole, even when the result needs wrapping.
pub fn columns(
    out: &mut impl core::fmt::Write,
    label: &str,
    value: &str,
    size: Size,
) -> core::fmt::Result {
    let cols = scroll::text_cols(&FONTS, size, WIDTH);
    let width = cols.saturating_sub(label.len() + 1);
    write!(out, "{label} {value:>width$}")
}

/// Use the same warning colour in reviews and lists.
pub const REVIEW_PALETTE: [u16; 16] = crate::theme::LIST;

/// Draw the review inside the content area, keeping its actions fixed at the
/// foot. The resulting viewport also governs which action ENTER will take.
pub fn review<C: Canvas + ?Sized>(canvas: &mut C, view: &mut ScrollView<'_>, at_end: &str) {
    let foot = crate::approval::answers_height(&FONTS, CONFIRM, CANCEL);
    let (w, top) = (canvas.width(), canvas.height().saturating_sub(foot));
    view.set_height(top);
    scroll::render(&mut Inset::band(canvas, 0, foot), view);
    canvas.fill_rect(0, top, w, foot, PAPER);
    let enter = if view.at_end() { at_end } else { "more" };
    crate::approval::draw_answers(canvas, &FONTS, top, (CONFIRM, enter), (CANCEL, "reject"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::Gray320x240;
    use crate::scroll::Line;
    use crate::st7789::HEIGHT;

    #[test]
    fn columns_align_short_values_and_keep_long_ones() {
        for size in [Size::Body, Size::Small] {
            let mut row = String::new();
            columns(&mut row, "Sending", "0.01 BTC", size).unwrap();
            assert_eq!(row.len(), scroll::text_cols(&FONTS, size, WIDTH));
            assert!(row.starts_with("Sending "));
            assert!(row.ends_with(" 0.01 BTC"));
            let amount = "1".repeat(60);
            row.clear();
            columns(&mut row, "Fee", &amount, size).unwrap();
            assert_eq!(row, format!("Fee {amount}"));
        }
    }

    #[test]
    fn review_reserves_the_footer_and_colours_wrapped_warnings() {
        assert_eq!(BAR_H, crate::statusbar::height(FONTS.small));
        let mut fb = Gray320x240::new();
        let mut panel = Inset::new(&mut fb, BAR_H);
        // Ten rows fit without the footer, but require paging with it.
        let lines = [Line::body("A warning which needs more than one row")
            .warning()
            .wrapped(); 5];
        let mut view = ScrollView::build(&lines, WIDTH, HEIGHT - BAR_H, FONTS);
        assert!(view.at_end());
        review(&mut panel, &mut view, "sign");
        assert!(!view.at_end());
        let top = panel.height() - crate::approval::answers_height(&FONTS, CONFIRM, CANCEL);
        for row in [0, 1] {
            let start = row * (FONTS.body.line_height() + FONTS.gap);
            assert!(
                (start..start + FONTS.body.line_height())
                    .any(|y| (0..WIDTH).any(|x| panel.get(x, y) == scroll::WARNING))
            );
        }
        let footer = |c: &Inset<'_, Gray320x240>| {
            let mut pixels = Vec::new();
            for y in top..c.height() {
                pixels.extend((0..WIDTH).map(|x| c.get(x, y)));
            }
            pixels
        };
        let more = footer(&panel);
        view.set_off(view.max_off());
        review(&mut panel, &mut view, "next page");
        assert!(view.at_end());
        let next = footer(&panel);
        review(&mut panel, &mut view, "sign");
        let sign = footer(&panel);
        assert!(more != next && more != sign && next != sign);
    }
}
