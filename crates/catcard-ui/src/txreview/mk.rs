//! One OLED destination at a time, with a second page for long addresses.
use super::amount::amount;
use super::{Note, Output, Page, PathWarnings, Screen, Summary, pages};
use crate::Key;
use crate::canvas::{Canvas, INK, PAPER};
use crate::face::Face;
use crate::icons::draw_key_hint;
use crate::mk::{CANCEL, CONFIRM, FONTS};
use crate::text::{draw_text, draw_text_in, width_of, wrap};
use core::fmt::{self, Write};
use heapless::String;

pub fn review(
    summary: &Summary<'_>,
    notes: &[Note<'_>],
    load: impl FnMut(usize) -> Option<Output>,
    show: impl FnMut(Screen<'_>) -> Option<Key>,
) -> bool {
    pages::<1, 1>(summary, notes, load, show)
}

// Sixteen characters per row. Split at a row boundary so that even
// the longest address (90 characters) fits on two three-row pages.
pub(super) fn split_at(o: &Output) -> Option<usize> {
    match o.address.len() {
        0..=48 => None,
        49..=64 => Some(32),
        _ => Some(48),
    }
}

struct Panel<'a>(&'a mut dyn Canvas);

impl Panel<'_> {
    fn text(&mut self, f: &dyn Face, x: usize, y: usize, s: &str) -> fmt::Result {
        if !s.bytes().all(|b| (32..=126).contains(&b))
            || x + width_of(f, s) > 128
            || y + f.line_height() > 56
        {
            return Err(fmt::Error);
        }
        draw_text(self.0, f, x, y, s);
        Ok(())
    }

    // Two pixels between columns and at least one at each edge, even
    // for "Change 2/2" beside a 14-character BTC amount.
    fn fits(label: &str, face: &dyn Face, value: &str) -> bool {
        width_of(FONTS.small, label) + width_of(face, value) <= 124
    }

    fn row(&mut self, y: usize, label: &str, face: &dyn Face, value: &str) -> fmt::Result {
        if !Self::fits(label, face, value) {
            return Err(fmt::Error);
        }
        let w = width_of(face, value);
        let margin = if width_of(FONTS.small, label) + w > 120 {
            1
        } else {
            2
        };
        let dy = (face.line_height() - FONTS.small.line_height()) / 2;
        self.text(FONTS.small, margin, y + dy, label)?;
        self.text(face, 128 - margin - w, y, value)
    }

    fn flag(&mut self, y: usize, s: &str) {
        let w = width_of(FONTS.small, s);
        self.0.fill_rect(124 - w, y, w + 4, 8, INK);
        draw_text_in(self.0, FONTS.small, 126 - w, y + 1, s, PAPER);
    }

    fn totals(
        &mut self,
        s: &Summary<'_>,
        sign: bool,
        paths: PathWarnings,
        warning: bool,
    ) -> fmt::Result {
        let all = s.change_outputs == s.outputs;
        let name = if all { "Amount" } else { "Send" };
        let labelled = Self::fits(name, FONTS.body, s.amount);
        let head = match (sign, all) {
            (true, true) => "SIGN TO SELF?",
            (true, false) => "SIGN PAYMENT?",
            (false, true) => "TO SELF",
            (false, false) if labelled => "REVIEW PAYMENT",
            (false, false) => "SENDING",
        };
        self.text(FONTS.small, 2, 1, head)?;
        match &s.fee {
            None => self.flag(0, "FEE UNKNOWN"),
            Some(f) if f.high => self.flag(0, "HIGH FEE"),
            _ => {}
        }
        if labelled {
            self.row(8, name, FONTS.body, s.amount)?;
        } else if width_of(FONTS.body, s.amount) <= 126 {
            self.text(FONTS.body, 2, 8, s.amount)?;
        } else {
            self.text(amount(s.amount, 126), 2, 12, s.amount)?;
        }
        let mut label = String::<40>::new();
        let alert = paths != PathWarnings::None || warning;
        let mut change_y = 34;
        if let Some(fee) = &s.fee {
            write!(label, "Fee {}", fee.share)?;
            let face = amount(fee.amount, 124 - width_of(FONTS.small, "Fee"));
            // Stack the label and percentage beside the full-size fee.
            // Leave two pixels between columns and two at either edge.
            let caption = width_of(FONTS.small, fee.share).max(width_of(FONTS.small, "Fee"));
            if caption + width_of(FONTS.body, fee.amount) <= 122 {
                self.text(FONTS.small, 2, 22, "Fee")?;
                self.text(FONTS.small, 2, 29, fee.share)?;
                self.row(22, "", FONTS.body, fee.amount)?;
                change_y = 36;
            } else if Self::fits(&label, face, fee.amount) {
                self.row(24, &label, face, fee.amount)?;
            } else {
                // In the densest case there are 34 rows above the footer:
                // fee (8), share (6), change (8), counts (6), warning (6).
                change_y = 36;
                self.row(22, "Fee", face, fee.amount)?;
                self.row(30, "", FONTS.small, fee.share)?;
            }
        } else {
            self.row(25, "Fee cap", FONTS.small, "NOT CHECKED")?;
        }
        if !all && s.change_outputs > 0 {
            let face = amount(s.change, 124 - width_of(FONTS.small, "Back"));
            let name = if Self::fits("Change", face, s.change) {
                "Change"
            } else {
                "Back"
            };
            self.row(change_y, name, face, s.change)?;
        }
        label.clear();
        write!(label, "Sign {}/{} inputs", s.signing, s.inputs)?;
        let mut count = String::<24>::new();
        write!(
            count,
            "{} output{}",
            s.outputs,
            if s.outputs == 1 { "" } else { "s" }
        )?;
        if label.len() + count.len() > 30 {
            label.clear();
            count.clear();
            write!(label, "In {}/{}", s.signing, s.inputs)?;
            write!(count, "Out {}", s.outputs)?;
        }
        self.row(if alert { 44 } else { 46 }, &label, FONTS.small, &count)?;
        if alert {
            // Reserve a separate warning row even for an unusually long fee.
            let alert = match (paths, warning) {
                (PathWarnings::None, _) => "Check warnings",
                (_, true) => "Path + warnings",
                _ => "Unusual path",
            };
            self.text(FONTS.small, 2, 50, alert)?;
        }
        Ok(())
    }

    fn output(&mut self, i: usize, total: usize, o: &Output, end: bool) -> fmt::Result {
        let mut label = String::<40>::new();
        write!(
            label,
            "{} {}/{}{}",
            if o.change { "Change" } else { "To" },
            i + 1,
            total,
            if o.p2pk { " P2PK" } else { "" }
        )?;
        let face = amount(&o.amount, 126);
        let separate = !Self::fits(&label, face, &o.amount);
        if separate {
            self.text(FONTS.small, 2, 0, &label)?;
            self.text(face, 2, 6, &o.amount)?;
        } else {
            self.row(1, &label, face, &o.amount)?;
        }
        if o.address.is_empty() {
            if o.p2pk {
                return Err(fmt::Error);
            }
            return self.text(FONTS.body, 2, 24, "(no address)");
        }
        let address = match split_at(o) {
            Some(at) => {
                let (head, tail) = o.address.as_str().split_at_checked(at).ok_or(fmt::Error)?;
                if end { tail } else { head }
            }
            None => o.address.as_str(),
        };
        // Centre shorter pages between the amount and the keys.
        let rows = address.len().div_ceil(16);
        let y = if separate { 14 } else { 11 } + 3usize.checked_sub(rows).ok_or(fmt::Error)? * 7;
        for (j, chunk) in address.as_bytes().chunks(4).enumerate() {
            self.text(
                FONTS.body,
                3 + (j % 4) * 31,
                y + j / 4 * 14,
                core::str::from_utf8(chunk).map_err(|_| fmt::Error)?,
            )?;
        }
        Ok(())
    }
}

pub fn draw(c: &mut dyn Canvas, screen: Screen<'_>) -> fmt::Result {
    if (c.width(), c.height()) != (128, 64) {
        return Err(fmt::Error);
    }
    c.clear();
    let mut p = Panel(c);
    let mut title = String::<40>::new();
    let mut part = None;
    match screen.page {
        Page::Overview => p.totals(screen.summary, false, PathWarnings::None, false)?,
        Page::Confirm {
            unusual, warning, ..
        } => p.totals(screen.summary, true, unusual, warning)?,
        Page::Outputs { first, pair: [o] } => {
            p.output(first, screen.summary.outputs, o, screen.address_end)?;
            if split_at(o).is_some() {
                part = Some(if screen.address_end { "2/2" } else { "1/2" });
            }
        }
        Page::Details { first, notes: [n] } => {
            write!(
                title,
                "{} {}",
                if n.warning { "WARNING" } else { "Detail" },
                first + 1
            )?;
            p.text(FONTS.small, 2, 1, &title)?;
            if !n.text.is_ascii() {
                return Err(fmt::Error);
            }
            let (lines, cut) = wrap::<_, 3>(FONTS.body, n.text, 124);
            if !cut {
                for (i, row) in lines.iter().enumerate() {
                    p.text(FONTS.body, 2, 11 + 14 * i, row)?;
                }
            } else {
                let (lines, cut) = wrap::<_, 5>(FONTS.small, n.text, 124);
                if cut {
                    return Err(fmt::Error);
                }
                for (i, row) in lines.iter().enumerate() {
                    p.text(FONTS.small, 2, 11 + 9 * i, row)?;
                }
            }
        }
        Page::Path { index, unusual, .. } => {
            write!(title, "Unusual change path #{}", index + 1)?;
            p.text(FONTS.small, 2, 0, &title)?;
            p.text(FONTS.small, 2, 9, unusual.reason)?;
            for (i, chunk) in unusual.path.as_bytes().chunks(30).enumerate() {
                p.text(
                    FONTS.small,
                    2,
                    20 + i * 7,
                    core::str::from_utf8(chunk).map_err(|_| fmt::Error)?,
                )?;
            }
        }
        _ => return Err(fmt::Error),
    }
    let f = FONTS.small;
    draw_key_hint(c, f, 2, 58, CANCEL, "cancel");
    if let Some(part) = part {
        draw_text(c, f, 39, 58, "5 back");
        draw_text(c, f, 70, 58, part);
    } else if screen.back {
        draw_text(c, f, 48, 58, "5 back");
    }
    draw_key_hint(
        c,
        f,
        119 - width_of(f, screen.next),
        58,
        CONFIRM,
        screen.next,
    );
    Ok(())
}
