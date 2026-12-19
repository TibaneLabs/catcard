//! Bitcoin review. Each step shows one OLED output or a pair on Q1.
//! Path warnings follow the affected group. Only a fresh confirmation
//! on the final totals can approve.
mod amount;
pub mod mk;
use core::fmt::{self, Write};
use heapless::String;

use crate::Key;
use crate::canvas::{Canvas, INK, Level, PAPER};
use crate::face::Face;
use crate::q1::FONTS;
use crate::text::{draw_text_in, width_of, wrap};
pub use crate::theme::LIST as PALETTE;
use crate::theme::{ACCENT, FOCUS, RULE, SECONDARY, SLOT as CHANGE};

const W: usize = 320;
const FOOT: usize = 195;
const PAD: usize = 10;
const RIGHT: usize = W - PAD;

pub struct Summary<'a> {
    /// Sent externally, or returned when every output is change.
    pub amount: &'a str,
    pub change: &'a str,
    pub inputs: usize,
    pub signing: usize,
    pub outputs: usize,
    pub change_outputs: usize,
    pub fee: Option<Fee<'a>>,
}

/// Round the displayed percentage up so that a nonzero fee cannot read as zero.
/// The wallet checks policy separately. A zero denominator uses its fallback.
pub fn fee_share(
    fee: u64,
    base: u64,
    whole: u32,
    out: &mut impl core::fmt::Write,
) -> core::fmt::Result {
    if base == 0 {
        return write!(out, "{whole}%");
    }
    let hundredths = (u128::from(fee) * 10_000).div_ceil(u128::from(base));
    write!(out, "{}.{:02}%", hundredths / 100, hundredths % 100)
}

pub struct Fee<'a> {
    pub amount: &'a str,
    pub share: &'a str,
    pub high: bool,
}

pub struct Note<'a> {
    pub text: &'a str,
    pub warning: bool,
}

pub struct Output {
    pub amount: String<32>,
    pub address: String<90>,
    pub change: bool,
    pub p2pk: bool,
    pub unusual: Option<Unusual>,
}

pub struct Unusual {
    pub path: String<145>,
    pub reason: &'static str,
}

/// Track the first flagged output and whether others were seen. Rereading
/// the same pair does not count a warning twice.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PathWarnings {
    None,
    One(usize),
    Several { first: usize },
}

#[derive(Clone, Copy)]
pub enum Page<'a> {
    Overview,
    Details {
        first: usize,
        notes: &'a [Note<'a>],
    },
    Outputs {
        first: usize,
        pair: &'a [Output],
    },
    Path {
        index: usize,
        output: &'a Output,
        unusual: &'a Unusual,
    },
    Confirm {
        unusual: PathWarnings,
        warning: bool,
        destination: Option<&'a str>,
    },
}

#[derive(Clone, Copy)]
pub struct Screen<'a> {
    pub summary: &'a Summary<'a>,
    pub page: Page<'a>,
    pub back: bool,
    address_end: bool,
    next: &'static str,
}

// The callback must draw the whole screen and wait for release before taking
// another key. Failure to load or display any part of the review is a refusal.
pub fn review(
    summary: &Summary<'_>,
    notes: &[Note<'_>],
    load: impl FnMut(usize) -> Option<Output>,
    show: impl FnMut(Screen<'_>) -> Option<Key>,
) -> bool {
    pages::<2, 3>(summary, notes, load, show)
}

fn pages<const OUTPUTS: usize, const NOTES: usize>(
    summary: &Summary<'_>,
    notes: &[Note<'_>],
    mut load: impl FnMut(usize) -> Option<Output>,
    mut show: impl FnMut(Screen<'_>) -> Option<Key>,
) -> bool {
    if summary.outputs == 0 || summary.change_outputs > summary.outputs {
        return false;
    }
    let intro = OUTPUTS == 1
        || summary.outputs > 2
        || !notes.is_empty()
        || summary.fee.as_ref().is_none_or(|f| f.high);
    let mut overview = intro;
    let mut detail = 0;
    let mut first = 0;
    let mut unusual = PathWarnings::None;
    // At most two output records are needed, regardless of transaction size.
    let mut pair = heapless::Vec::<Output, OUTPUTS>::new();
    let mut loaded = None;
    let mut path = None;
    let mut rewind = false;
    let mut address_end = false;
    loop {
        let final_page = first == summary.outputs;
        let (page, back, next) = if overview {
            (
                Page::Overview,
                false,
                if notes.is_empty() {
                    "outputs"
                } else {
                    "details"
                },
            )
        } else if detail < notes.len() {
            let end = (detail + NOTES).min(notes.len());
            (
                Page::Details {
                    first: detail,
                    notes: &notes[detail..end],
                },
                true,
                if end == notes.len() {
                    "outputs"
                } else {
                    "next"
                },
            )
        } else if final_page {
            (
                Page::Confirm {
                    unusual,
                    warning: notes.iter().any(|n| n.warning),
                    // Repeat an address only when the entire transaction fits in
                    // this pair and exactly one output accounts for the headline.
                    destination: match pair.as_slice() {
                        [o] => Some(o),
                        [a, b] if summary.outputs == 2 && a.change != b.change => {
                            Some(if a.change { b } else { a })
                        }
                        _ => None,
                    }
                    .filter(|o| {
                        summary.outputs <= OUTPUTS && !o.p2pk && (1..=64).contains(&o.address.len())
                    })
                    .map(|o| o.address.as_str()),
                },
                true,
                "sign",
            )
        } else {
            if loaded != Some(first) {
                pair.clear();
                for i in first..(first + OUTPUTS).min(summary.outputs) {
                    let Some(output) = load(i) else { return false };
                    if output.unusual.is_some() {
                        unusual = match unusual {
                            PathWarnings::None => PathWarnings::One(i),
                            PathWarnings::One(first) if i != first => {
                                PathWarnings::Several { first }
                            }
                            other => other,
                        };
                    }
                    if pair.push(output).is_err() {
                        return false;
                    }
                }
                loaded = Some(first);
            }
            if rewind {
                path = pair.iter().rposition(|o| o.unusual.is_some());
            }
            let next = if first + pair.len() == summary.outputs {
                "summary"
            } else {
                "next"
            };
            if let Some(i) = path {
                let output: &Output = &pair[i];
                let Some(alert) = &output.unusual else {
                    return false;
                };
                (
                    Page::Path {
                        index: first + i,
                        output,
                        unusual: alert,
                    },
                    true,
                    if pair[i + 1..].iter().any(|o| o.unusual.is_some()) {
                        "warning"
                    } else {
                        next
                    },
                )
            } else {
                (
                    Page::Outputs { first, pair: &pair },
                    first > 0 || intro,
                    if pair.iter().any(|o| o.unusual.is_some()) {
                        "warning"
                    } else {
                        next
                    },
                )
            }
        };
        // An OLED destination may take two steps. Going backwards lands
        // on its last step, including when returning from a path warning.
        let split = OUTPUTS == 1
            && matches!(page, Page::Outputs { pair: [o], .. } if mk::split_at(o).is_some());
        if rewind {
            address_end = split;
            rewind = false;
        }
        let more = split && !address_end;
        match show(Screen {
            summary,
            page,
            back,
            address_end,
            next: if more { "more" } else { next },
        }) {
            None | Some(Key::Cancel) => return false,
            Some(Key::Digit(7 | 9)) if OUTPUTS == 1 => {}
            Some(Key::Digit(5)) if address_end => address_end = false,
            Some(Key::Confirm | Key::Digit(8)) if more => address_end = true,
            Some(Key::Digit(5) | Key::Digit(7)) if back => {
                if let Some(i) = path {
                    path = pair[..i].iter().rposition(|o| o.unusual.is_some());
                    address_end = OUTPUTS == 1 && mk::split_at(&pair[i]).is_some();
                } else if first > 0 {
                    first = (first - 1) / OUTPUTS * OUTPUTS;
                    rewind = true;
                } else if detail > 0 {
                    detail = (detail - 1) / NOTES * NOTES;
                } else {
                    overview = true;
                }
            }
            Some(Key::Confirm) if matches!(page, Page::Confirm { .. }) => return true,
            Some(Key::Confirm | Key::Digit(8) | Key::Digit(9)) if !final_page => {
                address_end = false;
                if overview {
                    overview = false;
                } else if detail < notes.len() {
                    detail = (detail + NOTES).min(notes.len());
                } else {
                    let from = path.map_or(0, |i| i + 1);
                    path = (from..pair.len()).find(|&i| pair[i].unusual.is_some());
                    if path.is_none() {
                        first += pair.len();
                    }
                }
            }
            _ => {}
        }
    }
}

/// Double the small face when the amount and its unit fit on one line.
struct Double;
impl Face for Double {
    fn line_height(&self) -> usize {
        28
    }
    fn advance(&self, _: u8) -> usize {
        14
    }
    fn coverage(&self, ch: u8, x: usize, y: usize) -> Level {
        FONTS.small.coverage(ch, x / 2, y / 2)
    }
}

struct Panel<'a>(&'a mut dyn Canvas);

impl Panel<'_> {
    fn text(&mut self, x: usize, y: usize, face: &dyn Face, text: &str, ink: Level) -> fmt::Result {
        if !text.bytes().all(|b| (32..=126).contains(&b))
            || x + width_of(face, text) > RIGHT
            || y + face.line_height() > FOOT
        {
            return Err(fmt::Error);
        }
        draw_text_in(self.0, face, x, y, text, ink);
        Ok(())
    }

    fn header(&mut self, title: &str, detail: &str, colour: Level) -> fmt::Result {
        let right = RIGHT.saturating_sub(width_of(FONTS.small, detail));
        if PAD + width_of(FONTS.body, title) + 6 > right {
            return Err(fmt::Error);
        }
        self.text(PAD, 4, FONTS.body, title, INK)?;
        self.text(right, 7, FONTS.small, detail, colour)?;
        self.0.fill_rect(PAD, 28, RIGHT - PAD, 1, RULE);
        Ok(())
    }

    fn fact(&mut self, y: usize, label: &str, value: &str, warn: bool) -> fmt::Result {
        let x = RIGHT.saturating_sub(width_of(FONTS.small, value));
        if PAD + width_of(FONTS.small, label) + 7 > x {
            return Err(fmt::Error);
        }
        self.text(
            PAD,
            y,
            FONTS.small,
            label,
            if warn { ACCENT } else { SECONDARY },
        )?;
        self.text(x, y, FONTS.small, value, if warn { ACCENT } else { INK })
    }

    fn warning(&mut self, y: usize, text: &str) -> fmt::Result {
        self.0
            .fill_rect(PAD - 6, y, 2, FONTS.small.line_height(), ACCENT);
        self.text(PAD, y, FONTS.small, text, ACCENT)
    }

    fn summary(
        &mut self,
        s: &Summary<'_>,
        confirm: bool,
        unusual: PathWarnings,
        warning: bool,
        destination: Option<&str>,
    ) -> fmt::Result {
        let internal = s.outputs == s.change_outputs;
        let mut buf = String::<48>::new();
        write!(
            buf,
            "{} output{}",
            s.outputs,
            if s.outputs == 1 { "" } else { "s" }
        )?;
        self.header(
            if confirm {
                "Sign transaction?"
            } else {
                "Review transaction"
            },
            &buf,
            INK,
        )?;
        buf.clear();
        match s.outputs - s.change_outputs {
            0 => buf.write_str("Back to this wallet")?,
            1 => buf.write_str("Sending")?,
            n => write!(buf, "Sending to {n} outputs")?,
        }
        self.text(PAD, 36, FONTS.small, &buf, INK)?;
        let font = if width_of(&Double, s.amount) <= RIGHT - PAD {
            &Double as &dyn Face
        } else {
            FONTS.body
        };
        self.text(PAD, 52, font, s.amount, FOCUS)?;
        let y = if let Some(address) =
            destination.filter(|_| unusual == PathWarnings::None && !warning)
        {
            self.address(81, address, false, false, INK)?;
            119
        } else {
            94
        };
        self.0.fill_rect(PAD, y - 7, RIGHT - PAD, 1, RULE);
        if let Some(fee) = &s.fee {
            self.fact(
                y,
                if fee.high { "High fee" } else { "Network fee" },
                fee.amount,
                fee.high,
            )?;
            self.fact(y + 18, "Fee share", fee.share, fee.high)?;
        } else {
            self.fact(y, "Network fee", "UNKNOWN", true)?;
            self.fact(y + 18, "Fee cap", "Not checked", true)?;
        }
        if internal {
            self.fact(y + 36, "External outputs", "None", false)?;
        } else if s.change_outputs == 0 {
            self.fact(y + 36, "Change", "None", false)?;
        } else {
            buf.clear();
            write!(buf, "Change ({})", s.change_outputs)?;
            self.fact(y + 36, &buf, s.change, false)?;
        }
        buf.clear();
        write!(buf, "{} of {}", s.signing, s.inputs)?;
        self.fact(y + 54, "Inputs to sign", &buf, false)?;
        buf.clear();
        match unusual {
            PathWarnings::None => {}
            PathWarnings::One(i) => write!(buf, "Unusual change #{}", i + 1)?,
            PathWarnings::Several { first } => write!(buf, "Unusual change #{} + more", first + 1)?,
        }
        if warning {
            if buf.is_empty() {
                buf.write_str("Review transaction warnings")?;
            } else {
                buf.write_str(" / warnings")?;
            }
        }
        if !buf.is_empty() {
            self.warning(173, &buf)?;
        }
        Ok(())
    }

    fn output(&mut self, y: usize, index: usize, o: &Output, solo: bool) -> fmt::Result {
        let warn = o.unusual.is_some();
        let ink = if warn {
            ACCENT
        } else if o.change {
            CHANGE
        } else {
            FOCUS
        };
        let mut label = String::<32>::new();
        let kind = if o.change { "CHANGE" } else { "PAY" };
        write!(
            label,
            "{kind} #{}{}",
            index + 1,
            if warn { " !" } else { "" }
        )?;
        let amount = o.amount.as_str();
        if width_of(FONTS.small, &label) + 15 + width_of(FONTS.small, amount) > RIGHT - PAD {
            label.clear();
            write!(label, "{kind}#{}{}", index + 1, if warn { "!" } else { "" })?;
        }
        let width = width_of(FONTS.small, &label) + 10;
        let font = if PAD + width + 5 + width_of(FONTS.body, amount) <= RIGHT {
            FONTS.body
        } else {
            FONTS.small
        };
        let x = RIGHT.saturating_sub(width_of(font, amount));
        if x < PAD + width + 5 {
            return Err(fmt::Error);
        }
        self.0.fill_rect(PAD, y + 1, width, 18, ink);
        self.text(PAD + 5, y + 3, FONTS.small, &label, PAPER)?;
        self.text(x, y, font, amount, if o.change { CHANGE } else { INK })?;
        let top = y + if solo { 34 } else { 25 };
        if o.address.is_empty() {
            return self.text(
                PAD,
                top,
                FONTS.body,
                if o.p2pk {
                    "P2PK (no key)"
                } else {
                    "No address"
                },
                INK,
            );
        }
        let big = !o.p2pk && (solo || o.address.len() <= 48);
        self.address(
            top,
            &o.address,
            o.p2pk,
            big,
            if o.change { CHANGE } else { INK },
        )
    }

    fn address(
        &mut self,
        top: usize,
        address: &str,
        p2pk: bool,
        big: bool,
        ink: Level,
    ) -> fmt::Result {
        if !address.is_ascii() {
            return Err(fmt::Error);
        }
        let (face, cols) = if big {
            (FONTS.body, 24)
        } else {
            (FONTS.small, if p2pk { 28 } else { 32 })
        };
        let mut row = String::<48>::new();
        for (i, chunk) in address.as_bytes().chunks(cols).enumerate() {
            row.clear();
            if i == 0 && p2pk {
                row.push_str("P2PK ").map_err(|_| fmt::Error)?;
            }
            for (j, group) in chunk.chunks(4).enumerate() {
                if j != 0 {
                    row.write_char(' ')?;
                }
                row.write_str(core::str::from_utf8(group).map_err(|_| fmt::Error)?)?;
            }
            self.text(PAD, top + i * face.line_height(), face, &row, ink)?;
        }
        Ok(())
    }

    fn footer(&mut self, back: bool, next: &str) {
        let c = &mut *self.0;
        c.fill_rect(0, FOOT, W, 1, RULE);
        let f = FONTS.small;
        if back {
            // Up arrow, the same control used to reread an earlier output.
            for i in 0..5 {
                c.fill_rect(14 - i, 205 + i, 2 * i + 1, 1, SECONDARY);
            }
            c.fill_rect(14, 209, 1, 6, SECONDARY);
            draw_text_in(c, f, 24, 203, "back", CHANGE);
        }
        let x = if back { 70 } else { PAD };
        draw_text_in(c, f, x, 203, "CANCEL reject", CHANGE);
        let x = RIGHT - 45 - 7 - width_of(f, next);
        c.fill_rect(x, 201, 45, 18, if next == "sign" { FOCUS } else { INK });
        draw_text_in(c, f, x + 5, 203, "ENTER", PAPER);
        draw_text_in(c, f, x + 52, 203, next, INK);
    }
}

impl Screen<'_> {
    /// The caller must refuse on any formatting or fit failure.
    pub fn draw(&self, c: &mut dyn Canvas) -> fmt::Result {
        if c.width() != W || c.height() != 224 {
            return Err(fmt::Error);
        }
        c.clear();
        let mut p = Panel(c);
        let mut label = String::<48>::new();
        match self.page {
            Page::Overview => p.summary(self.summary, false, PathWarnings::None, false, None)?,
            Page::Confirm {
                unusual,
                warning,
                destination,
            } => p.summary(self.summary, true, unusual, warning, destination)?,
            Page::Details { first, notes } => {
                if notes.len() == 1 {
                    write!(label, "#{}", first + 1)?;
                } else {
                    write!(label, "#{}-{}", first + 1, first + notes.len())?;
                }
                p.header("Transaction details", &label, SECONDARY)?;
                for (i, n) in notes.iter().enumerate() {
                    let (rows, cut) = wrap::<_, 3>(FONTS.small, n.text, RIGHT - PAD - 12);
                    if cut {
                        return Err(fmt::Error);
                    }
                    let y = 36 + i * 53;
                    p.0.fill_rect(
                        PAD,
                        y,
                        2,
                        rows.len() * 15,
                        if n.warning { ACCENT } else { RULE },
                    );
                    for (r, row) in rows.iter().enumerate() {
                        p.text(
                            PAD + 10,
                            y + r * 15,
                            FONTS.small,
                            row,
                            if n.warning { ACCENT } else { INK },
                        )?;
                    }
                }
            }
            Page::Outputs { first, pair } => {
                if pair.len() == 1 {
                    write!(label, "{} of {}", first + 1, self.summary.outputs)?;
                } else {
                    write!(
                        label,
                        "{}-{} of {}",
                        first + 1,
                        first + pair.len(),
                        self.summary.outputs
                    )?;
                }
                p.header(
                    if label.len() > 23 {
                        "Outputs"
                    } else {
                        "Check outputs"
                    },
                    &label,
                    INK,
                )?;
                let progress = (first + pair.len()) * (RIGHT - PAD) / self.summary.outputs;
                p.0.fill_rect(PAD, 28, progress.max(1), 2, FOCUS);
                let solo = pair.len() == 1;
                for (i, o) in pair.iter().enumerate() {
                    if i == 1 {
                        p.0.fill_rect(PAD, 112, RIGHT - PAD, 1, RULE);
                    }
                    p.output(if solo { 52 } else { 37 + i * 82 }, first + i, o, solo)?;
                }
            }
            Page::Path {
                index,
                output,
                unusual,
            } => {
                write!(label, "#{}", index + 1)?;
                p.header("Unusual change path", &label, ACCENT)?;
                p.text(PAD, 39, FONTS.body, unusual.reason, ACCENT)?;
                p.fact(68, "Change", &output.amount, false)?;
                p.text(PAD, 86, FONTS.small, "Derivation path", SECONDARY)?;
                for (i, row) in unusual.path.as_bytes().chunks(40).enumerate() {
                    p.text(
                        PAD,
                        102 + i * 16,
                        FONTS.small,
                        core::str::from_utf8(row).map_err(|_| fmt::Error)?,
                        INK,
                    )?;
                }
                p.warning(174, "Your wallet may miss this change.")?;
            }
        }
        p.footer(self.back, self.next);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
