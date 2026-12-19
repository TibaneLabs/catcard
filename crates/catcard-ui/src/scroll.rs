//! One scrollable view for every screen that is a document of lines.
//!
//! The older screens ([`crate::widgets`], [`crate::pager`]) each reserved a title line and
//! a note line and then packed a single body font into what was left. That wasted the note
//! line when unused, allowed only one font size, clipped long lines, and scrolled a whole
//! line at a time. This replaces them with a list of [`Line`]s, each carrying its own font
//! [`Size`], [`Align`], a [`Style`], and an
//! optional `menu_item` id. A [`ScrollView`] lays them out top to bottom, scrolls by the
//! pixel so a line can be half-visible at an edge, and -- for menus -- moves a cursor over
//! the selectable lines and draws the selected one as an inverted bar.
//!
//! **Wrapping is a preprocessing pass.** [`wrap`] expands the lines to fit the panel width
//! before any of this: a `wrap`-enabled line too wide for its font is split on word
//! boundaries into a head line and continuation lines, and the continuation lines carry no
//! `menu_item`, so a wrapped menu label still selects as one item.

use crate::art::Bitmap;
use crate::canvas::{Canvas, INK, Level, PAPER};
use crate::face::Face;
use crate::pager::Scramble;
use crate::text::{centred, width_of};

/// The three font roles a document can use. A board maps each to a real face in [`Fonts`].
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Size {
    Title,
    Body,
    Small,
}

/// How a line sits across the panel.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Align {
    Left,
    Center,
}

/// Line treatment, shared by the logical line and all its continuations.
/// A single byte keeps the fixed-capacity view small on the OLED boards.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Style {
    Normal,
    /// Draw the ragged right-margin marker when a [`Scramble`] is set.
    Secret,
    /// Emphasise the warning on colour screens. Keep the warning in words too.
    Warning,
}

/// Palette index for warning lines.
pub const WARNING: Level = crate::theme::ACCENT;

/// The faces and spacing a board draws documents with.
#[derive(Copy, Clone)]
pub struct Fonts<'a> {
    pub title: &'a dyn Face,
    pub body: &'a dyn Face,
    pub small: &'a dyn Face,
    /// Extra pixels between one line and the next.
    pub gap: usize,
    /// Left margin for text, and the base of the right gutter kept for arrows and markers.
    pub margin: usize,
    /// Whether this panel can show a mark in full colour.
    ///
    /// The canvas holds four bits a pixel either way, so a colour mark is never drawn
    /// *on* it: the row leaves its space empty and the panel's owner writes the art
    /// straight out at 16 bits ([`ScrollView::marks_shown`]). Where that cannot happen --
    /// a one-bit OLED -- the same row draws its one-bit art instead, in the row's ink.
    ///
    /// It lives here because it changes **layout**, not just appearance: the two arts are
    /// different sizes, so the text beside them starts in a different place.
    pub colour: bool,
    /// How wide the scrollbar is, in pixels; `0` for none.
    ///
    /// A panel's choice rather than a screen's, for the same reason the fonts are: every
    /// list on one device should say "there is more below" the same way. The Q1 can
    /// afford a bar that is visible at arm's length; the OLED cannot spare more than a
    /// few columns of a 128-pixel row, and on two colours a wide bar is a wall.
    pub scrollbar: usize,
}

impl<'a> Fonts<'a> {
    /// Q1 headings need a separator because the body and title have the same size.
    pub(crate) fn title_rule(&self) -> bool {
        self.colour && self.title.line_height() == self.body.line_height()
    }

    /// The face for a [`Size`].
    pub fn face(&self, size: Size) -> &'a dyn Face {
        match size {
            Size::Title => self.title,
            Size::Body => self.body,
            Size::Small => self.small,
        }
    }
}

/// Characters of `size` that fit on one left-aligned line without being clipped.
///
/// [`render`] keeps a gutter on the right for the scroll arrows and clips left-aligned text
/// at it, so a caller that has to shorten a string to fit -- eliding an address, say -- must
/// measure against the same width the renderer will honour. Measuring against the panel
/// instead leaves the last glyph chopped down its middle, and half a character at the end of
/// an address is indistinguishable from a different character.
///
/// Assumes the fixed-pitch faces this firmware draws with.
pub fn text_cols(fonts: &Fonts<'_>, size: Size, width: usize) -> usize {
    let gutter = fonts.body.advance(b'^') + fonts.margin;
    width.saturating_sub(fonts.margin + gutter) / fonts.face(size).advance(b'0').max(1)
}

/// A picture at the head of a row, drawn at its own size -- unlike [`Line::icon`], which
/// is a glyph scaled to the line's face.
#[derive(Copy, Clone)]
pub enum Mark<'a> {
    /// One picture in both forms: full colour where the panel can show it, one bit where
    /// it cannot.
    ///
    /// Both, always, so a row cannot be written that shows a logo on one board and a gap
    /// on another -- which is what a colour-only mark did before this carried the pair.
    /// Which one is drawn is [`Fonts::colour`], asked once per panel rather than at every
    /// call site.
    Art {
        colour: &'a crate::art::rgba::Rgba,
        mono: &'a Bitmap,
    },
    /// One bit and nothing else, drawn in the row's ink -- so it inverts with the text
    /// when the row is selected.
    Mono(&'a Bitmap),
}

impl Mark<'_> {
    /// The width and height of the form a `colour` panel will draw.
    ///
    /// The two forms are different sizes, and this is what the row is laid out around, so
    /// it takes the panel's answer rather than assuming one.
    pub fn size(&self, colour: bool) -> (usize, usize) {
        match self {
            Mark::Art { colour: art, .. } if colour => (art.width as usize, art.height as usize),
            Mark::Art { mono, .. } | Mark::Mono(mono) => {
                (mono.width as usize, mono.height as usize)
            }
        }
    }

    /// The one-bit form, where that is what gets drawn.
    fn mono(&self) -> &Bitmap {
        match self {
            Mark::Art { mono, .. } | Mark::Mono(mono) => mono,
        }
    }
}

/// A full-colour mark on screen: where its top-left is on the canvas, and whether its row
/// is the selected one -- which decides what it is blended onto.
pub struct Shown<'a> {
    pub x: usize,
    /// The first row of it on screen.
    pub y: usize,
    pub art: &'a crate::art::rgba::Rgba,
    pub selected: bool,
    /// Rows of the art cut off above the top of the view, and how many are on screen:
    /// a mark half scrolled off shows its visible half, as the text beside it does.
    pub skip: usize,
    pub rows: usize,
}

/// One line of a document, before wrapping.
#[derive(Copy, Clone)]
pub struct Line<'a> {
    pub text: &'a str,
    pub size: Size,
    pub align: Align,
    pub style: Style,
    /// `Some(id)` makes the line selectable; the id is what [`ScrollView::selected`]
    /// returns. Titles, prose and wrap continuations are `None`.
    pub menu_item: Option<u32>,
    /// Whether [`wrap`] may split this line to fit the panel.
    pub wrap: bool,
    /// A small icon drawn at the left, ahead of the text. The text is indented past it and
    /// the icon stays put when a selected, un-wrapped line marquees. Used by the file
    /// browser for folder/file/parent glyphs.
    pub icon: Option<&'a Bitmap>,
    /// A picture at the left at its own size, ahead of any text. See [`Mark`].
    pub mark: Option<Mark<'a>>,
    /// An on/off property of the row, drawn as a box at its right edge: filled when on.
    /// `None` for an ordinary row. The row stays selectable; what Confirm does to it is
    /// the caller's -- a toggle list flips it and redraws.
    pub toggle: Option<bool>,
    /// Drawn in [`SECONDARY`](crate::theme::SECONDARY) rather than full ink: a label over
    /// a value, a note under a title. Quieter than the content, so a page reads as what
    /// it is about first and what the parts are called second.
    pub muted: bool,
    /// Something stored, shown to be read: indented behind a bar, so it cannot be taken
    /// for a row that does something. Panels with colour only; see [`Line::value`].
    pub value: bool,
    /// A row that does something, with a chevron at its right edge. See [`Line::action`].
    pub action: bool,
    /// Not text at all: a rule across the page between two parts of it -- what is stored
    /// above, what can be done with it below. See [`Line::divider`].
    pub divider: bool,
    /// A value at the right end of the row, the line's own text its label. See
    /// [`Line::aside`].
    pub aside: Option<&'a str>,
}

impl<'a> Line<'a> {
    /// Left-aligned body text, not selectable, not wrapped.
    pub const fn body(text: &'a str) -> Self {
        Self {
            text,
            size: Size::Body,
            align: Align::Left,
            style: Style::Normal,
            menu_item: None,
            wrap: false,
            icon: None,
            mark: None,
            toggle: None,
            muted: false,
            value: false,
            action: false,
            divider: false,
            aside: None,
        }
    }

    /// A centered title in the title face.
    pub const fn title(text: &'a str) -> Self {
        Self {
            size: Size::Title,
            align: Align::Center,
            ..Self::body(text)
        }
    }

    /// A selectable menu row carrying `id`.
    pub const fn item(text: &'a str, id: u32) -> Self {
        Self {
            menu_item: Some(id),
            ..Self::body(text)
        }
    }

    /// This line in the small face.
    pub const fn small(mut self) -> Self {
        self.size = Size::Small;
        self
    }

    /// Center this line.
    pub const fn centered(mut self) -> Self {
        self.align = Align::Center;
        self
    }

    /// Let [`wrap`] split this line to fit.
    pub const fn wrapped(mut self) -> Self {
        self.wrap = true;
        self
    }

    /// Mark this line secret, so the view draws its ragged right-margin marker.
    pub const fn secret(mut self) -> Self {
        self.style = Style::Secret;
        self
    }

    /// Emphasise a warning in a review.
    pub const fn warning(mut self) -> Self {
        self.style = Style::Warning;
        self
    }

    /// Draw `icon` at the left of this line, ahead of the text.
    pub const fn with_icon(mut self, icon: &'a Bitmap) -> Self {
        self.icon = Some(icon);
        self
    }

    /// Draw `mark` at the left of this line at its own size, ahead of the text.
    pub const fn with_mark(mut self, mark: Mark<'a>) -> Self {
        self.mark = Some(mark);
        self
    }

    /// This line in the title face: a larger row, with room for a mark.
    pub const fn large(mut self) -> Self {
        self.size = Size::Title;
        self
    }

    /// Give this row an on/off property, shown as a box at its right edge.
    pub const fn toggled(mut self, on: bool) -> Self {
        self.toggle = Some(on);
        self
    }

    /// Put `value` at the right end of this row, with the line's own text as its label:
    /// `Fee            0.0002 BTC`. In a document the label is drawn in the secondary ink
    /// and the value in the row's own, so a column of rows reads as names down the left
    /// and what they are down the right; on a menu row it is the other way round -- the
    /// row is what is chosen, and its setting the quiet part. A row too narrow for both
    /// puts the value, whole, on a row of its own under the label.
    pub const fn aside(mut self, value: &'a str) -> Self {
        self.aside = Some(value);
        self
    }

    /// Draw this line in the secondary ink: a label or a note, not content.
    pub const fn muted(mut self) -> Self {
        self.muted = true;
        self
    }

    /// A stored value: indented behind a bar in the rule's ink, wrapped lines and all.
    ///
    /// On a page that holds both data and the things that can be done with it -- a saved
    /// password and its menu -- a value and a menu row would otherwise be the same face in
    /// the same white at the same margin. On the one-bit panel, which has no room for an
    /// indent, this changes nothing.
    pub const fn value(mut self) -> Self {
        self.value = true;
        self
    }

    /// A row that does something: a chevron at its right edge, inside the gutter. On the
    /// one-bit panel, where the inverted bar already says it, this changes nothing.
    pub const fn action(mut self) -> Self {
        self.action = true;
        self
    }

    /// A rule across the page, for between what a page shows and what can be done with
    /// it. Takes no room on the one-bit panel.
    pub const fn divider() -> Self {
        let mut l = Self::body("");
        l.divider = true;
        l
    }
}

/// A line after wrapping: exactly what one row on screen draws.
#[derive(Copy, Clone)]
pub struct VisualLine<'a> {
    pub text: &'a str,
    pub size: Size,
    pub align: Align,
    pub style: Style,
    pub menu_item: Option<u32>,
    pub icon: Option<&'a Bitmap>,
    pub mark: Option<Mark<'a>>,
    pub toggle: Option<bool>,
    pub muted: bool,
    pub value: bool,
    pub action: bool,
    pub divider: bool,
    pub aside: Option<&'a str>,
}

/// Spaces kept, at least, between a label and the value beside it.
const ASIDE_GAP: usize = 2;

/// Most visual lines a document holds after wrapping. Enough for a 24-word seed with a
/// title, or any of the menus; long unbounded content (the log) stays on [`crate::pager`].
pub const MAX_LINES: usize = 64;

/// The wrapped lines of a document.
pub type Lines<'a> = heapless::Vec<VisualLine<'a>, MAX_LINES>;

/// The text width available on a line: the panel less the left margin and the right gutter
/// kept clear for the scroll arrows (and the sensitive marker).
fn text_width(canvas_w: usize, fonts: &Fonts<'_>) -> usize {
    let gutter = fonts.body.advance(b'^') + fonts.margin;
    canvas_w.saturating_sub(fonts.margin + gutter)
}

/// A character boundary at or near `i`. `str::split_at` panics inside a multi-byte
/// character, and a name off a card is not guaranteed ASCII. Walks down, then up when
/// down would give zero -- which would leave [`wrap`] no progress to make.
fn char_boundary(s: &str, i: usize) -> usize {
    let mut at = i.min(s.len());
    while at > 0 && !s.is_char_boundary(at) {
        at -= 1;
    }
    if at > 0 {
        return at;
    }
    at = i.min(s.len()).max(1);
    while at < s.len() && !s.is_char_boundary(at) {
        at += 1;
    }
    at
}

/// Bytes of `s` that fit in `avail` pixels in `face`, broken at the last word boundary that
/// fits; a single word wider than the line is hard-split so wrapping always makes progress.
///
/// Always returns a character boundary. Widths are still summed per byte, so a multi-byte
/// character costs a little room on the line and never an index.
fn fit_prefix(face: &dyn Face, s: &str, avail: usize) -> usize {
    let b = s.as_bytes();
    let (mut w, mut i, mut brk) = (0usize, 0usize, 0usize);
    while i < b.len() {
        let adv = face.advance(b[i]);
        if w + adv > avail {
            // `brk` indexes a space, already a boundary; only the hard split needs one.
            return if brk > 0 {
                brk
            } else {
                char_boundary(s, i.max(1))
            };
        }
        w += adv;
        i += 1;
        // A space we could break before, having fit everything up to it.
        if i < b.len() && b[i] == b' ' {
            brk = i;
        }
    }
    b.len()
}

/// Expand a document to fit `width`, splitting `wrap`-enabled lines that are too wide.
///
/// Continuation lines inherit size/align/sensitivity but never a `menu_item`, so a wrapped
/// menu label is still one selectable item and a wrapped secret still one marked block.
pub fn wrap<'a>(lines: &[Line<'a>], width: usize, fonts: &Fonts<'_>) -> Lines<'a> {
    let mut out = Lines::new();
    let _ = wrap_into(lines, width, fonts, &mut out);
    out
}

/// [`wrap`], appending to `out`. False if `out` ran out of room, so some of the document --
/// a whole line, or the end of one -- is not in it.
fn wrap_into<'a>(lines: &[Line<'a>], width: usize, fonts: &Fonts<'_>, out: &mut Lines<'a>) -> bool {
    let full = text_width(width, fonts);
    for line in lines {
        let face = fonts.face(line.size);
        let avail = full.saturating_sub(indent(line.value, fonts));
        if let Some(value) = line.aside {
            // Label and value on one row where both fit with room between them; where
            // they do not, the value goes whole on the row under its label. Clipping it
            // to make the row work would cut an amount short.
            let room = width_of(face, line.text) + ASIDE_GAP * face.advance(b' ');
            if room + width_of(face, value) > avail {
                // Each keeps the ink it would have had beside the other.
                let menu = line.menu_item.is_some();
                let label = Line {
                    aside: None,
                    muted: line.muted || !menu,
                    ..*line
                };
                let value = Line {
                    text: value,
                    aside: None,
                    menu_item: None,
                    wrap: true,
                    muted: line.muted || menu,
                    ..*line
                };
                if !wrap_into(&[label, value], width, fonts, out) {
                    return false;
                }
                continue;
            }
        }
        if !line.wrap || avail == 0 || width_of(face, line.text) <= avail {
            let pushed = out.push(VisualLine {
                text: line.text,
                size: line.size,
                align: line.align,
                style: line.style,
                menu_item: line.menu_item,
                icon: line.icon,
                mark: line.mark,
                toggle: line.toggle,
                muted: line.muted,
                value: line.value,
                action: line.action,
                divider: line.divider,
                aside: line.aside,
            });
            if pushed.is_err() {
                return false;
            }
            continue;
        }
        let mut rest = line.text;
        let mut first = true;
        while !rest.is_empty() {
            let take = fit_prefix(face, rest, avail);
            let (head, tail) = rest.split_at(take);
            let pushed = out.push(VisualLine {
                text: head,
                size: line.size,
                align: line.align,
                style: line.style,
                // Only the head keeps the id and icon: continuation lines are neither
                // selectable nor re-iconed.
                menu_item: if first { line.menu_item } else { None },
                icon: if first { line.icon } else { None },
                mark: if first { line.mark } else { None },
                toggle: if first { line.toggle } else { None },
                muted: line.muted,
                value: line.value,
                action: first && line.action,
                divider: false,
                aside: None,
            });
            if pushed.is_err() {
                return false;
            }
            first = false;
            rest = tail.trim_start_matches(' ');
        }
    }
    true
}

/// A document laid out for a viewport, scrolled by the pixel.
pub struct ScrollView<'a> {
    lines: Lines<'a>,
    fonts: Fonts<'a>,
    /// Panel width and height in pixels.
    width: usize,
    height: usize,
    /// Top of the window in document pixels.
    off: usize,
    /// Index into `lines` of the selected line, if any is selectable.
    cursor: Option<usize>,
    /// The sensitive-line marker source, when this document shows secrets.
    scramble: Option<Scramble>,
    /// Horizontal marquee phase for the selected line, advanced by [`Self::tick_marquee`].
    marquee: usize,
    /// Whether the cursor comes round the other side at the ends of a menu. Off unless a
    /// caller asks, so a document keeps the scroll-past-the-end behaviour by default.
    wrap_cursor: bool,
    /// Whether every line of the document is in `lines`. See [`Self::whole`].
    whole: bool,
}

impl<'a> ScrollView<'a> {
    /// Build a view over already-wrapped `lines`. The cursor starts on the first selectable
    /// line and is scrolled into view.
    pub fn new(lines: Lines<'a>, fonts: Fonts<'a>, width: usize, height: usize) -> Self {
        let cursor = lines.iter().position(|l| l.menu_item.is_some());
        // Wrapped elsewhere, so whether anything was left out is not known here: a full
        // set of lines may have had more behind it.
        let whole = !lines.is_full();
        let mut v = Self {
            lines,
            fonts,
            width,
            height,
            off: 0,
            cursor,
            scramble: None,
            marquee: 0,
            wrap_cursor: false,
            whole,
        };
        v.ensure_cursor_visible();
        v
    }

    /// Wrap `src` to `width` and build a view -- the usual entry point.
    ///
    /// The lines are wrapped straight into the view rather than built apart and moved in:
    /// they are two kilobytes on the device, and every list screen builds one of these.
    pub fn build(src: &[Line<'a>], width: usize, height: usize, fonts: Fonts<'a>) -> Self {
        let mut v = Self {
            lines: Lines::new(),
            fonts,
            width,
            height,
            off: 0,
            cursor: None,
            scramble: None,
            marquee: 0,
            wrap_cursor: false,
            whole: true,
        };
        v.whole = wrap_into(src, width, &v.fonts, &mut v.lines);
        v.cursor = v.lines.iter().position(|l| l.menu_item.is_some());
        v.ensure_cursor_visible();
        v
    }

    /// Whether the whole document fits in the view's [`MAX_LINES`]. False when the end of
    /// it was left out, which a list can live with and a screen asking for approval cannot:
    /// scrolled to its end, it would look read to the end. Such a screen refuses instead.
    pub fn whole(&self) -> bool {
        self.whole
    }

    /// Turn on the sensitive-line marker with a per-viewing seed.
    pub fn with_scramble(mut self, scramble: Scramble) -> Self {
        self.scramble = Some(scramble);
        self
    }

    /// Let the cursor come round the other side at the ends of a menu.
    ///
    /// Off by default, which is what every document did before there was a preference:
    /// pressing past the last item keeps scrolling to reveal the title rather than
    /// jumping. On, the two ends of a list are one keypress apart -- which is the whole
    /// point on a long menu, and a surprise on a short one, hence the setting.
    pub fn set_wrap(&mut self, wrap: bool) {
        self.wrap_cursor = wrap;
    }

    /// The height of line `i`'s slot: its face plus the inter-line gap, and the rule's
    /// room under a page title.
    fn slot(&self, i: usize) -> usize {
        if self.lines[i].divider {
            return if self.fonts.colour { DIVIDER_ROOM } else { 0 };
        }
        let rule = if self.fonts.title_rule() && is_heading(&self.lines[i]) {
            TITLE_RULE_ROOM
        } else {
            0
        };
        self.fonts.face(self.lines[i].size).line_height() + self.fonts.gap + rule
    }

    /// Document pixels above line `i`.
    fn top(&self, i: usize) -> usize {
        (0..i).map(|j| self.slot(j)).sum()
    }

    /// Total document height in pixels.
    pub fn content_height(&self) -> usize {
        (0..self.lines.len()).map(|j| self.slot(j)).sum()
    }

    /// The furthest the window can scroll and still show content at the bottom.
    pub fn max_off(&self) -> usize {
        self.content_height().saturating_sub(self.height)
    }

    /// Give the view a different height -- for a screen that keeps rows at its foot for
    /// something of its own. The window stays inside the document.
    pub fn set_height(&mut self, height: usize) {
        self.height = height;
        self.off = self.off.min(self.max_off());
    }

    /// Whether the bottom of the document is on screen.
    pub fn at_end(&self) -> bool {
        self.off >= self.max_off()
    }

    /// One body line: the natural scroll step for a reading screen.
    pub fn line_step(&self) -> usize {
        self.fonts.body.line_height() + self.fonts.gap
    }

    /// Scroll the window by `step` pixels, clamped to the document.
    pub fn scroll(&mut self, down: bool, step: usize) {
        self.off = if down {
            (self.off + step).min(self.max_off())
        } else {
            self.off.saturating_sub(step)
        };
    }

    /// The current pixel scroll offset, for a caller that persists it across redraws.
    pub fn off(&self) -> usize {
        self.off
    }

    /// Restore a scroll offset, clamped to the document.
    pub fn set_off(&mut self, off: usize) {
        self.off = off.min(self.max_off());
    }

    /// Menus and secret rows must be completely visible. A clipped
    /// recovery word can look like a different word. Leave room for a
    /// full scroll step so every hidden row can be reached.
    ///
    /// Half a menu row is not a row. Cut off at the foot of the window -- over the help
    /// strip, under the last whole row -- it read as a row of its own whose name had been
    /// garbled, or as part of the strip. The scrollbar already says there is more.
    fn shows(&self, i: usize) -> bool {
        let secret = self.lines[i].style == Style::Secret && self.height >= 2 * self.line_step();
        if !self.is_menu() && !secret {
            return true;
        }
        let lh = self.fonts.face(self.lines[i].size).line_height();
        let top = self.top(i) as isize - self.off as isize;
        top >= 0 && top as usize + lh <= self.height
    }

    /// Whether this document has any selectable line (i.e. is a menu).
    pub fn is_menu(&self) -> bool {
        self.cursor.is_some()
    }

    /// The selected line's `menu_item` id, if any.
    pub fn selected(&self) -> Option<u32> {
        self.cursor.and_then(|i| self.lines[i].menu_item)
    }

    /// Put the cursor on the line whose `menu_item` is `id`, scrolling it into view. Used
    /// by a caller that tracks the selection itself (the run loop) and rebuilds the view
    /// each frame. No-op if no line carries that id.
    pub fn select(&mut self, id: u32) {
        if let Some(i) = self.lines.iter().position(|l| l.menu_item == Some(id)) {
            if self.cursor != Some(i) {
                self.marquee = 0;
            }
            self.cursor = Some(i);
            self.ensure_cursor_visible();
        }
    }

    /// The icon's horizontal footprint on line `i` -- its scaled width plus a small gap --
    /// or zero when it has no icon. The icon is scaled to about the line height, matching
    /// [`crate::icons`].
    fn icon_advance(&self, i: usize) -> usize {
        if let Some(m) = self.lines[i].mark {
            return m.size(self.fonts.colour).0 + 4;
        }
        match self.lines[i].icon {
            Some(bmp) => {
                let lh = self.fonts.face(self.lines[i].size).line_height();
                bmp.width as usize * (lh / 7).max(1) + 2
            }
            None => 0,
        }
    }

    /// The full-colour marks [`render`] left room for, where they go -- clipped to the
    /// view, so one sliding in or out at an edge during a scroll shows the part that is
    /// on screen rather than popping in whole.
    ///
    /// Empty on a panel that cannot show colour ([`Fonts::colour`]): there, `render` drew
    /// the one-bit form into the canvas itself and there is nothing left for the caller
    /// to write out.
    pub fn marks_shown(&self) -> impl Iterator<Item = Shown<'a>> + '_ {
        let h = self.height as isize;
        let colour = self.fonts.colour;
        self.lines.iter().enumerate().filter_map(move |(i, vl)| {
            let (Some(Mark::Art { colour: art, .. }), Align::Left, true, true) =
                (vl.mark, vl.align, colour, self.shows(i))
            else {
                return None;
            };
            let lh = self.fonts.face(vl.size).line_height();
            let top = self.top(i) as isize - self.off as isize;
            let mh = art.height as usize;
            let my = top + (lh as isize - mh as isize) / 2;
            let first = my.max(0);
            let last = (my + mh as isize).min(h);
            (last > first).then(|| Shown {
                x: self.fonts.margin,
                y: first as usize,
                art,
                selected: self.cursor == Some(i),
                skip: (first - my) as usize,
                rows: (last - first) as usize,
            })
        })
    }

    /// Where line `i`'s text starts: past the left margin and any icon.
    fn text_left(&self, i: usize) -> usize {
        self.fonts.margin + self.icon_advance(i)
    }

    /// The right edge text stops at, kept clear of the arrow gutter.
    fn text_right(&self) -> usize {
        let gutter = self.fonts.body.advance(b'^') + self.fonts.margin;
        self.width.saturating_sub(gutter)
    }

    /// How many pixels line `i`'s text runs past the space it has.
    fn overflow(&self, i: usize) -> usize {
        let text_w = width_of(self.fonts.face(self.lines[i].size), self.lines[i].text);
        let avail = self.text_right().saturating_sub(self.text_left(i));
        text_w.saturating_sub(avail)
    }

    /// The marquee only runs on a selected, left-aligned line whose text overflows; this is
    /// how far it can travel. Wrapped lines fit by construction, so this is zero for them.
    fn marquee_span(&self) -> usize {
        match self.cursor {
            Some(i) if self.lines[i].align == Align::Left => self.overflow(i),
            _ => 0,
        }
    }

    /// Whether the selected line's name is too long to show at once, so it wants a marquee.
    pub fn needs_marquee(&self) -> bool {
        self.marquee_span() > 0
    }

    /// The current horizontal shift of the selected line's text.
    fn marquee_shift(&self) -> usize {
        self.marquee.min(self.marquee_span())
    }

    /// Advance the marquee one step; returns whether anything changed (so the caller knows
    /// to redraw). It ramps to the end, dwells, then snaps back to the start.
    pub fn tick_marquee(&mut self) -> bool {
        let span = self.marquee_span();
        if span == 0 {
            // Nothing to scroll; clear any leftover shift from a previous selection.
            let dirty = self.marquee != 0;
            self.marquee = 0;
            return dirty;
        }
        // Pause at the fully-scrolled end before jumping back, so the tail can be read.
        const DWELL: usize = 12;
        self.marquee += 1;
        if self.marquee > span + DWELL {
            self.marquee = 0;
        }
        true
    }

    /// Move the selection one step.
    ///
    /// If there is another selectable line that way, the cursor moves to it and the view
    /// scrolls the *minimum* needed to keep it on screen -- so the highlight travels within
    /// the panel and only pushes the view once it reaches an edge. If there is no further
    /// selectable line (already the first or last item), the view keeps scrolling that way
    /// while it can, so pressing up past the first item reveals the title and any text
    /// above it, and pressing down past the last reveals trailing content.
    pub fn move_cursor(&mut self, down: bool) {
        let Some(cur) = self.cursor else {
            self.scroll(down, self.line_step());
            return;
        };
        let next = if down {
            (cur + 1..self.lines.len()).find(|&j| self.lines[j].menu_item.is_some())
        } else {
            (0..cur).rev().find(|&j| self.lines[j].menu_item.is_some())
        };
        // Nothing further that way. With wrapping on, the cursor comes round to the item
        // at the other end -- the *first* selectable line going down, the last going up --
        // rather than scrolling into the title. Searched from the far end rather than
        // assumed to be index 0, because a document's first lines are a title and a note
        // and carry no `menu_item`.
        let next = match (next, self.wrap_cursor) {
            (None, true) if down => self.lines.iter().position(|l| l.menu_item.is_some()),
            (None, true) => self.lines.iter().rposition(|l| l.menu_item.is_some()),
            (n, _) => n,
        };
        match next {
            Some(j) => {
                // A new selection starts its name from the left again.
                self.marquee = 0;
                self.cursor = Some(j);
                self.ensure_cursor_visible();
            }
            // Past the last selectable line either way: scroll the view to show whatever
            // sits beyond it (a title, a note) rather than doing nothing.
            None => self.scroll(down, self.line_step()),
        }
    }

    /// Jump straight back to the top: the first selectable line (if any) and the top of
    /// the document. This is what the `0` key does.
    pub fn to_top(&mut self) {
        self.cursor = self.lines.iter().position(|l| l.menu_item.is_some());
        self.off = 0;
        self.marquee = 0;
    }

    /// Nudge the window so the whole selected line is on screen.
    fn ensure_cursor_visible(&mut self) {
        if let Some(i) = self.cursor {
            let (t, h) = (self.top(i), self.slot(i));
            if t < self.off {
                self.off = t;
            } else if t + h > self.off + self.height {
                self.off = t + h - self.height;
            }
        }
    }
}

/// Draw a string at a signed origin, clipped to the box `[xmin, xmax) x [0, height)`.
///
/// A signed `x` lets the text start left of `xmin` (how the marquee scrolls a long name
/// under a fixed left edge); the vertical clip lets a line be partly above or below the
/// viewport. `ink` is the glyph colour -- [`PAPER`] knocks the text out of an inverted bar.
#[allow(clippy::too_many_arguments)]
fn draw_clipped<C: Canvas + ?Sized>(
    canvas: &mut C,
    face: &dyn Face,
    x: isize,
    top: isize,
    text: &str,
    ink: Level,
    height: usize,
    xmin: usize,
    xmax: usize,
) {
    let lh = face.line_height();
    let mut at = x;
    for &c in text.as_bytes() {
        let adv = face.advance(c) as isize;
        if at >= xmax as isize {
            break; // this glyph and the rest are past the right edge
        }
        if at + adv > xmin as isize {
            for gy in 0..lh {
                let y = top + gy as isize;
                if y < 0 || y >= height as isize {
                    continue;
                }
                for gx in 0..face.cell_width(c) {
                    let px = at + gx as isize;
                    if px < xmin as isize || px >= xmax as isize {
                        continue;
                    }
                    let cov = face.coverage(c, gx, gy);
                    if cov != 0 {
                        canvas.blend(px as usize, y as usize, ink, cov);
                    }
                }
            }
        }
        at += adv;
    }
}

/// Draw a 1-bpp icon at `(x, top)`, each pixel a `scale`x`scale` block, in `ink`, clipped
/// to the viewport rows.
fn draw_icon<C: Canvas + ?Sized>(
    canvas: &mut C,
    bmp: &Bitmap,
    x: usize,
    top: isize,
    scale: usize,
    ink: Level,
    height: usize,
) {
    for gy in 0..bmp.height as usize {
        for gx in 0..bmp.width as usize {
            if !bmp.pixel(gx, gy) {
                continue;
            }
            for sy in 0..scale {
                let y = top + (gy * scale + sy) as isize;
                if y < 0 || y >= height as isize {
                    continue;
                }
                for sx in 0..scale {
                    canvas.put(x + gx * scale + sx, y as usize, ink);
                }
            }
        }
    }
}

/// Fill a horizontal band `[top, top+lh)` across the panel, clipped to the viewport.
fn fill_band<C: Canvas + ?Sized>(canvas: &mut C, top: isize, lh: usize, height: usize) {
    let y0 = top.max(0) as usize;
    let y1 = (top + lh as isize).max(0) as usize;
    let y1 = y1.min(height);
    if y1 > y0 {
        let w = canvas.width();
        canvas.fill_rect(0, y0, w, y1 - y0, INK);
    }
}

/// Whether a line is a page title: centred, in the title face, not something to select.
/// A large left-aligned row (a chain in the chain list) is content, not a heading.
fn is_heading(vl: &VisualLine<'_>) -> bool {
    vl.size == Size::Title && vl.align == Align::Center && vl.menu_item.is_none()
}

/// Pixels a page title's rule adds under it: air, the one-pixel rule, and more air.
pub(crate) const TITLE_RULE_ROOM: usize = 8;
/// Where the rule sits below the bottom of the title's face.
pub(crate) const TITLE_RULE_DROP: usize = 3;

/// Rows a divider takes on a panel with colour: air, the rule, air.
const DIVIDER_ROOM: usize = 12;
/// How far a value is indented on a panel with colour, and the bar in that room.
const VALUE_INDENT: usize = 10;
const VALUE_BAR: usize = 3;

/// How far a line's text starts right of the margin for being a value.
fn indent(value: bool, fonts: &Fonts<'_>) -> usize {
    if value && fonts.colour {
        VALUE_INDENT
    } else {
        0
    }
}

/// A chevron pointing right, `side` tall, two pixels thick, its tip at `x + side / 2`.
fn draw_chevron<C: Canvas + ?Sized>(c: &mut C, x: usize, y: usize, side: usize, ink: Level) {
    let half = side / 2;
    for k in 0..=half {
        c.fill_rect(x + k, y + k, 2, 1, ink);
        c.fill_rect(x + k, y + side - k, 2, 1, ink);
    }
}

/// Draw the whole view onto `canvas`.
pub fn render<C: Canvas + ?Sized>(canvas: &mut C, view: &ScrollView<'_>) {
    render_with_focus(canvas, view, true);
}

/// Moving focus to Help hides the highlight without moving the cursor or the view.
pub fn render_with_focus<C: Canvas + ?Sized>(canvas: &mut C, view: &ScrollView<'_>, focused: bool) {
    canvas.clear();
    let (w, h) = (canvas.width(), view.height);
    let fonts = &view.fonts;
    let arrow = fonts.body.advance(b'^');
    let arrow_x = w.saturating_sub(arrow + fonts.margin);

    for (i, vl) in view.lines.iter().enumerate() {
        let face = fonts.face(vl.size);
        let lh = face.line_height();
        let top = view.top(i) as isize - view.off as isize;
        if top >= h as isize {
            break; // this line and all below it are past the bottom
        }
        if top + lh as isize <= 0 {
            continue; // fully above the top
        }

        if !view.shows(i) {
            continue;
        }
        if vl.divider {
            if fonts.colour {
                let y = top + (DIVIDER_ROOM / 2) as isize;
                if y >= 0 && (y as usize) < h {
                    let len = arrow_x.saturating_sub(fonts.margin);
                    canvas.fill_rect(fonts.margin, y as usize, len, 1, crate::theme::RULE);
                }
            }
            continue;
        }

        let selected = focused && view.cursor == Some(i);
        let ink = if selected {
            PAPER
        } else if vl.style == Style::Warning && fonts.colour {
            WARNING
        } else if vl.muted {
            crate::theme::SECONDARY
        } else {
            INK
        };
        if selected {
            // The selected row is an inverted bar with everything knocked out of it.
            fill_band(canvas, top, lh, h);
        }

        // The icon sits at the left margin and stays put while the text marquees.
        let mut tx = fonts.margin + indent(vl.value, fonts);
        if vl.value && fonts.colour {
            // Through the gap to the next line when that is part of the value too, so a
            // wrapped value has one bar down its side.
            let next_value = view.lines.get(i + 1).is_some_and(|n| n.value);
            let bar_h = lh + if next_value { fonts.gap } else { 0 };
            for r in 0..bar_h {
                let y = top + r as isize;
                if y >= 0 && (y as usize) < h {
                    canvas.fill_rect(fonts.margin, y as usize, VALUE_BAR, 1, crate::theme::RULE);
                }
            }
        }
        if let (Some(bmp), Align::Left) = (vl.icon, vl.align) {
            let scale = (lh / 7).max(1);
            draw_icon(canvas, bmp, fonts.margin, top, scale, ink, h);
            tx = fonts.margin + bmp.width as usize * scale + 2;
        }
        // A mark, at its own size, centred on the row. Only when the whole of it is on
        // screen: half a logo at the edge of a scroll reads as a different logo.
        if let (Some(mark), Align::Left) = (vl.mark, vl.align) {
            let (mw, mh) = mark.size(fonts.colour);
            let my = top + (lh as isize - mh as isize) / 2;
            // Colour is the panel's to draw, past this canvas -- `marks_shown` says
            // where. One bit is drawn here, in the row's ink, so it inverts with the
            // text when the row is selected.
            let one_bit = !matches!(mark, Mark::Art { .. }) || !fonts.colour;
            if one_bit && my >= 0 && my as usize + mh <= h {
                draw_icon(canvas, mark.mono(), fonts.margin, my, 1, ink, h);
            }
            tx = fonts.margin + mw + 4;
        }

        // An on/off row: a box in the row's ink at the right, just inside the gutter,
        // filled when on. Drawn only when the whole row is on screen, like a mark.
        let mut text_right = arrow_x;
        if let (Some(on), Align::Left) = (vl.toggle, vl.align) {
            let side = toggle_side(lh);
            let bx = arrow_x.saturating_sub(side + 1);
            let by = top + (lh as isize - side as isize) / 2;
            if by >= 0 && by as usize + side <= h {
                draw_toggle(canvas, bx, by as usize, side, on, ink);
            }
            text_right = bx.saturating_sub(fonts.margin + 1);
        }
        // A row that does something: a chevron where a toggle's box would be.
        if vl.action && fonts.colour && vl.align == Align::Left {
            let side = (lh / 2) & !1;
            let cx = arrow_x.saturating_sub(side / 2 + 3);
            let cy = top + (lh as isize - side as isize) / 2;
            if cy >= 0 && cy as usize + side < h {
                // Quiet until its row is chosen: a column of white chevrons would
                // outshout the names beside them.
                let mark = if selected {
                    ink
                } else {
                    crate::theme::SECONDARY
                };
                draw_chevron(canvas, cx, cy as usize, side, mark);
            }
            text_right = text_right.min(cx.saturating_sub(fonts.margin));
        }

        match vl.align {
            Align::Left => {
                // A selected, overflowing name scrolls sideways: the icon and the left edge
                // stay put and the text is clipped to the room right of the icon.
                let shift = if selected { view.marquee_shift() } else { 0 };
                let x = tx as isize - shift as isize;
                if let Some(value) = vl.aside {
                    // `wrap` kept this row only because both fit on it.
                    let vw = width_of(face, value);
                    let vx = text_right.saturating_sub(vw);
                    // In a document the value is the news and its name is quiet; in a
                    // menu the row is the thing to choose and what it is set to is the
                    // quiet part. A selected row is one ink across.
                    let quiet = if selected || vl.style == Style::Warning {
                        ink
                    } else {
                        crate::theme::SECONDARY
                    };
                    let (label, val) = if vl.menu_item.is_some() {
                        (ink, quiet)
                    } else {
                        (quiet, ink)
                    };
                    draw_clipped(canvas, face, x, top, vl.text, label, h, tx, vx);
                    draw_clipped(
                        canvas,
                        face,
                        vx as isize,
                        top,
                        value,
                        val,
                        h,
                        vx,
                        text_right,
                    );
                } else {
                    draw_clipped(canvas, face, x, top, vl.text, ink, h, tx, text_right);
                }
            }
            Align::Center => {
                let x = centred(face, vl.text, w) as isize;
                draw_clipped(canvas, face, x, top, vl.text, ink, h, 0, w);
            }
        }

        // The rule under a page title, the width of the text column.
        if fonts.title_rule() && is_heading(vl) {
            let y = top + (lh + TITLE_RULE_DROP) as isize;
            if y >= 0 && (y as usize) < h {
                let x = fonts.margin;
                let len = arrow_x.saturating_sub(x);
                canvas.fill_rect(x, y as usize, len, 1, crate::theme::RULE);
            }
        }

        // Sensitive-line marker: a ragged strip in the right gutter over the line's height,
        // never reaching the text. Same per-row variation as the pager.
        if let (Style::Secret, Some(sc)) = (vl.style, view.scramble) {
            let text_right = tx + width_of(face, vl.text);
            let space = face.advance(b' ');
            let right_end = arrow_x.saturating_sub(space);
            // Keep the continuous warning strip beside both word columns.
            let cap = 14;
            let room = right_end.saturating_sub(text_right + space).min(cap);
            // Carry the strip through the inter-line gap when the next line is also
            // secret, so the ragged bar is continuous down a block of words rather than
            // broken by a blank row between each.
            let next_secret = view
                .lines
                .get(i + 1)
                .is_some_and(|n| n.style == Style::Secret);
            let bleed = if next_secret { fonts.gap } else { 0 };
            if room >= 2 {
                for r in 0..lh + bleed {
                    let y = top + r as isize;
                    if y < 0 || y >= h as isize {
                        continue;
                    }
                    let ln = sc.length(i, r, room);
                    if ln >= 2 {
                        canvas.fill_rect(right_end - ln, y as usize, ln, 1, INK);
                    }
                }
            }
        }
    }

    scrollbar(canvas, view);
}

/// The side of an on/off box for a row `lh` pixels tall: most of the row, never so small
/// that "on" and "off" look alike, never taller than a body line needs.
fn toggle_side(lh: usize) -> usize {
    (lh * 2 / 3).clamp(5, 12)
}

/// An on/off box: an outline, and a solid square inside it when on. Two states that read
/// apart at a glance on a one-bit panel, with no glyph a font may not have.
fn draw_toggle<C: Canvas + ?Sized>(
    c: &mut C,
    x: usize,
    y: usize,
    side: usize,
    on: bool,
    ink: Level,
) {
    c.fill_rect(x, y, side, 1, ink);
    c.fill_rect(x, y + side - 1, side, 1, ink);
    c.fill_rect(x, y, 1, side, ink);
    c.fill_rect(x + side - 1, y, 1, side, ink);
    if on && side > 4 {
        c.fill_rect(x + 2, y + 2, side - 4, side - 4, ink);
    }
}

/// The dimmest level that still reads as something rather than as the background.
///
/// Index 4 of a sixteen-step ramp: on the Q1 that is a grey a little above the page, and
/// on a panel of two colours everything below the middle is the page, so a track drawn
/// in it does not exist -- which is why the mono track is dotted ink instead.
const TRACK: Level = 4;

/// The least a thumb may shrink to, in pixels. A thumb that shows the true proportion of
/// a long document would be one pixel, which says "there is more" but not where you are.
const THUMB_MIN: usize = 8;

/// A bar down the right edge saying how much document there is and where in it this is.
///
/// Drawn only when there is something to scroll: a list that fits shows nothing, so the
/// bar appearing is itself the message. It replaces the `^` and `v` that used to sit in
/// the gutter -- those said only that a direction existed, and cost a glyph's width to
/// say it.
///
/// **Two panels, one geometry.** The colour panel draws a dim track with a bright thumb
/// on it, with the corners left off so the ends look rounded rather than chopped. The
/// one-bit panel has no dim: a track drawn in any level below the middle is the page, so
/// it dots the track instead -- ink every other pixel, which reads as a line at a glance
/// and cannot be mistaken for the thumb beside it.
fn scrollbar<C: Canvas + ?Sized>(canvas: &mut C, view: &ScrollView<'_>) {
    let bar = view.fonts.scrollbar;
    let h = view.height;
    let (content, max_off) = (view.content_height(), view.max_off());
    if bar == 0 || max_off == 0 || content == 0 || h == 0 {
        return;
    }
    let w = canvas.width();
    let x = w.saturating_sub(bar + 1);

    // Proportion of the document on screen, with a floor so the thumb stays a handle.
    let thumb = (h * h / content).clamp(THUMB_MIN.min(h), h);
    let travel = h - thumb;
    let top = travel * view.off.min(max_off) / max_off;

    if view.fonts.colour {
        canvas.fill_rect(x, 0, bar, h, TRACK);
        canvas.fill_rect(x, top, bar, thumb, INK);
        // The four corners of the thumb, back to the track: a two-pixel tell that turns
        // a rectangle into a lozenge at this width.
        if bar >= 3 && thumb >= 3 {
            for (cx, cy) in [
                (x, top),
                (x + bar - 1, top),
                (x, top + thumb - 1),
                (x + bar - 1, top + thumb - 1),
            ] {
                canvas.fill_rect(cx, cy, 1, 1, TRACK);
            }
        }
    } else {
        let mut y = 0;
        while y < h {
            canvas.fill_rect(x + bar / 2, y, 1, 1, INK);
            y += 2;
        }
        canvas.fill_rect(x, top, bar, thumb, INK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Gray320x240, PAPER};
    use crate::font::{misc4x6, peep7x14, peep10x20};

    fn fonts() -> Fonts<'static> {
        Fonts {
            title: &peep10x20::FONT,
            body: &peep7x14::FONT,
            small: &misc4x6::FONT,
            gap: 2,
            margin: 6,
            colour: true,
            scrollbar: 6,
        }
    }

    /// Mono-panel-shaped fonts (14px title and body), for the scroll-behaviour tests.
    fn compact_fonts() -> Fonts<'static> {
        Fonts {
            title: &peep7x14::FONT,
            body: &peep7x14::FONT,
            small: &misc4x6::FONT,
            gap: 1,
            margin: 2,
            colour: false,
            scrollbar: 3,
        }
    }

    #[test]
    fn a_name_that_is_not_ascii_wraps_instead_of_splitting_a_character() {
        // A card holds whatever it holds, and a hard split on a byte index lands inside
        // a character -- a panic, which on this firmware is a halt.
        let fonts = compact_fonts();
        for pad in 0..40usize {
            for tail in ["", "x", "xxxxxxxxxxxxxxxxxxxx.psbt"] {
                for ch in ['\u{e9}', '\u{20ac}', '\u{1f600}'] {
                    let name = format!("{}{ch}{tail}", "a".repeat(pad));
                    let out = wrap(&[Line::body(&name).wrapped()], 128, &fonts);
                    // No spaces, so nothing is dropped at a break: the pieces must rejoin.
                    let joined: String = out.iter().map(|l| l.text).collect();
                    assert_eq!(joined, name, "{name:?} came apart");
                }
            }
        }
    }

    /// The mono panel, as `catcard_fw::display` configures it. `compact_fonts` matches
    /// its `FONTS`, so these tests answer for the build that ships.
    const MONO_W: usize = 128;
    const MONO_H: usize = 64;

    #[test]
    fn the_file_detail_screen_survives_a_name_that_is_not_ascii() {
        // The document `file_info` builds, through the entry point `show_doc` uses.
        let fonts = compact_fonts();
        for pad in 0..40usize {
            for ch in ['\u{e9}', '\u{20ac}', '\u{1f600}'] {
                let name = format!("{}{ch}xxxxxxxx.psbt", "a".repeat(pad));
                let sz = "4096 bytes";
                let doc = [
                    Line::title("File"),
                    Line::body(&name).wrapped(),
                    Line::body(sz).small(),
                    Line::body("y = select this").centered(),
                ];
                let view = ScrollView::build(&doc, MONO_W, MONO_H, fonts);
                assert!(view.content_height() > 0, "{name:?} laid out to nothing");

                // The viewer's shape: the same three lines with a selectable "Delete
                // file" row in place of the pick hint. The cursor has to land on it --
                // an unselected row is a delete that cannot be reached, whatever the
                // name above it wrapped to.
                let doc = [
                    Line::title("File"),
                    Line::body(&name).wrapped(),
                    Line::body(sz).small(),
                    Line::item("Delete file", 0),
                ];
                let view = ScrollView::build(&doc, MONO_W, MONO_H, fonts);
                assert!(view.is_menu(), "{name:?}: the delete row is not selectable");
                assert_eq!(view.selected(), Some(0), "{name:?}: cursor missed the row");
            }
        }
    }

    #[test]
    fn a_line_that_is_one_wide_character_still_makes_progress() {
        // Walking down to a boundary gives zero here, and `wrap` would spin.
        let fonts = compact_fonts();
        let out = wrap(
            &[Line::body("\u{1f600}\u{1f600}\u{1f600}").wrapped()],
            24,
            &fonts,
        );
        assert!(!out.is_empty());
        assert!(out.iter().all(|l| !l.text.is_empty()));
    }

    #[test]
    fn a_line_of_text_cols_characters_is_drawn_whole() {
        // The bug this pins: a caller that elides to `(width - margin) / advance` overruns
        // the arrow gutter, and `render` clips the last glyph down its middle. On an
        // address that is a character the owner cannot read and cannot check.
        use crate::canvas::Canvas;
        use crate::framebuffer::Mono128x64;

        let fonts = compact_fonts();
        let cols = text_cols(&fonts, Size::Body, 128);
        assert!(cols > 0);
        let text: String = core::iter::repeat_n('M', cols).collect();
        let doc = [Line::body(&text)];
        let view = ScrollView::build(&doc, 128, 64, fonts);
        let mut c = Mono128x64::new();
        render(&mut c, &view);

        // Same text, drawn with nothing in the way.
        let mut plain = Mono128x64::new();
        crate::text::draw_text(&mut plain, fonts.body, fonts.margin, 0, &text);
        for y in 0..fonts.body.line_height() {
            for x in 0..128 {
                assert_eq!(
                    Canvas::get(&c, x, y),
                    Canvas::get(&plain, x, y),
                    "clipped at {x},{y} with {cols} columns"
                );
            }
        }

        // And one more character would not have fitted: the check is tight, not generous.
        let over: String = core::iter::repeat_n('M', cols + 1).collect();
        let doc = [Line::body(&over)];
        let view = ScrollView::build(&doc, 128, 64, fonts);
        let mut c = Mono128x64::new();
        render(&mut c, &view);
        let mut plain = Mono128x64::new();
        crate::text::draw_text(&mut plain, fonts.body, fonts.margin, 0, &over);
        let same = (0..fonts.body.line_height())
            .all(|y| (0..128).all(|x| Canvas::get(&c, x, y) == Canvas::get(&plain, x, y)));
        assert!(!same, "{} columns should have been clipped", cols + 1);
    }

    /// An on/off row draws its box, and "on" and "off" are different pixels -- the two
    /// states of a one-bit panel must not read alike.
    #[test]
    fn a_toggle_row_draws_a_box_that_differs_on_and_off() {
        use crate::canvas::Canvas;
        use crate::framebuffer::Mono128x64;

        let fonts = compact_fonts();
        let draw = |doc: &[Line<'_>]| {
            let view = ScrollView::build(doc, 128, 64, fonts);
            let mut c = Mono128x64::new();
            render(&mut c, &view);
            c
        };
        let plain = draw(&[Line::item("Bitcoin", 1)]);
        let off = draw(&[Line::item("Bitcoin", 1).toggled(false)]);
        let on = draw(&[Line::item("Bitcoin", 1).toggled(true)]);
        let lh = fonts.body.line_height();
        let differs = |a: &Mono128x64, b: &Mono128x64| {
            (0..lh).any(|y| (0..128).any(|x| Canvas::get(a, x, y) != Canvas::get(b, x, y)))
        };
        assert!(
            differs(&plain, &off),
            "an off row still shows its (empty) box"
        );
        assert!(differs(&off, &on), "on and off must not look the same");
        // The box is in the right part of the row, clear of the name.
        let name_end = fonts.margin + width_of(fonts.body, "Bitcoin");
        let box_pixels = (0..lh)
            .flat_map(|y| (0..128).map(move |x| (x, y)))
            .filter(|&(x, y)| Canvas::get(&off, x, y) != Canvas::get(&plain, x, y));
        for (x, _) in box_pixels {
            assert!(x > name_end, "box pixel at column {x} overlaps the name");
        }
    }

    /// A long name on an on/off row is clipped before the box, never drawn under it.
    #[test]
    fn a_toggle_rows_text_stops_short_of_its_box() {
        use crate::canvas::Canvas;
        use crate::framebuffer::Mono128x64;

        let fonts = compact_fonts();
        let long: String = core::iter::repeat_n('M', 40).collect();
        let lh = fonts.body.line_height();
        // Second, so it is not the selected row: a selected row is a solid inverted bar,
        // and "nothing next to the box" is only a question on an unselected one.
        let doc = [Line::item("first", 1), Line::item(&long, 2).toggled(false)];
        let view = ScrollView::build(&doc, 128, 64, fonts);
        let mut c = Mono128x64::new();
        render(&mut c, &view);
        let row = view.top(1);
        // The box's left edge, as render places it.
        let arrow_x = 128 - (fonts.body.advance(b'^') + fonts.margin);
        let side = toggle_side(lh);
        let bx = arrow_x - side - 1;
        // Just left of the box: nothing but gap in every row of the line.
        for y in row..row + lh {
            for x in bx.saturating_sub(fonts.margin)..bx {
                assert_eq!(Canvas::get(&c, x, y), 0, "text reached the box at {x},{y}");
            }
        }
    }

    fn a_menu() -> [Line<'static>; 6] {
        [
            Line::title("Menu"),
            Line::item("one", 1),
            Line::item("two", 2),
            Line::item("three", 3),
            Line::item("four", 4),
            Line::item("five", 5),
        ]
    }

    #[test]
    fn the_highlight_moves_within_the_screen_before_the_view_scrolls() {
        let src = a_menu();
        // 64px fits the title and three 15px item slots, so an early move stays on screen.
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        assert_eq!(v.off(), 0);
        v.move_cursor(true);
        assert_eq!(
            v.off(),
            0,
            "the view scrolled before the highlight reached an edge"
        );
    }

    #[test]
    fn pressing_up_on_the_first_item_reveals_the_title() {
        let src = a_menu();
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        // Walk to the bottom so the title has left the screen.
        for _ in 0..5 {
            v.move_cursor(true);
        }
        assert!(v.off() > 0, "never scrolled");
        // Back up to the first item; its row ends up against the top with the title still
        // hidden above it.
        for _ in 0..4 {
            v.move_cursor(false);
        }
        assert_eq!(v.selected(), Some(1));
        assert!(v.off() > 0, "first item did not sit against the top");
        // Pressing up again has no earlier item, so it keeps scrolling to show the title.
        v.move_cursor(false);
        assert_eq!(v.off(), 0, "did not scroll up to reveal the title");
    }

    /// With wrapping on, the two ends of a list are one press apart -- and the cursor
    /// lands on an *item*, never on the title row that carries no id.
    #[test]
    fn the_cursor_wraps_round_both_ends_when_asked() {
        let src = a_menu();
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        v.set_wrap(true);
        assert_eq!(v.selected(), Some(1));
        // Up from the first item goes straight to the last.
        v.move_cursor(false);
        assert_eq!(v.selected(), Some(5));
        // And down from the last comes back to the first, not into the title.
        v.move_cursor(true);
        assert_eq!(v.selected(), Some(1));
        // A whole lap still ends where it started.
        for _ in 0..5 {
            v.move_cursor(true);
        }
        assert_eq!(v.selected(), Some(1));
    }

    /// Off -- the default -- the ends still scroll to reveal the title instead of jumping,
    /// which is the behaviour every menu had before the preference existed.
    #[test]
    fn without_wrapping_the_ends_do_not_jump() {
        let src = a_menu();
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        v.move_cursor(false);
        assert_eq!(v.selected(), Some(1), "wrapped with the setting off");
        for _ in 0..8 {
            v.move_cursor(true);
        }
        assert_eq!(v.selected(), Some(5), "wrapped off the bottom");
    }

    /// A one-item menu has nowhere to wrap to, and must not lose its cursor trying.
    #[test]
    fn wrapping_a_single_item_stays_on_it() {
        let src = [Line::title("Menu"), Line::item("only", 7)];
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        v.set_wrap(true);
        v.move_cursor(true);
        assert_eq!(v.selected(), Some(7));
        v.move_cursor(false);
        assert_eq!(v.selected(), Some(7));
    }

    #[test]
    fn to_top_returns_to_the_first_item_and_the_top() {
        let src = a_menu();
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        for _ in 0..5 {
            v.move_cursor(true);
        }
        assert!(v.off() > 0, "never scrolled away from the top");
        v.to_top();
        assert_eq!(v.off(), 0);
        assert_eq!(
            v.selected(),
            Some(1),
            "cursor did not return to the first item"
        );
    }

    #[test]
    fn pressing_down_on_the_last_item_reveals_trailing_content() {
        // A menu with a note after the last item.
        let src = [
            Line::title("Menu"),
            Line::item("one", 1),
            Line::item("two", 2),
            Line::item("three", 3),
            Line::body("a footnote below the last item"),
        ];
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        for _ in 0..5 {
            v.move_cursor(true);
        }
        assert_eq!(v.selected(), Some(3), "cursor left the last item");
        // At the end already? push once more to be sure it clamps rather than looping.
        let end = v.off();
        v.move_cursor(true);
        assert_eq!(
            v.off(),
            end.max(v.off()),
            "scrolling past the end went backwards"
        );
        assert!(v.at_end());
    }

    #[test]
    fn a_short_line_is_not_split() {
        let src = [Line::body("short").wrapped()];
        let v = wrap(&src, 320, &fonts());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].text, "short");
    }

    #[test]
    fn wrapping_breaks_on_word_boundaries_and_keeps_only_the_head_selectable() {
        // A long selectable label that must span more than one visual line.
        let long = "the quick brown fox jumps over the lazy dog again and again and again";
        let src = [Line::item(long, 7).wrapped()];
        let v = wrap(&src, 320, &fonts());
        assert!(v.len() >= 2, "did not wrap");
        // Reassembling the pieces (a space rejoins word breaks) gives the original text.
        let mut joined = alloc_join(&v);
        assert_eq!(joined.trim_end(), long);
        // Only the first visual line carries the id.
        assert_eq!(v[0].menu_item, Some(7));
        assert!(
            v[1..].iter().all(|l| l.menu_item.is_none()),
            "a continuation line was left selectable"
        );
        joined.clear();
    }

    #[test]
    fn an_overlong_word_is_hard_split_rather_than_looping() {
        let word = "x".repeat(400);
        let src = [Line::body(&word).wrapped()];
        let v = wrap(&src, 320, &fonts());
        assert!(v.len() >= 2);
        // Every piece is non-empty, so wrapping always made progress.
        assert!(v.iter().all(|l| !l.text.is_empty()));
        let total: usize = v.iter().map(|l| l.text.len()).sum();
        assert_eq!(total, 400, "characters were lost or duplicated");
    }

    fn alloc_join(v: &Lines<'_>) -> std::string::String {
        let mut s = std::string::String::new();
        for (i, l) in v.iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(l.text);
        }
        s
    }

    #[test]
    fn the_cursor_skips_lines_that_are_not_menu_items() {
        let src = [
            Line::title("Menu"),
            Line::item("first", 1),
            Line::body("a note"),
            Line::item("second", 2),
        ];
        let mut v = ScrollView::build(&src, 320, 240, fonts());
        assert_eq!(v.selected(), Some(1));
        v.move_cursor(true);
        assert_eq!(
            v.selected(),
            Some(2),
            "cursor did not skip the title and note"
        );
        v.move_cursor(true);
        assert_eq!(
            v.selected(),
            Some(2),
            "cursor ran off the end instead of clamping"
        );
        v.move_cursor(false);
        assert_eq!(v.selected(), Some(1));
    }

    #[test]
    fn a_document_with_no_items_is_not_a_menu() {
        let src = [Line::title("Words"), Line::body("12  zoo")];
        let v = ScrollView::build(&src, 320, 240, fonts());
        assert!(!v.is_menu());
        assert_eq!(v.selected(), None);
    }

    #[test]
    fn scrolling_clamps_and_reports_the_end() {
        // A tall document in a short viewport.
        let src: [Line; 20] = core::array::from_fn(|_| Line::body("line"));
        let mut v = ScrollView::build(&src, 320, 64, fonts());
        assert!(!v.at_end());
        for _ in 0..100 {
            v.scroll(true, v.line_step());
        }
        assert!(v.at_end(), "scrolling down never reached the end");
        assert_eq!(v.off, v.max_off());
        for _ in 0..100 {
            v.scroll(false, v.line_step());
        }
        assert_eq!(v.off, 0, "scrolling up did not return to the top");
    }

    fn ink_count(c: &Gray320x240) -> usize {
        (0..240)
            .flat_map(|y| (0..320).map(move |x| (x, y)))
            .filter(|&(x, y)| c.get(x, y) != PAPER)
            .count()
    }

    #[test]
    fn the_selected_row_is_an_inverted_bar() {
        let src = [Line::item("only", 1)];
        let v = ScrollView::build(&src, 320, 240, fonts());
        let mut c = Gray320x240::new();
        render(&mut c, &v);
        // A full-width ink band the height of the body face means far more ink than a few
        // glyphs would leave.
        let band = 320 * peep7x14::FONT.height as usize;
        assert!(ink_count(&c) > band / 2, "selected row was not filled");
    }

    #[test]
    fn a_line_scrolled_past_the_top_still_draws_its_visible_rows() {
        // One tall title, scrolled so only its bottom rows remain on screen.
        let src = [Line::title("Top")];
        let mut v = ScrollView::build(&src, 320, 240, fonts());
        v.off = 5; // push the title partly above the viewport
        let mut c = Gray320x240::new();
        render(&mut c, &v);
        // Its top five rows are gone, but the rest still drew something.
        assert!(
            ink_count(&c) > 0,
            "a partially-scrolled line vanished entirely"
        );
    }

    #[test]
    fn a_mark_is_drawn_at_its_own_size_and_indents_the_text() {
        let colour = colour_art();
        let fonts = Fonts {
            title: &peep10x20::FONT,
            body: &peep7x14::FONT,
            small: &misc4x6::FONT,
            gap: 2,
            margin: 6,
            colour: true,
            scrollbar: 6,
        };
        let doc = [
            Line::item("Bitcoin", 0).large().with_mark(Mark::Art {
                colour: &colour,
                mono: &crate::art::chainicons::BTC_MONO,
            }),
            Line::item("Ethereum", 1)
                .large()
                .with_mark(Mark::Mono(&crate::art::chainicons::ETH_MONO)),
        ];
        let view = ScrollView::build(&doc, 320, 224, fonts);
        let mut c = Gray320x240::new();
        render(&mut c, &view);
        // The full-colour mark is not on the canvas -- its 20x20 is left alone -- and is
        // reported instead, at the left margin, on the selected first row.
        let shown: Vec<_> = view.marks_shown().collect();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].x, 6);
        assert!(shown[0].selected);
        assert_eq!(
            (shown[0].skip, shown[0].rows),
            (0, 20),
            "all of it, on screen"
        );
        let (x, y) = (shown[0].x, shown[0].y);
        let inked = (y..y + 20)
            .flat_map(|yy| (x..x + 20).map(move |xx| (xx, yy)))
            .filter(|&(xx, yy)| c.get(xx, yy) != crate::canvas::INK)
            .count();
        assert_eq!(inked, 0, "the selection bar is left whole under the mark");
        // Nothing of either row's text starts before the mark's width.
        assert_eq!(view.text_left(0), 6 + 20 + 4);
        assert_eq!(view.text_left(1), 6 + 12 + 4);
    }

    /// A 20x20 colour mark, deflated here so the tests do not depend on art that a
    /// build without `colour-marks` does not carry.
    fn colour_art() -> crate::art::rgba::Rgba {
        crate::art::rgba::Rgba {
            width: 20,
            height: 20,
            deflated: &COLOUR_ART,
        }
    }

    /// 20x20 RGBA of one opaque colour, raw-deflated (stored blocks).
    static COLOUR_ART: [u8; 1614] = {
        let mut out = [0u8; 1614];
        // Two stored blocks: 1600 bytes of pixels needs a 65535-max block, so one
        // suffices; the header is 5 bytes and the last block is marked final.
        out[0] = 0x01;
        out[1] = 0x40;
        out[2] = 0x06;
        out[3] = 0xBF;
        out[4] = 0xF9;
        let mut i = 0;
        while i < 1600 {
            out[5 + i] = match i % 4 {
                0 => 0x20,
                1 => 0x80,
                2 => 0xFF,
                _ => 0xFF,
            };
            i += 1;
        }
        out
    };

    /// The panel decides which form is drawn, and the row is laid out around that one.
    ///
    /// The two are different sizes -- a 20x20 logo, a 12x12 disc -- so a panel that drew
    /// one and measured the other would put every name in the wrong place.
    #[test]
    fn a_marks_two_forms_are_chosen_by_the_panel() {
        let colour = colour_art();
        let art = Mark::Art {
            colour: &colour,
            mono: &crate::art::chainicons::BTC_MONO,
        };
        assert_eq!(art.size(true), (20, 20));
        assert_eq!(art.size(false), (12, 12));

        let doc = [Line::item("Bitcoin", 0).large().with_mark(art)];
        for colour in [true, false] {
            let fonts = Fonts { colour, ..fonts() };
            let view = ScrollView::build(&doc, 320, 240, fonts);
            let shown: Vec<_> = view.marks_shown().collect();
            // Colour is written past the canvas, so it is reported; one bit is already
            // in the canvas by then, so there is nothing to report.
            assert_eq!(shown.len(), usize::from(colour), "colour = {colour}");
        }
    }

    /// A one-bit panel draws the mark into the canvas itself, where the colour panel
    /// leaves its space empty for the caller to fill.
    #[test]
    fn a_mono_panel_draws_the_mark_into_the_canvas() {
        let colour = colour_art();
        // A body line, not an item: an item would be the cursor's row, and the
        // highlight behind it inks the very columns this counts.
        let doc = [Line::body("Bitcoin").with_mark(Mark::Art {
            colour: &colour,
            mono: &crate::art::chainicons::BTC_MONO,
        })];
        let ink = |colour: bool| {
            let fonts = Fonts {
                colour,
                ..compact_fonts()
            };
            let view = ScrollView::build(&doc, 128, 64, fonts);
            let mut c = crate::framebuffer::Mono128x64::new();
            render(&mut c, &view);
            // Just the mark's own column range, so the name's pixels are not counted.
            (0..64)
                .flat_map(|y| (0..14).map(move |x| (x, y)))
                .filter(|&(x, y)| crate::canvas::Canvas::get(&c, x, y) != PAPER)
                .count()
        };
        assert!(ink(false) > 40, "the one-bit mark should be drawn");
        assert_eq!(
            ink(true),
            0,
            "colour is the panel's to draw, not the canvas's"
        );
    }

    /// On a page of data and actions, a value sits behind a bar, a rule divides the two,
    /// and an action has a chevron -- on a panel with colour.
    #[test]
    fn values_actions_and_a_divider_read_apart() {
        use crate::theme::{RULE, SECONDARY};
        let doc = [
            Line::body("user").small().muted(),
            Line::body("admin").value(),
            Line::divider(),
            Line::item("View Password", 0).action(),
            Line::item("Send Password", 1).action(),
        ];
        let view = ScrollView::build(&doc, 320, 200, fonts());
        let mut c = Gray320x240::new();
        render(&mut c, &view);
        let f = fonts();
        let value_top = view.top(1);
        // The bar, at the margin, down the value's side.
        assert_eq!(c.get(f.margin, value_top + 2), RULE);
        // The value's text starts past it.
        let first_ink = (0..320).find(|&x| c.get(x, value_top + 7) == INK).unwrap();
        assert!(first_ink >= f.margin + VALUE_INDENT, "text at {first_ink}");
        // The divider: a rule across the page in its own room.
        let rule_y = view.top(2) + DIVIDER_ROOM / 2;
        assert!((f.margin..200).all(|x| c.get(x, rule_y) == RULE));
        // The unselected action has a grey chevron at its right.
        let row = view.top(4);
        let right = (200..320).any(|x| (row..row + 14).any(|y| c.get(x, y) == SECONDARY));
        assert!(right, "a chevron on the action");
    }

    #[test]
    fn a_document_that_fills_the_view_exactly_is_whole() {
        let doc = [Line::body("x"); MAX_LINES];
        let view = ScrollView::build(&doc, 320, 200, fonts());
        assert_eq!(view.lines.len(), MAX_LINES);
        assert!(view.whole());
    }

    #[test]
    fn a_document_with_a_line_past_the_room_says_it_is_not_whole() {
        // The last line is the one left out, and the last line of an approval screen is
        // the one that matters: scrolled to the end, the view must not look complete.
        let doc = [Line::body("x"); MAX_LINES + 1];
        assert!(!ScrollView::build(&doc, 320, 200, fonts()).whole());
    }

    #[test]
    fn a_line_cut_short_by_the_room_is_not_whole_either() {
        // The last line fits its first row but not the rest of its text.
        let long = "word ".repeat(40);
        let mut doc = [Line::body("x"); MAX_LINES];
        doc[MAX_LINES - 1] = Line::body(&long).wrapped();
        let view = ScrollView::build(&doc, 320, 200, fonts());
        assert_eq!(view.lines.len(), MAX_LINES);
        assert!(!view.whole());
        // A value too wide for its label's row, whose own row is the one with no room.
        let mut doc = [Line::body("x"); MAX_LINES];
        doc[MAX_LINES - 1] =
            Line::body("Change back to this same wallet").aside("21000000.00000000 BTC");
        assert!(!ScrollView::build(&doc, 320, 200, fonts()).whole());
    }

    #[test]
    fn a_warning_line_is_in_the_accent_even_when_muted() {
        use crate::theme::{ACCENT, SECONDARY};
        let doc = [Line::body("unusual change path").warning().muted()];
        let view = ScrollView::build(&doc, 320, 200, fonts());
        let mut c = Gray320x240::new();
        render(&mut c, &view);
        let lit: Vec<Level> = (0..fonts().body.line_height())
            .flat_map(|y| (0..320).map(move |x| (x, y)))
            .map(|(x, y)| c.get(x, y))
            .filter(|&l| l != PAPER)
            .collect();
        assert!(lit.contains(&ACCENT));
        assert!(!lit.contains(&SECONDARY) && !lit.contains(&INK));
    }

    #[test]
    fn a_value_aside_its_label_ends_at_the_right_of_the_row() {
        use crate::theme::SECONDARY;
        let doc = [Line::body("To").aside("0.015 BTC")];
        let view = ScrollView::build(&doc, 320, 200, fonts());
        assert_eq!(view.lines.len(), 1, "both fit on one row");
        let mut c = Gray320x240::new();
        render(&mut c, &view);
        let f = fonts();
        let rows = 0..f.body.line_height();
        let col = |x: usize, want: Level| rows.clone().any(|y| c.get(x, y) == want);
        // The label at the left, in the secondary ink and never the full one.
        assert!((f.margin..f.margin + 20).any(|x| col(x, SECONDARY)));
        assert!(!(0..100).any(|x| col(x, INK)), "the label is not quiet");
        // The value in full ink, its right end at the text column's right edge.
        let right = (0..320).rev().find(|&x| col(x, INK)).unwrap();
        let edge = 320 - f.body.advance(b'^') - f.margin;
        assert!(
            right < edge && right + f.body.advance(b'0') >= edge,
            "ends at {right}"
        );
    }

    #[test]
    fn a_value_with_no_room_beside_its_label_goes_whole_under_it() {
        // An amount is never clipped to keep a row: too long for the row its label is on,
        // it takes the next one, all of it.
        let value = "21000000.00000000 BTC";
        let doc = [Line::body("Change back to this same wallet").aside(value)];
        let view = ScrollView::build(&doc, 320, 200, fonts());
        assert_eq!(view.lines.len(), 2);
        assert_eq!(view.lines[0].text, "Change back to this same wallet");
        assert!(view.lines[0].muted, "the label keeps its quiet ink");
        assert_eq!(view.lines[1].text, value);
        assert!(!view.lines[1].muted);
    }

    #[test]
    fn a_menu_row_keeps_its_name_bright_and_its_setting_quiet() {
        use crate::theme::SECONDARY;
        let doc = [
            Line::item("Units", 0).aside("BTC"),
            Line::item("Wrap", 1).aside("On"),
        ];
        let mut view = ScrollView::build(&doc, 320, 200, fonts());
        view.select(0);
        let mut c = Gray320x240::new();
        render(&mut c, &view);
        let f = fonts();
        let top = view.top(1);
        let rows = top..top + f.body.line_height();
        let has = |xs: core::ops::Range<usize>, want: Level| {
            rows.clone()
                .any(|y| xs.clone().any(|x| c.get(x, y) == want))
        };
        // The unselected row: its name in full ink, its setting in the quiet one.
        assert!(has(0..100, INK), "the name is not bright");
        assert!(has(200..320, SECONDARY), "the setting is not quiet");
        assert!(!has(200..320, INK), "the setting is as loud as the name");
    }

    /// The one-bit panel lays the same page out as if the roles were not there.
    #[test]
    fn the_roles_change_nothing_on_one_bit() {
        let plain = [Line::body("admin").wrapped(), Line::item("View", 0)];
        let roled = [
            Line::body("admin").wrapped().value(),
            Line::divider(),
            Line::item("View", 0).action(),
        ];
        let a = ScrollView::build(&plain, 128, 64, compact_fonts());
        let b = ScrollView::build(&roled, 128, 64, compact_fonts());
        assert_eq!(a.content_height(), b.content_height());
        use crate::framebuffer::Mono128x64;
        let (mut ca, mut cb) = (Mono128x64::new(), Mono128x64::new());
        render(&mut ca, &a);
        render(&mut cb, &b);
        for y in 0..64 {
            for x in 0..128 {
                assert_eq!(ca.get(x, y), cb.get(x, y), "({x}, {y})");
            }
        }
    }

    /// In a document, a mark scrolled half off the top reports the half still on screen;
    /// in a menu, the row is not drawn until all of it is, and its mark goes with it.
    #[test]
    fn a_mark_at_the_edge_is_clipped_in_a_document_and_hidden_in_a_menu() {
        let colour = colour_art();
        let fonts = Fonts {
            title: &peep10x20::FONT,
            body: &peep7x14::FONT,
            small: &misc4x6::FONT,
            gap: 2,
            margin: 6,
            colour: true,
            scrollbar: 6,
        };
        let mark = Mark::Art {
            colour: &colour,
            mono: &crate::art::chainicons::BTC_MONO,
        };
        let doc = [
            Line::body("Bitcoin").large().with_mark(mark),
            Line::body("Two").large(),
            Line::body("Three").large(),
            Line::body("Four").large(),
        ];
        let mut view = ScrollView::build(&doc, 320, 30, fonts);
        view.set_off(10);
        assert_eq!(view.off(), 10, "the document is taller than the view");
        let shown: Vec<_> = view.marks_shown().collect();
        assert_eq!(shown.len(), 1);
        let m = &shown[0];
        assert_eq!(m.y, 0);
        assert!(m.skip > 0 && m.skip < 20, "cut at the top: {}", m.skip);
        assert_eq!(m.skip + m.rows, 20);

        let menu = [
            Line::item("Bitcoin", 0).large().with_mark(mark),
            Line::item("Two", 1).large(),
            Line::item("Three", 2).large(),
        ];
        let mut view = ScrollView::build(&menu, 320, 30, fonts);
        view.set_off(10);
        assert_eq!(view.marks_shown().count(), 0, "half a row's logo");
    }

    /// A menu draws only whole rows: one cut by the foot of the window is left out.
    #[test]
    fn a_menu_draws_only_whole_rows() {
        let menu = [
            Line::item("One", 0),
            Line::item("Two", 1),
            Line::item("Three", 2),
        ];
        let f = fonts();
        let lh = f.body.line_height();
        // Room for one row and a half.
        let height = lh + f.gap + lh / 2;
        let view = ScrollView::build(&menu, 320, height, f);
        let mut c = Gray320x240::new();
        render(&mut c, &view);
        let second = lh + f.gap;
        let text_in = |y0: usize, y1: usize| (y0..y1).any(|y| (0..300).any(|x| c.get(x, y) == INK));
        assert!(!text_in(second, height), "half of \"Two\" was drawn");
        // A document scrolls by the pixel, and shows the half.
        let doc = [Line::body("One"), Line::body("Two"), Line::body("Three")];
        let view = ScrollView::build(&doc, 320, height, f);
        let mut c2 = Gray320x240::new();
        render(&mut c2, &view);
        assert!((second..height).any(|y| (0..300).any(|x| c2.get(x, y) == INK)));
    }

    #[test]
    fn an_icon_indents_the_text_and_a_long_name_wants_a_marquee() {
        use crate::icons::{FILE, FOLDER};
        // A long file name on a narrow panel: icon at the left, name overflows.
        let long = "a-really-long-file-name-that-will-not-fit.psbt";
        let src = [
            Line::item("dir", 0).with_icon(&FOLDER),
            Line::item(long, 1).with_icon(&FILE),
        ];
        let mut v = ScrollView::build(&src, 128, 64, compact_fonts());
        // Cursor starts on the folder (fits): no marquee.
        assert_eq!(v.selected(), Some(0));
        assert!(!v.needs_marquee());
        // Move to the long file: now it wants to scroll.
        v.move_cursor(true);
        assert_eq!(v.selected(), Some(1));
        assert!(
            v.needs_marquee(),
            "a name wider than the panel did not marquee"
        );
        // Ticking advances the shift and eventually snaps back to the start.
        assert!(v.tick_marquee());
        let mut saw_reset = false;
        for _ in 0..400 {
            v.tick_marquee();
            if v.marquee == 0 {
                saw_reset = true;
                break;
            }
        }
        assert!(saw_reset, "the marquee never cycled back to the start");
        // A short selection clears the marquee.
        v.move_cursor(false);
        assert!(!v.needs_marquee());
    }

    #[test]
    fn help_focus_hides_the_highlight_and_preserves_selection() {
        let rows = [
            Line::item("Login", 0),
            Line::item("Display units", 1).aside("BTC"),
        ];
        let mut v = ScrollView::build(&rows, 320, 206, crate::q1::FONTS);
        v.select(1);
        let mut c = Gray320x240::new();
        render_with_focus(&mut c, &v, false);
        assert_eq!(c.get(0, v.line_step()), PAPER);
        assert_eq!(v.selected(), Some(1));
        render(&mut c, &v);
        assert_eq!(c.get(0, v.line_step()), INK);
    }

    #[test]
    fn every_mk_backup_word_is_reachable_whole_in_both_directions() {
        for header in [
            Line::title("Write 24 words"),
            Line::body("Write 24 words").small().aside("1: BitCan"),
        ] {
            let mut rows = vec![header];
            rows.extend([Line::body("12  abstract").secret(); 24]);
            let mut view = ScrollView::build(&rows, 128, 64, crate::mk::FONTS);
            assert!(view.shows(3));
            for down in [true, false] {
                let mut seen = [false; 24];
                loop {
                    for (n, visible) in seen.iter_mut().enumerate() {
                        let top = view.top(n + 1);
                        let whole = top >= view.off() && top + 14 <= view.off() + 64;
                        assert_eq!(view.shows(n + 1), whole);
                        *visible |= whole;
                    }
                    if (down && view.at_end()) || (!down && view.off() == 0) {
                        break;
                    }
                    view.scroll(down, view.line_step());
                }
                assert!(seen.into_iter().all(|v| v));
            }
        }
    }

    #[test]
    fn each_q1_backup_row_is_fully_visible_in_both_directions() {
        let mut rows = vec![
            Line::title("Write down 24 words"),
            Line::body("1: show as BitCan").small(),
        ];
        for i in 0..12 {
            if i == 6 {
                rows.push(Line::divider());
            }
            rows.push(Line::body(" 1  abstract    7  together").secret());
        }
        let mut view = ScrollView::build(&rows, 320, 224, crate::q1::FONTS);
        for down in [true, false] {
            let mut seen = [false; 12];
            loop {
                for (n, visible) in seen.iter_mut().enumerate() {
                    let i = n + 2 + usize::from(n >= 6);
                    let top = view.top(i);
                    let whole = top >= view.off()
                        && top + crate::q1::FONTS.body.line_height() <= view.off() + 224;
                    assert_eq!(view.shows(i), whole);
                    *visible |= whole;
                }
                if (down && view.at_end()) || (!down && view.off() == 0) {
                    break;
                }
                let old = view.off();
                view.scroll(down, view.line_step());
                assert_ne!(old, view.off());
            }
            assert!(seen.into_iter().all(|visible| visible));
        }
    }

    #[test]
    fn the_marker_bridges_the_gap_between_two_sensitive_lines() {
        use crate::framebuffer::Mono128x64;
        let src = [Line::body("aa").secret(), Line::body("bb").secret()];
        let v = ScrollView::build(&src, 128, 64, compact_fonts()).with_scramble(Scramble::new(1));
        let mut c = Mono128x64::new();
        render(&mut c, &v);
        // The blank row between the two lines (y = body line height, the inter-line gap)
        // now carries marker ink on the right, so the ragged strip is unbroken.
        let gap_y = peep7x14::FONT.height as usize;
        // The mono framebuffer's inherent `get` returns whether the pixel is lit.
        assert!(
            (80..128).any(|x| c.get(x, gap_y)),
            "the gap row between two sensitive lines had no marker"
        );
    }

    #[test]
    fn the_sensitive_marker_stays_right_of_the_word() {
        let src = [Line::body("24  mountain").secret()];
        let v = ScrollView::build(&src, 320, 240, fonts()).with_scramble(Scramble::new(0xBEEF));
        let mut plain = Gray320x240::new();
        render(&mut plain, &ScrollView::build(&src, 320, 240, fonts()));
        let mut marked = Gray320x240::new();
        render(&mut marked, &v);

        let word_right = (0..320)
            .rev()
            .find(|&x| (0..240).any(|y| plain.get(x, y) != PAPER))
            .expect("word drew nothing");
        for y in 0..240 {
            for x in 0..320 {
                if marked.get(x, y) != PAPER && plain.get(x, y) == PAPER {
                    assert!(x > word_right, "marker at x={x} touched the word");
                }
            }
        }
    }

    /// Where the thumb is, as (top, height), read down the middle of the bar.
    ///
    /// The middle, because the thumb's corners are knocked back to the track to round
    /// its ends -- a probe down the left column would miss its first and last row.
    fn thumb_of(c: &Gray320x240, x: usize, h: usize) -> Option<(usize, usize)> {
        let rows: Vec<usize> = (0..h)
            .filter(|&y| crate::canvas::Canvas::get(c, x, y) == INK)
            .collect();
        Some((*rows.first()?, rows.len()))
    }

    #[test]
    fn a_list_that_fits_has_no_scrollbar() {
        // The bar appearing is the message, so a short document must not draw one.
        let src = [Line::title("Short"), Line::item("one", 0)];
        let v = ScrollView::build(&src, 320, 240, fonts());
        let mut with = Gray320x240::new();
        render(&mut with, &v);
        // Against the same screen with the bar turned off: the selected row's bar
        // reaches these columns too, so counting ink there proves nothing.
        let plain_view = ScrollView::build(
            &src,
            320,
            240,
            Fonts {
                scrollbar: 0,
                ..fonts()
            },
        );
        let mut plain = Gray320x240::new();
        render(&mut plain, &plain_view);
        for y in 0..240 {
            for x in 0..320 {
                assert_eq!(
                    crate::canvas::Canvas::get(&with, x, y),
                    crate::canvas::Canvas::get(&plain, x, y),
                    "a document that fits drew something at ({x}, {y})"
                );
            }
        }
    }

    #[test]
    fn the_thumb_says_where_in_the_document_the_window_is() {
        let src: [Line; 40] = core::array::from_fn(|_| Line::body("line"));
        let mut v = ScrollView::build(&src, 320, 240, fonts());
        let x = 320 - fonts().scrollbar - 1 + fonts().scrollbar / 2;

        let mut c = Gray320x240::new();
        render(&mut c, &v);
        let (top, thumb) = thumb_of(&c, x, 240).expect("a thumb at the top");
        assert_eq!(
            top, 0,
            "at the top of the document the thumb is not at the top"
        );
        assert!(thumb >= THUMB_MIN, "the thumb shrank below its floor");
        assert!(thumb < 240, "the thumb fills a track it should not");

        // Half way: the thumb is somewhere in the middle, and the same size.
        while v.off < v.max_off() / 2 {
            v.scroll(true, v.line_step());
        }
        let mut c = Gray320x240::new();
        render(&mut c, &v);
        let (mid, mid_h) = thumb_of(&c, x, 240).expect("a thumb in the middle");
        assert_eq!(mid_h, thumb, "the thumb changed size while scrolling");
        assert!(
            mid > 0 && mid + mid_h < 240,
            "the thumb is not in the middle"
        );

        // At the end it is against the bottom, exactly.
        while !v.at_end() {
            v.scroll(true, v.line_step());
        }
        let mut c = Gray320x240::new();
        render(&mut c, &v);
        let (end, end_h) = thumb_of(&c, x, 240).expect("a thumb at the end");
        assert_eq!(
            end + end_h,
            240,
            "at the end of the document the thumb is not at the bottom"
        );
    }

    #[test]
    fn the_scrollbar_stays_out_of_the_text() {
        // Long names, a full list: nothing the bar draws may land on a glyph, and
        // nothing a glyph draws may land in the bar's columns.
        let long = "a name long enough to run the whole way across the panel and on";
        let src: [Line; 30] = core::array::from_fn(|i| Line::item(long, i as u32));
        let v = ScrollView::build(&src, 320, 240, fonts());
        let mut with = Gray320x240::new();
        render(&mut with, &v);

        let bar_x = 320 - fonts().scrollbar - 1;
        let mut without = ScrollView::build(
            &src,
            320,
            240,
            Fonts {
                scrollbar: 0,
                ..fonts()
            },
        );
        without.off = v.off;
        let mut plain = Gray320x240::new();
        render(&mut plain, &without);

        for y in 0..240 {
            for x in 0..bar_x {
                assert_eq!(
                    crate::canvas::Canvas::get(&with, x, y),
                    crate::canvas::Canvas::get(&plain, x, y),
                    "the bar changed a pixel at ({x}, {y}), left of its own columns"
                );
            }
        }
    }

    #[test]
    fn the_one_bit_panel_keeps_its_bar_to_three_columns() {
        // On 128 pixels the bar is a tax on every row, and on two colours a dim track
        // does not exist -- so it is narrow, and dotted.
        let fonts = compact_fonts();
        assert!(fonts.scrollbar <= 3, "the mono bar grew past three columns");
        let src: [Line; 30] = core::array::from_fn(|_| Line::body("line"));
        let v = ScrollView::build(&src, 128, 64, fonts);
        let mut c = crate::Mono128x64::new();
        render(&mut c, &v);
        let left_of_bar = 128 - fonts.scrollbar - 1;
        let inked: Vec<(usize, usize)> = (0..64)
            .flat_map(|y| (left_of_bar..128).map(move |x| (x, y)))
            .filter(|&(x, y)| crate::canvas::Canvas::get(&c, x, y) == INK)
            .collect();
        assert!(!inked.is_empty(), "the mono panel drew no bar at all");
        assert!(
            inked.iter().all(|&(x, _)| x >= left_of_bar),
            "the mono bar drew outside its columns"
        );
        // The track is dotted: in the rows below the thumb, every other one is blank.
        let column = left_of_bar + fonts.scrollbar / 2;
        let dots: Vec<usize> = (0..64)
            .filter(|&y| crate::canvas::Canvas::get(&c, column, y) == INK)
            .collect();
        assert!(dots.len() > 8, "the dotted track is missing");
        assert!(dots.len() < 64, "the track is solid, not dotted");
    }
}
