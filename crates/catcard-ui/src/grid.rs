//! A grid of icons with labels under them: the Q1's main menu.
//!
//! Six things a person does, laid out so the one they want is a glance rather than a
//! scroll. A list is the right shape for fifteen settings; it is the wrong shape for the
//! half-dozen places everything else hangs off, where the shape of the menu is itself
//! worth learning.
//!
//! Geometry is derived from the canvas rather than fixed, so the same code lays out
//! whatever height the status bar leaves. What is *not* derived is the icon size: art is
//! drawn at one size and scaling pixel art is how it stops being pixel art, so
//! [`ICON`] is a constant the art is authored against and the rest gives way around it.
//!
//! # One palette for the row
//!
//! The canvas holds an index per pixel and the panel maps those through a 16-entry
//! palette at send time, so everything on one scanline shares one palette. Three icons
//! side by side are on the same scanlines, so **they share a palette**; the two rows are
//! on different scanlines, so they need not share with each other. That is the budget
//! the art is authored to, and why the renderer here draws indices and never colours.

use crate::art::indexed::Indexed;
use crate::canvas::{Canvas, INK, Level, PAPER};
use crate::face::Face;
use crate::text::{draw_text_in, width_of};

/// Columns, and rows: six cells.
pub const COLS: usize = 3;
pub const ROWS: usize = 2;
pub const CELLS: usize = COLS * ROWS;

/// The size every icon is authored at, in pixels, square.
///
/// Fixed rather than fitted: pixel art scaled to fit is pixel art with the decisions
/// blurred out of it. The cell is built around this.
pub const ICON: usize = 64;

/// Space between the icon and its label.
const LABEL_GAP: usize = 4;

/// One cell: what it shows and what it is called.
#[derive(Copy, Clone)]
pub struct Cell<'a> {
    pub label: &'a str,
    /// `None` renders the cell's frame and label with no art, which is what a build
    /// whose icons have not landed yet looks like -- deliberately, rather than
    /// substituting something that would read as the wrong icon.
    pub icon: Option<&'a Indexed>,
}

/// Where a cell sits on the canvas.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

/// The rectangle cell `i` occupies on a canvas `w` x `h`.
///
/// Columns divide the width exactly, remainder spread one pixel at a time from the left,
/// so three columns of a 320-wide panel are 107, 107, 106 rather than 106 and a six-pixel
/// gutter nobody chose.
pub fn cell_rect(i: usize, w: usize, h: usize) -> Rect {
    let (col, row) = (i % COLS, i / COLS);
    let (cw, extra) = (w / COLS, w % COLS);
    let x = col * cw + col.min(extra);
    let width = cw + usize::from(col < extra);
    let (ch, tall) = (h / ROWS, h % ROWS);
    let y = row * ch + row.min(tall);
    let height = ch + usize::from(row < tall);
    Rect {
        x,
        y,
        w: width,
        h: height,
    }
}

/// How many columns a set of cells needs. Never zero: an empty menu is one empty column.
pub fn columns(len: usize) -> usize {
    len.div_ceil(ROWS).max(1)
}

/// One dot per reachable window. Each horizontal step reveals one column.
pub fn pages(len: usize) -> usize {
    columns(len).saturating_sub(COLS) + 1
}

/// Which of the window's cells a visible index occupies, left to right, top to bottom.
///
/// The window is filled down each column in turn, as the strip is; `cell_rect` counts
/// across. This is the one place the two orders meet.
pub const fn slot(i: usize) -> usize {
    (i % ROWS) * COLS + i / ROWS
}

/// Where a cell sits in the strip: which column, and which row of it.
///
/// **Column-major**, which is what makes the strip continuous. A grid that filled left
/// to right would have to know how many columns there are in total before it could place
/// anything, so adding one item would move every other -- and the window could then only
/// move a whole page at a time, because a partial page would be laid out differently
/// from a full one. Filling downwards first means a cell's place never depends on what
/// is visible, which is what lets the window move one column at a time.
pub const fn place(i: usize) -> (usize, usize) {
    (i / ROWS, i % ROWS)
}

/// The leftmost column to show, given where the cursor is and where the window was.
///
/// **Moves as little as it can**, which is what the list does vertically: the cursor
/// travels inside the window until it reaches an edge, and only then does the window
/// follow it by one column. A grid that jumped a whole page on every crossing would move
/// the picture further than the key asked for, and the eye would lose the cell it was
/// following.
pub fn window(cursor: usize, len: usize, off: usize) -> usize {
    let last = columns(len) - 1;
    let (col, _) = place(cursor.min(len.saturating_sub(1)));
    let off = off.min(last.saturating_sub(COLS - 1).min(off));
    if col < off {
        return col;
    }
    if col >= off + COLS {
        return col + 1 - COLS;
    }
    off
}

/// A movement key, as the grid understands it.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Dir {
    Up,
    Down,
    Left,
    Right,
    /// Back to the first cell of the first page.
    Home,
}

/// Where a movement takes the cursor, over one strip of columns.
///
/// **Sideways moves one column; up and down stay in the one they are in.** The strip is
/// continuous, so there is no page to leave -- right is the next column, whatever is on
/// screen at the time, and the window follows only as far as it must.
///
/// Nothing wraps: at the last column, right stays put. A cursor that jumped back to the
/// start would be a movement nobody asked for, in a direction they did not press.
pub fn step(cursor: usize, len: usize, dir: Dir) -> usize {
    if len == 0 {
        return 0;
    }
    let last = len - 1;
    let (col, row) = place(cursor.min(last));
    // A cell that does not exist is not somewhere the cursor may land, so every landing
    // is clamped to the last one.
    let at = |col: usize, row: usize| (col * ROWS + row).min(last);
    match dir {
        Dir::Home => 0,
        Dir::Down if row + 1 < ROWS => at(col, row + 1),
        Dir::Up if row > 0 => at(col, row - 1),
        Dir::Right if (col + 1) * ROWS <= last => at(col + 1, row),
        Dir::Left if col > 0 => at(col - 1, row),
        _ => cursor.min(last),
    }
}

/// Draw the grid, with `selected` marked.
///
/// `label` is the face the captions use. The caller has already cleared, or not: this
/// paints its own background so a redraw does not need one.
pub fn render<C: Canvas + ?Sized>(
    canvas: &mut C,
    font: &dyn Face,
    small: &dyn Face,
    cells: &[Cell<'_>],
    selected: usize,
) {
    render_page(canvas, font, small, cells, selected, 0, cells.len());
}

/// Draw one page of a strip of pages: the cells given, plus what says there are others.
///
/// `selected` is relative to the visible cells, or outside them when Help has
/// focus. The edge arrows and dots describe the window starting at `off`.
#[allow(clippy::too_many_arguments)] // two faces, the cells, and where in the strip
pub fn render_page<C: Canvas + ?Sized>(
    canvas: &mut C,
    font: &dyn Face,
    small: &dyn Face,
    cells: &[Cell<'_>],
    selected: usize,
    off: usize,
    len: usize,
) {
    render_page_with(
        canvas,
        font,
        small,
        cells,
        selected,
        off,
        len,
        crate::art::indexed::draw_indexed,
    );
}

/// [`render_page`], with the icons drawn by `draw_icon(canvas, art, x, y)` instead of
/// straight out of the decoder -- so a caller that keeps decoded icons (the firmware's
/// art cache) can copy them rather than inflate every icon on every frame.
#[allow(clippy::too_many_arguments)] // as render_page, and the icon drawer
pub fn render_page_with<C: Canvas + ?Sized>(
    canvas: &mut C,
    font: &dyn Face,
    small: &dyn Face,
    cells: &[Cell<'_>],
    selected: usize,
    off: usize,
    len: usize,
    mut draw_icon: impl FnMut(&mut C, &crate::art::Indexed, usize, usize),
) {
    let (w, h) = (canvas.width(), canvas.height());
    canvas.fill_rect(0, 0, w, h, PAPER);
    let columns = columns(len);
    let more = columns > COLS;
    // The dots get a strip of their own rather than being laid over the bottom row's
    // labels: a caption with a dot in it is not a caption.
    let body = if more { h - DOTS_H.min(h) } else { h };
    // `cells` is the window: the columns from `off`, laid out down each one in turn,
    // which is the order they are numbered in.
    // One face for every label on the page: if one has to drop to the small face, they
    // all do, so the page reads as a row of names rather than some of them shouting.
    let font = {
        let any = cells.iter().enumerate().take(CELLS).any(|(i, cell)| {
            let at = cell_rect(slot(i), w, body);
            let room = at.w.saturating_sub(2 * LABEL_GAP);
            let tall = at.h.saturating_sub(ICON + LABEL_GAP);
            !core::ptr::addr_eq(Label::fit(font, small, cell.label, room, tall).face, font)
        });
        if any { small } else { font }
    };
    for (i, cell) in cells.iter().enumerate().take(CELLS) {
        draw_cell(
            canvas,
            font,
            small,
            &cell_rect(slot(i), w, body),
            cell,
            i == selected,
            &mut draw_icon,
        );
    }
    if more {
        if off > 0 {
            edge_hint(canvas, body, false);
        }
        if off + COLS < columns {
            edge_hint(canvas, body, true);
        }
        dots(canvas, off, pages(len));
    }
}

/// The strip along the bottom the page dots live in.
const DOTS_H: usize = 10;

/// Columns at each side of the grid that belong to the screen rather than to the strip of
/// columns: the chevrons that say there is more that way. When the
/// strip slides, these are held still -- the panel's fixed areas -- so the hint stays put
/// while the icons move under it. Everything [`edge_hint`] draws is inside them.
pub const EDGE: usize = 16;

/// The rows at the bottom that belong to the screen rather than the strip, when there are
/// any: the page dots, which say where the window is and so should not travel with what
/// it shows. `(first row, rows)` on a canvas `h` tall, for a grid of `len` items.
pub fn dots_rows(h: usize, len: usize) -> Option<(usize, usize)> {
    (columns(len) > COLS && h > DOTS_H).then(|| (h - DOTS_H, DOTS_H))
}

/// Keep the arrows in the dot strip, clear of the selection corners.
const CHEVRON: usize = 4;
const STROKE: usize = 2;
const HINT_W: usize = CHEVRON + STROKE + 2;

fn edge_hint<C: Canvas + ?Sized>(canvas: &mut C, body: usize, right: bool) {
    let w = canvas.width();
    if w < 2 * HINT_W || canvas.height().saturating_sub(body) < DOTS_H {
        return;
    }
    let mid = body + DOTS_H / 2;
    for k in 0..CHEVRON {
        let dx = 2 + k;
        let x = if right { w - dx - STROKE } else { dx };
        canvas.fill_rect(
            x,
            mid - k - STROKE / 2,
            STROKE,
            STROKE,
            crate::theme::SECONDARY,
        );
        canvas.fill_rect(
            x,
            mid + k - STROKE / 2,
            STROKE,
            STROKE,
            crate::theme::SECONDARY,
        );
    }
}

/// One dot per window along the bottom, with the current one in amber.
fn dots<C: Canvas + ?Sized>(canvas: &mut C, page: usize, pages: usize) {
    const R: usize = 3;
    const GAP: usize = 5;
    let (w, h) = (canvas.width(), canvas.height());
    let span = pages * R + (pages - 1) * GAP;
    if span + 2 * HINT_W > w || h < DOTS_H {
        return;
    }
    let y = h - DOTS_H + (DOTS_H - R) / 2;
    let mut x = (w - span) / 2;
    for i in 0..pages {
        let ink = if i == page {
            crate::theme::FOCUS
        } else {
            crate::theme::RULE
        };
        canvas.fill_rect(x, y, R, R, ink);
        x += R + GAP;
    }
}

#[allow(clippy::too_many_arguments)] // as render_page_with
fn draw_cell<C: Canvas + ?Sized>(
    canvas: &mut C,
    font: &dyn Face,
    small: &dyn Face,
    at: &Rect,
    cell: &Cell<'_>,
    selected: bool,
    draw_icon: &mut impl FnMut(&mut C, &crate::art::Indexed, usize, usize),
) {
    // How the label is going to be set, which decides how tall the block is.
    let room = at.w.saturating_sub(2 * LABEL_GAP);
    let tall = at.h.saturating_sub(ICON + LABEL_GAP);
    let label = Label::fit(font, small, cell.label, room, tall);

    // Icon and label as one block, centred in what the cell has. Where the cell is too
    // short for both the label wins: a nameless picture is a guess, a named empty box is
    // a menu entry whose art has not arrived.
    let block = ICON + LABEL_GAP + label.height();
    let top = at.y + at.h.saturating_sub(block) / 2;

    if let Some(art) = cell.icon {
        let ix = at.x + at.w.saturating_sub(art.width as usize) / 2;
        draw_icon(canvas, art, ix, top);
    }

    let mut y = top + ICON + LABEL_GAP;
    for line in label.lines() {
        if y + label.face.line_height() > at.y + at.h {
            break;
        }
        let tw = width_of(label.face, line);
        let tx = at.x + at.w.saturating_sub(tw) / 2;
        draw_text_in(
            canvas,
            label.face,
            tx,
            y,
            line,
            if selected { crate::theme::FOCUS } else { INK },
        );
        y += label.face.line_height();
    }

    if selected {
        frame(canvas, at);
    }
}

/// A cell's caption, laid out to the width it has.
///
/// Three columns of a 320-wide panel are 106 pixels, which in a 10x20 face is ten
/// characters -- and the menus this now draws were written for a list, where "Browse SD
/// card" had a row to itself. So a caption that does not fit is tried again over two
/// lines, and then in the smaller face, and only then cut. Cutting first is what turned
/// `Analyze RNG` into `Analyze R`.
///
/// Two lines have to fit down the cell as well as across it. Under the help strip, with
/// a page of dots, two lines of the large face do not, and the second was dropped where
/// it ran off -- `Analyze RNG` came out as `Analyze`, which is worse than cut, because it
/// looks whole.
struct Label<'a> {
    face: &'a dyn Face,
    first: &'a str,
    second: Option<&'a str>,
}

impl<'a> Label<'a> {
    fn fit(
        font: &'a dyn Face,
        small: &'a dyn Face,
        text: &'a str,
        room: usize,
        tall: usize,
    ) -> Self {
        for face in [font, small] {
            if width_of(face, text) <= room {
                return Label {
                    face,
                    first: text,
                    second: None,
                };
            }
            // At a space, so the break is between words rather than inside one. The
            // last space that leaves both halves fitting wins; a single long word has
            // none and falls through to the next face.
            let two_fit = 2 * face.line_height() <= tall;
            if let Some((a, b)) = split_to_fit(face, text, room).filter(|_| two_fit) {
                return Label {
                    face,
                    first: a,
                    second: Some(b),
                };
            }
        }
        Label {
            face: small,
            first: fit_text(small, text, room),
            second: None,
        }
    }

    fn height(&self) -> usize {
        self.face.line_height() * if self.second.is_some() { 2 } else { 1 }
    }

    fn lines(&self) -> impl Iterator<Item = &'a str> {
        [Some(self.first), self.second].into_iter().flatten()
    }
}

/// Split at the space that leaves both halves inside `room`, preferring the latest one.
fn split_to_fit<'a>(font: &dyn Face, text: &'a str, room: usize) -> Option<(&'a str, &'a str)> {
    let mut best = None;
    for (i, _) in text.match_indices(' ') {
        let (a, b) = (&text[..i], &text[i + 1..]);
        if width_of(font, a) <= room && width_of(font, b) <= room {
            best = Some((a, b));
        }
    }
    best
}

/// The longest prefix of `text` that fits in `room` pixels.
///
/// Whole characters, on a character boundary: the faces here are one byte a glyph, but
/// a label is a `&str` and slicing one anywhere else is a panic waiting for the first
/// menu entry somebody writes with an accent in it.
fn fit_text<'a, F: Face + ?Sized>(font: &F, text: &'a str, room: usize) -> &'a str {
    if width_of(font, text) <= room {
        return text;
    }
    let mut used = 0;
    let mut end = 0;
    for (i, c) in text.char_indices() {
        let mut w = 0;
        let mut buf = [0u8; 4];
        for &b in c.encode_utf8(&mut buf).as_bytes() {
            w += font.advance(b);
        }
        if used + w > room {
            break;
        }
        used += w;
        end = i + c.len_utf8();
    }
    &text[..end]
}

/// The selection mark: a frame inset from the cell's edge, with the corners left open.
///
/// A filled highlight would have to invert the icon underneath it, and a border that
/// touched its neighbours would read as a table rather than as one thing being chosen.
fn frame<C: Canvas + ?Sized>(canvas: &mut C, at: &Rect) {
    const INSET: usize = 3;
    /// How far the corner brackets run along each edge.
    const ARM: usize = 10;
    if at.w <= 2 * INSET + 2 * ARM || at.h <= 2 * INSET + 2 * ARM {
        return;
    }
    let (x0, y0) = (at.x + INSET, at.y + INSET);
    let (x1, y1) = (at.x + at.w - INSET - 1, at.y + at.h - INSET - 1);
    let mark: Level = crate::theme::FOCUS;
    for (cx, cy, dx, dy) in [
        (x0, y0, 1isize, 1isize),
        (x1, y0, -1, 1),
        (x0, y1, 1, -1),
        (x1, y1, -1, -1),
    ] {
        for k in 0..ARM {
            let hx = cx.wrapping_add_signed(dx * k as isize);
            let vy = cy.wrapping_add_signed(dy * k as isize);
            canvas.put(hx, cy, mark);
            canvas.put(cx, vy, mark);
        }
    }
}

#[cfg(test)]
mod tests;
