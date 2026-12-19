//! Q1 PIN entry. Only counts reach the renderer. The prefix stays visible as
//! masked input while the owner checks the words and enters the suffix.
//! The prefix is not verified until the complete PIN has been entered.
pub mod mk;
use crate::canvas::{Canvas, Level, PAPER};
use crate::icons::{PIN_PAW as PAW, disc};
use crate::scramble::{LABELS, Layout as KeyLayout};
use crate::text::{centred, draw_char_in, draw_text_in, width_of};
use crate::theme::{ACCENT, FOCUS, INK, RULE, SECONDARY, SLOT};
use crate::widgets::{CAPTION_GAP, Layout, header, hint};

/// What the page shows.
pub struct PinPage<'a> {
    /// Digits typed into the part being typed.
    pub typed: usize,
    /// Digits in the first part, once it has been sent: drawn greyed in its card while
    /// the second part is typed.
    pub first: usize,
    /// The most and fewest digits a part takes.
    pub max: usize,
    pub min: usize,
    /// The anti-phishing words, once the first part has been accepted: the page is then
    /// on its second part.
    pub words: Option<[&'a str; 2]>,
    /// The first part was just accepted and the words are being fetched.
    pub busy: bool,
    /// The caret's half of the blink.
    pub caret: bool,
    /// Tries left and tries in all, once one has been spent; `None` while none has.
    ///
    /// Hidden at full count deliberately: a permanent attempt counter reads as a threat
    /// on a device that is working normally.
    pub tries: Option<(u32, u32)>,
    /// Present when scrambling was requested. Even an identity mapping
    /// should be shown explicitly if the user was expecting a shuffle.
    pub legend: Option<KeyLayout>,
}

/// Where a card stands.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum Card {
    /// Being typed: white, a paw per digit, the places left, the next one ringed.
    Live { typed: usize, caret: bool },
    /// Not yet: an outline in the rule's ink, its places in it too.
    Later,
    /// Sent, with `n` digits: its prints, greyed, laid out as if the card held `of`. Not
    /// checked -- see the module docs.
    Sent { n: usize, of: usize },
}

/// Between the two cards: room for the dash that joins them.
const DASH_ROOM: usize = 24;
/// Extra space below the header before the two fields.
const BEFORE_CARDS: usize = 14;
/// Under the cards, before what to do.
const AFTER_CARDS: usize = 10;

/// Both halves keep their position as the active field changes.
fn columns(l: &Layout<'_>, w: usize) -> [(usize, usize); 2] {
    let pad = l.margin;
    let card = w.saturating_sub(2 * pad + DASH_ROOM) / 2;
    [(pad, card), (pad + card + DASH_ROOM, card)]
}

/// How tall a card is: a line of the title face and a margin above and below, which
/// leaves room for the prints to alternate in height.
fn card_height(l: &Layout<'_>) -> usize {
    l.title.line_height() + 2 * l.margin
}

/// A digit's dot: the radius of a place in a card `w` wide holding `max`, as large as its
/// share allows up to [`DOT_R`].
fn dot_radius(l: &Layout<'_>, w: usize, max: usize) -> usize {
    let step = w.saturating_sub(l.margin) / max.max(1);
    (step.saturating_sub(4) / 2).clamp(2, DOT_R)
}

/// The largest a digit's dot gets: about the height of a capital in the title face.
const DOT_R: usize = 7;
/// An empty place's mark, much smaller than a digit's dot.
const SLOT_R: usize = 2;

/// The anti-phishing words' section: its name, and the two words on one line in the
/// title face. Returns the row under it.
fn words<C: Canvas + ?Sized>(c: &mut C, l: &Layout<'_>, y: usize, [a, b]: [&str; 2]) -> usize {
    let w = c.width();
    let name = "Anti-phishing words";
    draw_text_in(c, l.body, centred(l.body, name, w), y, name, SECONDARY);
    let y = y + l.body.line_height() + CAPTION_GAP;
    let face = l.title;
    let gap = 2 * face.advance(b' ');
    let span = width_of(face, a) + gap + width_of(face, b);
    let x = w.saturating_sub(span) / 2;
    let after = draw_text_in(c, face, x, y, a, INK);
    draw_text_in(c, face, after + gap, y, b, INK);
    y + face.line_height()
}

/// Draw `p` over the whole canvas. Returns the row under the last thing drawn above the
/// key bar.
pub fn draw<C: Canvas + ?Sized>(c: &mut C, l: &Layout<'_>, p: &PinPage<'_>) -> usize {
    c.clear();
    let w = c.width();
    let mut y = heading(c, l, p) + BEFORE_CARDS;
    let legend = p.legend.filter(|_| !p.busy);

    let live = Card::Live {
        typed: p.typed,
        caret: p.caret,
    };
    let (first, second) = match p.words {
        // Where they were typed, so nothing moves but the ink.
        Some(_) => (
            Card::Sent {
                n: p.first,
                of: p.max,
            },
            live,
        ),
        None if p.busy => (
            Card::Sent {
                n: p.first,
                of: p.max,
            },
            Card::Later,
        ),
        None => (live, Card::Later),
    };

    // The white field and caret already identify the active half.
    let [(lx, lw), (rx, rw)] = columns(l, w);
    let card_h = card_height(l);
    card(c, l, (lx, y, lw, card_h), p.max, first);
    card(c, l, (rx, y, rw, card_h), p.max, second);
    // The dash that makes them one PIN.
    let dash_w = DASH_ROOM / 2;
    let dash_x = lx + lw + (DASH_ROOM - dash_w) / 2;
    c.fill_rect(dash_x, y + card_h / 2 - 1, dash_w, 2, SECONDARY);
    y += card_h + AFTER_CARDS;

    if p.busy {
        return hint(c, l, y, "Getting your words...");
    }

    if let Some(pair) = p.words {
        y = words(c, l, y + if legend.is_some() { 2 } else { 14 }, pair);
    }
    let end = hint(c, l, y + if p.words.is_some() { 8 } else { 16 }, prompt(p));
    if let Some(layout) = legend {
        key_bar(c, l, &layout);
    }
    end
}

fn heading<C: Canvas + ?Sized>(c: &mut C, l: &Layout<'_>, p: &PinPage<'_>) -> usize {
    let Some((left, total)) = p.tries else {
        return header(c, l, "Enter PIN");
    };
    let bottom = header(c, l, "");
    draw_text_in(c, l.title, l.margin, 0, "Enter PIN", INK);
    let (mut a, mut b) = ([0u8; 10], [0u8; 10]);
    let parts = if left == 1 {
        ["Last try", "", "", ""]
    } else {
        [
            digits(&mut a, left),
            " of ",
            digits(&mut b, total),
            " tries left",
        ]
    };
    let span: usize = parts.iter().map(|s| width_of(l.body, s)).sum();
    let mut x = c.width().saturating_sub(l.margin + span);
    for part in parts {
        x = draw_text_in(c, l.body, x, 4, part, ACCENT);
    }
    bottom
}

/// One hint for the current step. CANCEL starts over only while the
/// second field is empty. After that it deletes one digit.
fn prompt(p: &PinPage<'_>) -> &'static str {
    match (p.words.is_some(), p.typed) {
        (true, 0) => "Wrong words? Press CANCEL",
        (_, n) if n < p.min => match (p.min, p.max) {
            (2, 6) => "2 to 6 digits per part",
            _ => "Keep typing",
        },
        (false, _) => "ENTER to see words",
        (true, _) => "ENTER to log in",
    }
}

/// One card in the rectangle `(x, y, w, h)`.
fn card<C: Canvas + ?Sized>(
    c: &mut C,
    l: &Layout<'_>,
    (x, y, w, h): (usize, usize, usize, usize),
    max: usize,
    card: Card,
) {
    let rect = (x, y, w, h);
    match card {
        Card::Live { typed, caret } => {
            c.fill_rect(x, y, w, h, INK);
            let look = (crate::field::MARK, SLOT);
            places(c, l, rect, max, typed, look, caret);
        }
        Card::Later => {
            outline(c, rect, RULE);
            places(c, l, rect, max, 0, (RULE, RULE), false);
        }
        Card::Sent { n, of } => {
            outline(c, rect, SECONDARY);
            // Only the prints: the places left are drawn in the page's own ground, which
            // is to say not at all, and there is no caret.
            places(c, l, rect, of.min(max), n, (SECONDARY, PAPER), false);
        }
    }
}

fn outline<C: Canvas + ?Sized>(c: &mut C, (x, y, w, h): (usize, usize, usize, usize), ink: Level) {
    c.fill_rect(x, y, w, 1, ink);
    c.fill_rect(x, y + h.saturating_sub(1), w, 1, ink);
    c.fill_rect(x, y, 1, h, ink);
    c.fill_rect(x + w.saturating_sub(1), y, 1, h, ink);
}

/// `max` places across a card, each an equal share of it, `typed` of them filled with a
/// paw in `ink`, and the rest a small mark in `slot`. With `caret`, the next place is a
/// ring in `ink`: where the next digit goes, blinking as a text cursor would.
fn places<C: Canvas + ?Sized>(
    c: &mut C,
    l: &Layout<'_>,
    (x, y, w, h): (usize, usize, usize, usize),
    max: usize,
    typed: usize,
    (ink, slot): (Level, Level),
    caret: bool,
) {
    let max = max.max(1);
    let pad = l.margin / 2;
    let inner = w.saturating_sub(2 * pad);
    let step = inner / max;
    let r = dot_radius(l, w, max);
    let x0 = x + pad + (inner - step * max) / 2 + step / 2;
    let cy = y + h / 2;
    let n = typed.min(max);
    for i in 0..max {
        let cx = x0 + i * step;
        if i < n {
            // Alternating heights retain the walking trail inside each PIN half.
            let (pw, ph) = (PAW.width as usize, PAW.height as usize);
            if step >= pw && h >= ph {
                let gap = h - ph;
                let top = y + if i % 2 == 0 { gap / 4 } else { gap - gap / 4 };
                crate::splash::draw_bitmap_scaled_in(c, &PAW, cx - pw / 2, top, 1, ink);
            } else {
                disc(c, cx, cy, r, ink);
            }
        } else if caret && i == n {
            disc(c, cx, cy, r, ink);
            disc(c, cx, cy, r.saturating_sub(2), slot_ground(ink));
        } else {
            disc(c, cx, cy, SLOT_R.min(r), slot);
        }
    }
}

/// The ground a ring in `ink` is cut back to: the card's white under the dark ink of a
/// live card, the page under anything else.
fn slot_ground(ink: Level) -> Level {
    if ink == crate::field::MARK {
        INK
    } else {
        PAPER
    }
}

/// Room for the printed keys and their corresponding PIN digits.
fn key_bar_height(l: &Layout<'_>) -> usize {
    l.body.line_height() + l.title.line_height() + 16
}

pub fn key_bar<C: Canvas + ?Sized>(c: &mut C, l: &Layout<'_>, layout: &KeyLayout) {
    let w = c.width();
    let top = c.height().saturating_sub(key_bar_height(l));
    c.fill_rect(l.margin, top, w.saturating_sub(2 * l.margin), 1, RULE);
    if layout.is_plain() {
        let msg = "Keys as printed";
        draw_text_in(c, l.body, centred(l.body, msg, w), top + 16, msg, ACCENT);
        return;
    }
    let ky = top + 7;
    let ty = ky + l.body.line_height() + 4;
    draw_text_in(c, l.body, l.margin, ky, "Key", SECONDARY);
    draw_text_in(c, l.body, l.margin, ty + 3, "PIN", FOCUS);
    let start = 40;
    for (i, key) in LABELS.into_iter().enumerate() {
        let mid = start + (2 * i + 1) * w.saturating_sub(start) / (2 * LABELS.len());
        let k = b'0' + key;
        let t = b'0' + layout.digit(key);
        draw_char_in(
            c,
            l.body,
            mid.saturating_sub(l.body.advance(k) / 2),
            ky,
            k,
            INK,
        );
        draw_char_in(
            c,
            l.title,
            mid.saturating_sub(l.title.advance(t) / 2),
            ty,
            t,
            FOCUS,
        );
    }
}

/// A failed attempt. Keep the existing length diagnostic, never the PIN.
pub fn wrong<C: Canvas + ?Sized>(c: &mut C, l: &Layout<'_>, left: u32, sent: u32) {
    c.clear();
    let y = header(c, l, "Wrong PIN");
    let suffix = if left == 1 {
        " try left"
    } else {
        " tries left"
    };
    let (mut n, mut m) = ([0u8; 10], [0u8; 10]);
    let (remaining, sent) = (digits(&mut n, left), digits(&mut m, sent));
    let w = c.width();
    let x = w.saturating_sub(width_of(l.title, remaining) + width_of(l.title, suffix)) / 2;
    let x = draw_text_in(c, l.title, x, y + 22, remaining, ACCENT);
    draw_text_in(c, l.title, x, y + 22, suffix, ACCENT);
    let label = "Submitted length  ";
    let x = w.saturating_sub(width_of(l.body, label) + width_of(l.body, sent)) / 2;
    let x = draw_text_in(c, l.body, x, y + 52, label, SECONDARY);
    draw_text_in(c, l.body, x, y + 52, sent, INK);
    if left == 0 {
        hint(c, l, y + 88, "This device is permanently locked.");
    } else if left == 1 {
        hint(c, l, y + 88, "One more wrong PIN will permanently");
        hint(
            c,
            l,
            y + 88 + l.body.line_height() + l.gap,
            "lock this device.",
        );
    }
    hint(
        c,
        l,
        c.height().saturating_sub(24),
        if left == 0 {
            "Press any key to acknowledge"
        } else {
            "Press any key to continue"
        },
    );
}

/// `v` in decimal, into `buf`.
fn digits(buf: &mut [u8; 10], mut v: u32) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("?")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Gray320x240, Inset};

    fn page(typed: usize) -> PinPage<'static> {
        PinPage {
            typed,
            first: 4,
            max: 6,
            min: 2,
            words: None,
            busy: false,
            caret: true,
            tries: None,
            legend: None,
        }
    }

    fn count<C: Canvas>(c: &C, level: u8) -> usize {
        (0..c.height())
            .flat_map(|y| (0..c.width()).map(move |x| (x, y)))
            .filter(|&(x, y)| c.get(x, y) == level)
            .count()
    }

    fn drawn(p: &PinPage<'_>) -> Gray320x240 {
        let mut panel = Gray320x240::new();
        draw(&mut Inset::new(&mut panel, 16), &Layout::roomy(), p);
        panel
    }

    #[test]
    fn digits_reads_back() {
        let mut b = [0u8; 10];
        assert_eq!(digits(&mut b, 0), "0");
        assert_eq!(digits(&mut b, 13), "13");
        assert_eq!(digits(&mut b, u32::MAX), "4294967295");
    }

    /// The title rule, a single hint, and the places still to fill.
    #[test]
    fn the_page_has_its_hierarchy() {
        let c = drawn(&page(2));
        assert!(count(&c, RULE) > 200, "a rule across the page");
        assert!(count(&c, SECONDARY) > 0, "an input hint");
        assert!(count(&c, SLOT) > 0, "the empty places");
    }

    /// Fewer empty places as digits go in, and none once the part is full.
    #[test]
    fn slots_count_down() {
        let slots = |typed| count(&drawn(&page(typed)), SLOT);
        let (none, two, full) = (slots(0), slots(2), slots(6));
        assert!(none > two && two > 0);
        assert_eq!(full, 0);
    }

    /// Both parts are on the page the whole time, and the live one -- the white card --
    /// moves from left to right once the words are back.
    #[test]
    fn the_live_card_moves_right() {
        let white =
            |c: &Gray320x240, x: usize| (16..240).filter(|&y| c.get(x, y) == INK).count() > 30;
        let [(lx, lw), (rx, rw)] = columns(&Layout::roomy(), 320);
        let first = drawn(&page(2));
        assert!(white(&first, lx + 2) && !white(&first, rx + rw / 2));
        let second = drawn(&PinPage {
            words: Some(["orbit", "lantern"]),
            ..page(0)
        });
        assert!(!white(&second, lx + lw / 2) && white(&second, rx + 2));
    }

    /// Each typed digit adds exactly one whole print, even in the last slot.
    #[test]
    fn both_halves_hold_six_distinct_prints() {
        let pixels = PAW
            .pixels
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum::<usize>();
        for words in [None, Some(["orbit", "lantern"])] {
            for typed in 0..=6 {
                let c = drawn(&PinPage {
                    words,
                    caret: false,
                    ..page(typed)
                });
                assert_eq!(count(&c, crate::field::MARK), typed * pixels);
            }
        }
    }

    /// The words are the device's, not the owner's typing: on the second part the first
    /// card holds only its prints, and the words are drawn under the cards, in full ink.
    #[test]
    fn the_words_are_not_in_the_first_card() {
        let l = Layout::roomy();
        let p = PinPage {
            words: Some(["orbit", "lantern"]),
            ..page(0)
        };
        let panel = drawn(&p);
        let mut scratch = Gray320x240::new();
        let top = 16 + header(&mut scratch, &l, "") + BEFORE_CARDS;
        let bottom = top + card_height(&l);
        let [(lx, lw), _] = columns(&l, 320);
        let ink_in_card = (top..bottom)
            .flat_map(|y| (lx..lx + lw).map(move |x| (x, y)))
            .any(|(x, y)| panel.get(x, y) == INK);
        assert!(!ink_in_card, "something white in the first part's card");
        let below = (bottom..240).any(|y| (0..320).any(|x| panel.get(x, y) == INK));
        assert!(below, "the words are not under the cards");
    }

    /// Nothing is checked until the whole PIN goes, so the page never draws the first
    /// part's card in full ink once it is sent -- no tick, no white -- whether the words
    /// are on their way or back.
    #[test]
    fn a_sent_first_part_is_greyed_not_ticked() {
        let l = Layout::roomy();
        let [(lx, lw), _] = columns(&l, 320);
        for p in [
            PinPage {
                busy: true,
                ..page(4)
            },
            PinPage {
                words: Some(["orbit", "lantern"]),
                ..page(0)
            },
        ] {
            let panel = drawn(&p);
            let mut scratch = Gray320x240::new();
            let top = 16 + header(&mut scratch, &l, "") + BEFORE_CARDS;
            let rows = top..top + card_height(&l);
            let grey = rows
                .clone()
                .flat_map(|y| (lx..lx + lw).map(move |x| (x, y)))
                .filter(|&(x, y)| panel.get(x, y) == SECONDARY)
                .count();
            let white = rows
                .flat_map(|y| (lx..lx + lw).map(move |x| (x, y)))
                .any(|(x, y)| panel.get(x, y) == INK);
            assert!(grey > 200, "the prints are not shown greyed: {grey}");
            assert!(!white, "the sent part is drawn as if live or checked");
            // And the prints stay in their card: the gap under the cards is empty.
            let bottom = top + card_height(&l);
            let spill =
                (bottom..bottom + AFTER_CARDS).any(|y| (0..320).any(|x| panel.get(x, y) != PAPER));
            assert!(!spill, "something ran out of the cards");
        }
    }

    /// The second part, the words, a spent try and a scrambled row all fit on the panel,
    /// the page clear of the bar at its foot.
    #[test]
    fn the_fullest_page_fits() {
        let mut panel = Gray320x240::new();
        let mut c = Inset::new(&mut panel, 16);
        let p = PinPage {
            words: Some(["abstract", "together"]),
            tries: Some((12, 13)),
            legend: Some(KeyLayout::PLAIN),
            ..page(3)
        };
        let l = Layout::roomy();
        let bottom = draw(&mut c, &l, &p);
        let room = c.height() - key_bar_height(&l);
        assert!(bottom <= room, "{bottom} rows above a bar at {room}");
    }

    #[test]
    fn legend_shows_the_actual_layout_including_zero_and_fixed_points() {
        let l = Layout::roomy();
        for layout in [
            KeyLayout::shuffled(|_| Ok::<_, ()>(0)).unwrap(),
            KeyLayout::shuffled(|n| Ok::<_, ()>(if n == 2 { 0 } else { n - 1 })).unwrap(),
        ] {
            let frame = drawn(&PinPage {
                legend: Some(layout),
                ..page(1)
            });
            let row = frame.height() - key_bar_height(&l);
            assert!((6..314).all(|x| frame.get(x, row) == RULE));
            for (i, key) in [1, 2, 3, 4, 5, 6, 7, 8, 9, 0].into_iter().enumerate() {
                let mid = 54 + 28 * i;
                for (face, ch, y, ink) in [
                    (l.body, b'0' + key, row + 7, INK),
                    (l.title, b'0' + layout.digit(key), row + 25, FOCUS),
                ] {
                    for dy in 0..face.line_height() {
                        for dx in 0..face.advance(ch) {
                            let expected = if face.coverage(ch, dx, dy) > 0 {
                                ink
                            } else {
                                PAPER
                            };
                            assert_eq!(
                                frame.get(mid - face.advance(ch) / 2 + dx, y + dy),
                                expected,
                                "key {key}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn identity_mapping_has_an_explicit_notice_instead_of_duplicate_rows() {
        let c = drawn(&PinPage {
            legend: Some(KeyLayout::PLAIN),
            ..page(0)
        });
        let l = Layout::roomy();
        let top = c.height() - key_bar_height(&l);
        let mut expected = Gray320x240::new();
        let msg = "Keys as printed";
        draw_text_in(
            &mut expected,
            l.body,
            centred(l.body, msg, 320),
            top + 16,
            msg,
            ACCENT,
        );
        for y in top + 1..240 {
            assert!((0..320).all(|x| c.get(x, y) == expected.get(x, y)));
        }
    }

    #[test]
    fn editing_never_highlights_a_key_or_changes_the_mapping() {
        let layout = KeyLayout::shuffled(|_| Ok::<_, ()>(0)).unwrap();
        let base = PinPage {
            legend: Some(layout),
            ..page(0)
        };
        let frame = drawn(&base);
        let l = Layout::roomy();
        let row = frame.height() - key_bar_height(&l);
        for words in [None, Some(["abstract", "together"])] {
            for typed in 0..=6 {
                for caret in [false, true] {
                    let mut panel = Gray320x240::new();
                    let p = PinPage {
                        typed,
                        caret,
                        words,
                        first: 6,
                        tries: Some((1, 13)),
                        ..base
                    };
                    let end = draw(&mut Inset::new(&mut panel, 16), &l, &p);
                    assert!(end + 16 <= row);
                    for y in row..240 {
                        assert!((0..320).all(|x| frame.get(x, y) == panel.get(x, y)));
                    }
                    // ENTER is only available after the minimum. The last
                    // attempt stays visible through every edit.
                    assert_eq!(prompt(&p).starts_with("ENTER"), typed >= p.min);
                    assert_eq!(prompt(&p).contains("CANCEL"), words.is_some() && typed == 0);
                    assert!((16..38).any(|y| (190..320).any(|x| panel.get(x, y) == ACCENT)));
                }
            }
        }
    }

    #[test]
    fn wrong_pin_warns_only_at_the_limit_and_acknowledges_lockout() {
        let render = |left| {
            let mut panel = Gray320x240::new();
            wrong(&mut Inset::new(&mut panel, 16), &Layout::roomy(), left, 9);
            panel
        };
        let (normal, last, locked) = (render(12), render(1), render(0));
        let warning = |c: &Gray320x240| (125..200).any(|y| (0..320).any(|x| c.get(x, y) != PAPER));
        assert!(!warning(&normal));
        assert!(warning(&last) && warning(&locked));
        assert!((216..240).any(|y| (0..320).any(|x| last.get(x, y) != locked.get(x, y))));
    }

    #[test]
    fn fetching_words_clears_the_old_legend_and_hides_actions() {
        let c = drawn(&PinPage {
            busy: true,
            legend: Some(KeyLayout::PLAIN),
            ..page(4)
        });
        assert!((150..240).all(|y| (0..320).all(|x| c.get(x, y) == PAPER)));
    }
}
