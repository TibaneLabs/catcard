use super::*;
use crate::canvas::{Gray320x240, Inset};
use crate::q1::BAR_H;
use Key::{Cancel, Confirm, Digit};

fn summary(outputs: usize, change_outputs: usize) -> Summary<'static> {
    Summary {
        amount: "85000 sats",
        change: "1000 sats",
        inputs: 2,
        signing: 1,
        outputs,
        change_outputs,
        fee: Some(Fee {
            amount: "255 sats",
            share: "0.30%",
            high: false,
        }),
    }
}

fn output(change: bool, unusual: bool) -> Output {
    Output {
        amount: "85000 sats".try_into().unwrap(),
        address: (if change { "change" } else { "payment" })
            .try_into()
            .unwrap(),
        change,
        p2pk: false,
        unusual: unusual.then(|| Unusual {
            path: "m/84h/0h/0h/1/4821".try_into().unwrap(),
            reason: "index far past inputs",
        }),
    }
}

fn render(screen: Screen<'_>) -> Gray320x240 {
    let mut fb = Gray320x240::new();
    screen.draw(&mut Inset::new(&mut fb, BAR_H)).unwrap();
    assert!((4..24).any(|y| (PAD..150).any(|x| fb.get(x, y + BAR_H) == INK)));
    fb
}

#[test]
fn only_enter_on_the_summary_signs_and_change_can_be_first() {
    for change in [0, 1] {
        let mut keys = [
            Digit(7),
            Digit(9),
            Digit(8),
            Digit(9),
            Digit(5),
            Confirm,
            Confirm,
        ]
        .into_iter();
        let mut seen = Vec::new();
        assert!(review(
            &summary(2, 1),
            &[],
            |i| Some(output(i == change, false)),
            |s| {
                render(s);
                match s.page {
                    Page::Outputs { first: 0, pair } => {
                        assert_eq!(pair.len(), 2);
                        assert!(!s.back);
                        seen.push("outputs");
                    }
                    Page::Confirm { destination, .. } => {
                        assert_eq!(destination, Some("payment"));
                        assert!(s.back);
                        seen.push("confirm");
                    }
                    _ => panic!(),
                }
                keys.next()
            }
        ));
        assert_eq!(
            seen,
            [
                "outputs", "outputs", "confirm", "confirm", "confirm", "outputs", "confirm"
            ]
        );
    }
}

#[test]
fn twenty_outputs_and_back_across_the_fetch_boundary() {
    let mut loaded = Vec::new();
    let mut shown = Vec::new();
    let mut again = true;
    assert!(review(
        &summary(20, 2),
        &[],
        |i| {
            loaded.push(i);
            Some(output(i == 11 || i == 19, i == 11))
        },
        |s| {
            let fb = render(s);
            shown.push(match s.page {
                Page::Overview => 0,
                Page::Outputs { first, pair } => {
                    assert_eq!(pair.len(), 2);
                    first + 1
                }
                Page::Path { index, .. } => {
                    assert_eq!(index, 11);
                    12
                }
                Page::Confirm {
                    unusual: PathWarnings::One(11),
                    destination: None,
                    ..
                } => {
                    // A slim marker and readable warning text on a clear background.
                    assert!((173..187).all(|y| fb.get(PAD - 6, BAR_H + y) == ACCENT));
                    assert!((173..187).all(|y| fb.get(RIGHT - 1, BAR_H + y) == PAPER));
                    assert!(
                        (PAD..RIGHT).any(|x| (173..187).any(|y| fb.get(x, BAR_H + y) == ACCENT))
                    );
                    21
                }
                _ => panic!(),
            });
            if again && shown.last() == Some(&9) {
                again = false;
                Some(Digit(7))
            } else {
                Some(Confirm)
            }
        }
    ));
    assert_eq!(shown, [0, 1, 3, 5, 7, 9, 7, 9, 11, 12, 13, 15, 17, 19, 21]);
    assert_eq!(loaded, (0..10).chain(6..20).collect::<Vec<_>>());
}

#[test]
fn both_path_warnings_in_one_pair_are_revisited_in_reverse() {
    let mut keys = [
        Confirm,
        Confirm,
        Confirm,
        Digit(5),
        Digit(5),
        Digit(5),
        Confirm,
        Confirm,
        Confirm,
        Confirm,
    ]
    .into_iter();
    let mut seen = Vec::new();
    assert!(review(
        &summary(2, 2),
        &[],
        |_| Some(output(true, true)),
        |s| {
            render(s);
            seen.push(match s.page {
                Page::Outputs { .. } => 0,
                Page::Path { index, .. } => index + 1,
                Page::Confirm {
                    unusual: PathWarnings::Several { first: 0 },
                    destination: None,
                    ..
                } => 3,
                _ => panic!(),
            });
            keys.next()
        }
    ));
    assert_eq!(seen, [0, 1, 2, 3, 2, 1, 0, 1, 2, 3]);
}

#[test]
fn notes_are_paged_in_order_and_cancel_works_everywhere() {
    let notes = [const {
        Note {
            text: "1 input(s) unverified: fee cap not checked",
            warning: true,
        }
    }; 11];
    let mut totals = summary(3, 1);
    totals.fee = None;
    for stop in 0..=9 {
        let mut seen = Vec::new();
        let ok = review(
            &totals,
            &notes,
            |i| Some(output(i == 2, i == 2)),
            |s| {
                render(s);
                seen.push(match s.page {
                    Page::Overview => "intro",
                    Page::Details { first, notes } => {
                        assert_eq!(first, (seen.len() - 1) * 3);
                        assert_eq!(notes.len(), (11 - first).min(3));
                        "notes"
                    }
                    Page::Outputs { .. } => "outputs",
                    Page::Path { .. } => "path",
                    Page::Confirm {
                        warning: true,
                        unusual: PathWarnings::One(2),
                        destination: None,
                    } => "sign",
                    _ => panic!(),
                });
                Some(if seen.len() > stop { Cancel } else { Confirm })
            },
        );
        assert_eq!(ok, stop == 9);
        assert_eq!(
            seen,
            &[
                "intro", "notes", "notes", "notes", "notes", "outputs", "outputs", "path", "sign"
            ][..(stop + 1).min(9)]
        );
    }
}

#[test]
fn incomplete_data_and_drawing_errors_refuse() {
    for totals in [summary(0, 0), summary(1, 2), summary(2, 1)] {
        assert!(!review(
            &totals,
            &[],
            |i| (i == 0).then(|| output(false, false)),
            |_| panic!()
        ));
    }
    assert!(!review(
        &summary(1, 0),
        &[],
        |_| Some(output(false, false)),
        |s| {
            assert!(s.draw(&mut Gray320x240::new()).is_err());
            None
        }
    ));
    for bad in ["bad\naddress", "é"] {
        let mut o = output(false, false);
        o.address = bad.try_into().unwrap();
        let mut fb = Gray320x240::new();
        assert!(
            Panel(&mut Inset::new(&mut fb, BAR_H))
                .output(37, 0, &o, false)
                .is_err()
        );
    }
}

#[test]
fn longest_amounts_keys_addresses_and_paths_fit_the_panel() {
    let long = "184467440737095516.15 bits";
    let mut totals = summary(400000, 123456);
    totals.amount = long;
    totals.change = long;
    totals.fee = Some(Fee {
        amount: long,
        share: "1844674407370955161500.00%",
        high: true,
    });
    let mut a = output(false, false);
    a.p2pk = true;
    a.address = "a".repeat(66).as_str().try_into().unwrap();
    let mut b = output(true, true);
    b.address = "b".repeat(90).as_str().try_into().unwrap();
    b.amount = long.try_into().unwrap();
    let path = format!("m{}", "/2147483647h".repeat(12));
    b.unusual.as_mut().unwrap().path = path.as_str().try_into().unwrap();
    let pair = [a, b];
    for page in [
        Page::Overview,
        Page::Outputs {
            first: 399998,
            pair: &pair,
        },
        Page::Outputs {
            first: 399999,
            pair: &pair[1..],
        },
        Page::Path {
            index: 399999,
            output: &pair[1],
            unusual: pair[1].unusual.as_ref().unwrap(),
        },
        Page::Confirm {
            unusual: PathWarnings::Several { first: 399999 },
            warning: true,
            destination: None,
        },
    ] {
        let screen = Screen {
            summary: &totals,
            page,
            back: true,
            address_end: false,
            next: "summary",
        };
        render(screen);
        let mut oled = crate::Mono128x64::new();
        if let Page::Outputs { first, pair } = page {
            for (j, o) in pair.iter().enumerate() {
                mk::draw(
                    &mut oled,
                    Screen {
                        page: Page::Outputs {
                            first: first + j,
                            pair: core::slice::from_ref(o),
                        },
                        ..screen
                    },
                )
                .unwrap();
            }
        } else {
            mk::draw(&mut oled, screen).unwrap();
        }
    }
}

#[test]
fn oled_review_revisits_each_warning_and_only_confirm_can_sign() {
    let notes = [
        Note {
            text: "first",
            warning: true,
        },
        Note {
            text: "second",
            warning: false,
        },
    ];
    let mut keys = [
        Digit(9),
        Confirm,
        Confirm,
        Digit(5),
        Confirm,
        Confirm,
        Confirm,
        Confirm,
        Confirm,
        Digit(8),
        Digit(8),
        Digit(5),
        Digit(5),
        Confirm,
        Confirm,
        Confirm,
    ]
    .into_iter();
    let mut seen = vec![];
    assert!(mk::review(
        &summary(2, 1),
        &notes,
        |i| Some(output(i == 1, i == 1)),
        |screen| {
            mk::draw(&mut crate::Mono128x64::new(), screen).unwrap();
            seen.push(match screen.page {
                Page::Overview => 0,
                Page::Details { first, notes: [_] } => 1 + first,
                Page::Outputs { first, pair: [_] } => 3 + first,
                Page::Path { index: 1, .. } => 5,
                Page::Confirm {
                    unusual: PathWarnings::One(1),
                    warning: true,
                    ..
                } => 6,
                _ => panic!("unexpected page"),
            });
            keys.next()
        }
    ));
    assert_eq!(seen, [0, 0, 1, 2, 1, 2, 3, 4, 5, 6, 6, 6, 5, 4, 5, 6]);
    assert!(keys.next().is_none());
}

#[test]
fn oled_review_refuses_on_cancel_short_read_or_unrenderable_text() {
    for stop in 0..5 {
        let mut step = 0;
        assert!(!mk::review(
            &summary(2, 1),
            &[],
            |i| Some(output(i == 1, i == 1)),
            |_| {
                step += 1;
                Some(if step == stop + 1 { Cancel } else { Confirm })
            }
        ));
        assert_eq!(step, stop + 1);
    }
    assert!(!mk::review(
        &summary(2, 1),
        &[],
        |i| (i == 0).then(|| output(false, false)),
        |_| Some(Confirm)
    ));
    let note = "long".repeat(50);
    assert!(!mk::review(
        &summary(1, 0),
        &[Note {
            text: &note,
            warning: true
        }],
        |_| Some(output(false, false)),
        |screen| {
            mk::draw(&mut crate::Mono128x64::new(), screen).ok()?;
            Some(Confirm)
        }
    ));
}

#[test]
fn oled_fee_and_change_keep_every_digit_above_the_warning() {
    use super::amount::amount;
    use crate::{Mono128x64, text::draw_text};
    let mut totals = summary(2, 1);
    totals.amount = "21000000.00000000 BTC";
    totals.change = "0.09879000 BTC";
    totals.fee = Some(Fee {
        amount: "12.34567890 BTC",
        share: "10.01%",
        high: true,
    });
    let screen = Screen {
        summary: &totals,
        page: Page::Confirm {
            unusual: PathWarnings::One(1),
            warning: true,
            destination: None,
        },
        back: true,
        address_end: false,
        next: "sign",
    };
    let mut fb = Mono128x64::new();
    mk::draw(&mut fb, screen).unwrap();
    // A long fee moves its percentage onto a line of its own.
    for (x, y, text) in [
        (2, 12, totals.amount),
        (36, 22, "12.34567890 BTC"),
        (42, 36, totals.change),
    ] {
        let face = amount(text, 126);
        assert_eq!(face.line_height(), 8);
        let mut expected = Mono128x64::new();
        let end = draw_text(&mut expected, face, x, y, text);
        assert_eq!(end, x + text.len() * 6);
        for row in y..y + 8 {
            for col in x..end {
                assert_eq!(fb.get(col, row), expected.get(col, row));
            }
        }
    }
    for y in [30, 44, 50, 58] {
        assert!((y..y + 6).any(|r| (0..128).any(|x| fb.get(x, r))));
    }
}

#[test]
fn oled_two_line_header_preserves_the_full_size_address() {
    let totals = summary(20, 1);
    let mut o = output(true, false);
    o.amount = "21000000.00000000 BTC".try_into().unwrap();
    o.address = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzz000000"
        .try_into()
        .unwrap();
    let mut fb = crate::Mono128x64::new();
    mk::draw(
        &mut fb,
        Screen {
            summary: &totals,
            page: Page::Outputs {
                first: 19,
                pair: core::slice::from_ref(&o),
            },
            back: true,
            address_end: false,
            next: "summary",
        },
    )
    .unwrap();
    let mut expected = crate::Mono128x64::new();
    for (i, chunk) in o.address.as_bytes().chunks(4).enumerate() {
        crate::text::draw_text(
            &mut expected,
            crate::mk::FONTS.body,
            3 + (i % 4) * 31,
            14 + (i / 4) * 14,
            core::str::from_utf8(chunk).unwrap(),
        );
    }
    for y in 14..56 {
        for x in 0..128 {
            assert_eq!(fb.get(x, y), expected.get(x, y));
        }
    }
}

#[test]
fn oled_destinations_keep_every_character_at_full_size() {
    use crate::{Mono128x64, mk::FONTS, text::draw_text};
    let sample = "0123456789abcdefghijklmnopqrstuvwxyz".repeat(3);
    for (len, cut) in [
        (48, 48),
        (49, 32),
        (62, 32),
        (64, 32),
        (65, 48),
        (66, 48),
        (90, 48),
    ] {
        let address = &sample[..len];
        let mut pages = 0;
        assert!(mk::review(
            &summary(1, 0),
            &[],
            |_| {
                let mut o = output(false, false);
                o.p2pk = len == 66;
                o.address = address.try_into().unwrap();
                Some(o)
            },
            |s| {
                let mut fb = Mono128x64::new();
                mk::draw(&mut fb, s).unwrap();
                if let Page::Outputs { .. } = s.page {
                    assert_eq!(s.address_end, pages == 1);
                    let part = if pages == 0 {
                        &address[..cut]
                    } else {
                        &address[cut..]
                    };
                    assert_eq!(
                        s.next,
                        if pages == 0 && cut < len {
                            "more"
                        } else {
                            "summary"
                        }
                    );
                    let mut expected = Mono128x64::new();
                    let top = if part.len() <= 32 { 18 } else { 11 };
                    for (i, c) in part.as_bytes().chunks(4).enumerate() {
                        draw_text(
                            &mut expected,
                            FONTS.body,
                            3 + (i % 4) * 31,
                            top + 14 * (i / 4),
                            core::str::from_utf8(c).unwrap(),
                        );
                    }
                    for y in 10..56 {
                        for x in 0..128 {
                            assert_eq!(
                                fb.get(x, y),
                                expected.get(x, y),
                                "length {len}, page {pages}, ({x},{y})"
                            );
                        }
                    }
                    pages += 1;
                }
                Some(Confirm)
            }
        ));
        assert_eq!(pages, if len > 48 { 2 } else { 1 });
    }
}

#[test]
fn oled_long_addresses_rewind_through_warnings_and_cannot_skip_a_half() {
    let load = |i| {
        let mut o = output(i == 0, i == 0);
        o.address = "a".repeat(62).as_str().try_into().unwrap();
        Some(o)
    };
    let mut keys = [
        Confirm,
        Digit(9),
        Digit(8),
        Digit(7),
        Confirm,
        Confirm,
        Digit(8),
        Digit(8),
        Digit(8),
        Digit(5),
        Digit(5),
        Digit(5),
        Digit(5),
        Digit(5),
        Confirm,
        Confirm,
        Confirm,
        Confirm,
        Confirm,
        Confirm,
    ]
    .into_iter();
    let mut seen = Vec::new();
    assert!(mk::review(&summary(2, 1), &[], load, |s| {
        seen.push(match s.page {
            Page::Overview => 0,
            Page::Outputs { first: 0, .. } => 1 + usize::from(s.address_end),
            Page::Path { index: 0, .. } => 3,
            Page::Outputs { first: 1, .. } => 4 + usize::from(s.address_end),
            Page::Confirm {
                unusual: PathWarnings::One(0),
                ..
            } => 6,
            _ => panic!("unexpected page"),
        });
        keys.next()
    }));
    assert_eq!(
        seen,
        [0, 1, 1, 2, 2, 3, 4, 5, 6, 6, 5, 4, 3, 2, 1, 2, 3, 4, 5, 6]
    );
    for stop in 0..7 {
        for abort in [None, Some(Cancel)] {
            let mut index = 0;
            assert!(!mk::review(&summary(2, 1), &[], load, |_| {
                index += 1;
                if index == stop + 1 {
                    abort
                } else {
                    Some(Confirm)
                }
            }));
            assert_eq!(index, stop + 1);
        }
    }
}

#[test]
fn oled_payment_and_fee_align_on_overview_and_confirmation() {
    use crate::{Mono128x64, mk::FONTS, text::draw_text};
    let mut totals = summary(2, 1);
    totals.amount = "0.01500000 BTC";
    totals.fee = Some(Fee {
        amount: "0.00105000 BTC",
        share: "7.00%",
        high: true,
    });
    let mut expected = Mono128x64::new();
    draw_text(&mut expected, FONTS.body, 28, 8, totals.amount);
    draw_text(&mut expected, FONTS.body, 28, 22, "0.00105000 BTC");
    draw_text(&mut expected, FONTS.small, 2, 29, "7.00%");
    assert!(mk::review(
        &totals,
        &[],
        |i| Some(output(i == 1, false)),
        |s| {
            if matches!(s.page, Page::Overview | Page::Confirm { .. }) {
                let mut fb = Mono128x64::new();
                mk::draw(&mut fb, s).unwrap();
                for y in 8..36 {
                    for x in (if y >= 29 { 0 } else { 28 })..128 {
                        assert_eq!(fb.get(x, y), expected.get(x, y));
                    }
                }
            }
            Some(Confirm)
        }
    ));
}

#[test]
fn fee_share_rounds_up_only_for_display() {
    for (fee, base, whole, expected) in [
        (0, 100, 0, "0.00%"),
        (1, 100_000, 0, "0.01%"),
        (14, 10_000, 0, "0.14%"),
        (1, 3, 33, "33.34%"),
        (3, 0, 100, "100%"),
        (u64::MAX, u64::MAX, 100, "100.00%"),
    ] {
        let mut text = String::<32>::new();
        fee_share(fee, base, whole, &mut text).unwrap();
        assert_eq!(text.as_str(), expected);
    }
}
