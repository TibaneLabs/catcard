//! OLED fixtures. No wallet data or device input.
use crate::{Args, Board, SAMPLE, png};
use anyhow::{Context, Result, bail};
use catcard_ui::{
    Mono128x64 as Fb,
    mk::FONTS,
    scroll::{self, Line, ScrollView},
    widgets,
};
use std::fmt::Write as _;
type Scene = (&'static str, &'static str, fn(Board) -> Fb);
const ALL: &[Scene] = &[
    ("home", "Main menu", |_| {
        menu(
            "Mstr [0F056E8C]",
            &[
                "Sign",
                "Addresses",
                "Utils",
                "Derive",
                "Settings",
                "Help",
                "Logout",
            ],
            0,
        )
    }),
    ("settings", "Settings", settings),
    ("address-qr", "Receiving address", |_| address()),
];
fn frame(draw: impl FnOnce(&mut Fb)) -> Fb {
    let mut fb = Fb::new();
    draw(&mut fb);
    fb
}

fn menu(title: &str, items: &[&str], cursor: u32) -> Fb {
    let mut lines = vec![Line::title(title)];
    lines.extend(
        items
            .iter()
            .enumerate()
            .map(|(i, s)| Line::item(s, i as u32).wrapped()),
    );
    let mut view = ScrollView::build(&lines, 128, 64, FONTS);
    view.select(cursor);
    frame(|c| scroll::render(c, &view))
}

fn settings(board: Board) -> Fb {
    let mut items = vec![
        "Login",
        "Passphrase",
        "Multisig",
        "Spending Policy",
        "Idle timeout",
        "Display units",
        "Max network fee",
        "SLIP-132 export",
        "Hardware On/Off",
        "NFC Push Tx",
        "Menu wrapping",
        "Danger zone",
        "About",
        "Debug",
        "Help",
    ];
    if board == Board::Mk3 {
        items.retain(|&s| s != "Spending Policy" && s != "NFC Push Tx");
    }
    let cursor = items.iter().position(|&s| s == "Display units").unwrap();
    menu("Settings", &items, cursor as u32)
}

fn address() -> Fb {
    use anyd::codes::qr::{EcLevel, QrEncoder};
    let (mut scratch, mut storage) = ([0u8; 4096], [0u8; 4096]);
    let faces = (FONTS.body, FONTS.small);
    let mut best = None;
    let mut scale = 0;
    for level in [EcLevel::M, EcLevel::L] {
        let (grid, _) = QrEncoder::new()
            .encode_text_into(SAMPLE.as_bytes(), level, &mut scratch, &mut storage)
            .unwrap();
        let mut fb = Fb::new();
        let fit = widgets::qr_with_text(
            &mut fb,
            faces,
            FONTS.gap,
            grid.width(),
            |x, y| grid.get(x, y),
            SAMPLE,
        )
        .unwrap();
        if fit.scale > scale {
            best = Some(fb);
            scale = fit.scale;
        }
        if scale > 1 {
            break;
        }
    }
    best.unwrap()
}

fn pixels(fb: &Fb) -> Vec<u16> {
    (0..128 * 64)
        .map(|i| {
            if fb.get(i % 128, i / 128) {
                u16::MAX
            } else {
                0
            }
        })
        .collect()
}

pub fn run(args: &Args) -> Result<()> {
    let mut options = String::new();
    let mut first = None;
    for &(name, about, render) in ALL {
        if !args.filter.is_empty() && !args.filter.iter().any(|f| name.contains(f)) {
            continue;
        }
        if args.list {
            println!("{name:<18} {about}");
            continue;
        }
        if first.is_none() {
            std::fs::create_dir_all(&args.out)?;
            first = Some(name);
        }
        let bytes = png::encode::<128, 64>(&pixels(&render(args.board)), args.scale);
        let path = args.out.join(format!("{name}.png"));
        std::fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))?;
        println!("{}", path.display());
        let _ = write!(options, "<option value=\"{name}.png\">{about}</option>");
    }
    if args.list {
        return Ok(());
    }
    let Some(first) = first else {
        bail!("no scene matches {:?}; --list shows them", args.filter)
    };
    let board = match args.board {
        Board::Mk3 => "Mk3",
        Board::Mk4 => "Mk4",
        Board::Mk5 => "Mk5",
        Board::Q1 => unreachable!(),
    };
    let html = include_str!("mk.html")
        .replace("@board@", board)
        .replace("@options@", &options)
        .replace("@first@", first);
    let index = args.out.join("index.html");
    std::fs::write(&index, html)?;
    println!("{}", index.display());
    Ok(())
}

#[test]
fn oled_scenes_round_trip_to_panel_pixels() {
    let mut names = std::collections::HashSet::new();
    for &(name, _, render) in ALL {
        assert!(names.insert(name));
        for board in [Board::Mk3, Board::Mk4, Board::Mk5] {
            png::check::<128, 64>(name, &pixels(&render(board)), &pixels(&render(board)));
        }
    }
}
