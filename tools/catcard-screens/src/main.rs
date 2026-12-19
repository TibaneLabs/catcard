//! Deterministic screen previews. Fixtures are local to this binary. No board,
//! wallet, keys or transaction files are read.
mod png;

use anyd::codes::qr::{EcLevel, QrEncoder, Version};
use catcard_ui::{
    approval::{self, Approval},
    art::menuicons as art,
    canvas::{Canvas, Gray320x240, Inset},
    field::{self, Field, Skin},
    grid::{self, Cell},
    helpstrip::{self, Strip},
    q1::{self, BAR_H, CANCEL, CONFIRM, FONTS},
    scroll::{self, Line, ScrollView, Size},
    st7789::{GREYS, HEIGHT, SLATE, WIDTH},
    statusbar::{self, Charge, Power, Status},
    text::{centred, draw_text},
    widgets::{self, Layout},
};
use std::{env, fs, io, path::PathBuf};

type Surface<'a> = Inset<'a, Gray320x240>;

/// Each preview paints the same indexed surface the panel driver consumes.
struct Preview {
    name: &'static str,
    palette: [u16; 16],
    paint: fn(&mut Surface<'_>),
}

const SCREENS: &[Preview] = &[
    Preview {
        name: "login",
        palette: art::PALETTE,
        paint: login,
    },
    Preview {
        name: "home",
        palette: art::PALETTE,
        paint: home,
    },
    Preview {
        name: "settings",
        palette: SLATE,
        paint: settings,
    },
    Preview {
        name: "approval",
        palette: art::PALETTE,
        paint: approval,
    },
    Preview {
        name: "address",
        palette: GREYS,
        paint: |c| address(c, ""),
    },
    Preview {
        name: "address-qr",
        palette: GREYS,
        paint: |c| address(c, "m/84'/1'/0'/0/0"),
    },
    Preview {
        name: "address-qr-long",
        palette: GREYS,
        paint: |c| address(c, "m/48'/2147483647'/2147483647'/2147483647'/1/2147483647"),
    },
    Preview {
        name: "review",
        palette: q1::REVIEW_PALETTE,
        paint: |c| review(c, false),
    },
    Preview {
        name: "review-end",
        palette: q1::REVIEW_PALETTE,
        paint: |c| review(c, true),
    },
];

impl Preview {
    fn pixels(&self) -> Vec<u16> {
        let mut fb = Gray320x240::new();
        (self.paint)(&mut Inset::new(&mut fb, BAR_H));
        let mut status = Status {
            key: "MASTER",
            power: Some(Power::Battery(Some(Charge::ThreeQuarters))),
            ..Status::default()
        };
        if self.name != "login" {
            status.fingerprint = Some([0xab, 0xcd, 0x12, 0x34]);
        }
        statusbar::render(&mut fb, FONTS.small, &status);
        let mut pixels = Vec::with_capacity(WIDTH * HEIGHT);
        for y in 0..HEIGHT {
            let palette = if y < BAR_H { &GREYS } else { &self.palette };
            pixels.extend((0..WIDTH).map(|x| palette[fb.get(x, y) as usize]));
        }
        pixels
    }
}

fn login(c: &mut Surface<'_>) {
    let fields = [Field::marks("....", 6).live(true), Field::marks("", 6)];
    let top = 42;
    let below = field::stack(c, &Layout::roomy(), top, &fields, Skin::Paper, true);
    let face = FONTS.body;
    for (y, text) in [
        (top - face.line_height() - 6, "PIN prefix"),
        (below + 6, "accept for the words"),
    ] {
        draw_text(c, face, centred(face, text, c.width()), y, text);
    }
}

fn home(c: &mut Surface<'_>) {
    let cells = [
        ("Sign", &art::SIGN),
        ("Addresses", &art::ADDRESS_LIST),
        ("Notes", &art::NOTES),
        ("Utils", &art::UTILS),
        ("Derive", &art::DERIVE_KEY),
        ("Settings", &art::SETTINGS),
    ]
    .map(|(label, icon)| Cell {
        label,
        icon: Some(icon),
    });
    helpstrip::frame(
        c,
        FONTS.small,
        Strip {
            focused: false,
            ink: 4,
        },
        |body| {
            grid::render(body, FONTS.body, FONTS.small, &cells, 0);
        },
    );
}

fn columns(label: &str, value: &str, size: Size) -> String {
    let mut row = String::new();
    q1::columns(&mut row, label, value, size).unwrap();
    row
}

fn settings(c: &mut Surface<'_>) {
    let rows = [
        ("Login", ""),
        ("Passphrase", ""),
        ("Multisig", ""),
        ("Spending Policy", ""),
        ("Idle timeout", "Logout 5m"),
        ("Display units", "BTC"),
        ("Max network fee", "10%"),
        ("SLIP-132 export", "Off"),
        ("Hardware On/Off", ""),
        ("NFC Push Tx", ""),
        ("Menu wrapping", "On"),
        ("LCD brightness", "80%"),
        ("Secure notes", "On"),
        ("Danger zone", ""),
        ("About", ""),
        ("Debug", ""),
    ]
    .map(|(name, value)| {
        if value.is_empty() {
            name.to_owned()
        } else {
            columns(name, value, Size::Body)
        }
    });
    let mut lines = vec![Line::title("Settings")];
    lines.extend(
        rows.iter()
            .enumerate()
            .map(|(i, row)| Line::item(row, i as u32).wrapped()),
    );
    helpstrip::frame(
        c,
        FONTS.small,
        Strip {
            focused: false,
            ink: q1::STRIP_INK,
        },
        |body| {
            let mut view = ScrollView::build(&lines, body.width(), body.height(), FONTS);
            view.select(5);
            scroll::render(body, &view);
        },
    );
}

fn approval(c: &mut Surface<'_>) {
    approval::draw(
        c,
        &FONTS,
        &Approval {
            head: "Sign in",
            art: Some(&art::SECURE_KEY),
            main: "example.invalid",
            small: &["user@example.invalid"],
            yes: (CONFIRM, "allow"),
            no: (CANCEL, "refuse"),
        },
    );
}

// Deliberately invalid checksum so a fixture cannot be used for payments.
const SAMPLE: &str = "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7K000000";
fn address(c: &mut Surface<'_>, path: &str) {
    const N: usize = QrEncoder::buffer_len(Version::new(8).unwrap());
    let (mut scratch, mut storage) = ([0; N], [0; N]);
    let (grid, _) = QrEncoder::new()
        .encode_text_into(SAMPLE.as_bytes(), EcLevel::M, &mut scratch, &mut storage)
        .unwrap();
    widgets::qr_with_caption(
        c,
        (FONTS.body, FONTS.small),
        FONTS.gap,
        grid.width(),
        |x, y| grid.get(x, y),
        SAMPLE,
        path,
    )
    .unwrap();
}

fn review(c: &mut Surface<'_>, end: bool) {
    let sending = columns("Sending", "0.01000000 BTC", Size::Body);
    let change = columns("Change", "0.00500000 BTC", Size::Body);
    let fee = columns("Fee 7% HIGH", "0.00070000 BTC", Size::Body);
    let to = columns("#1 to", "0.01000000 BTC", Size::Small);
    let back = columns("#2 change", "0.00500000 BTC", Size::Small);
    let lines = [
        Line::title("Sign transaction"),
        Line::body(&sending),
        Line::body(&change),
        Line::body(&fee).warning(),
        Line::body("2 of 2 inputs ours").small(),
        Line::body(&to).small(),
        Line::body(SAMPLE).small(),
        Line::body(&back).small(),
        Line::body("TB1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ000000").small(),
        Line::body("unusual change path m/86h/1h/0h/1/22000: index far past inputs")
            .small()
            .warning(),
    ]
    .map(Line::wrapped);
    let mut view = ScrollView::build(&lines, c.width(), c.height(), FONTS);
    assert!(view.whole());
    q1::review(c, &mut view, "sign");
    assert!(!view.at_end());
    if end {
        view.set_off(view.max_off());
        q1::review(c, &mut view, "sign");
    }
}

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let dir = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| "out/screens".into());
    if args.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: cargo screens -- [directory]",
        ));
    }
    fs::create_dir_all(&dir)?;
    for screen in SCREENS {
        let path = dir.join(format!("{}.png", screen.name));
        fs::write(&path, png::encode(&screen.pixels()))?;
        println!("{}", path.display());
    }
    Ok(())
}
