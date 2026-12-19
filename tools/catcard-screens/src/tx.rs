//! Synthetic review cases use the same navigation loop as the device.
use super::{Preview, SAMPLE, Surface};

pub const fn preview(name: &'static str, paint: fn(&mut Surface<'_>)) -> Preview {
    Preview {
        name,
        palette: catcard_ui::txreview::PALETTE,
        paint,
    }
}

const BIG_OUTPUTS: usize = 20;

/// The batch's change outputs; the first sits mid-batch on an odd path.
const BIG_CHANGE: [usize; 2] = [11, BIG_OUTPUTS - 1];

fn big_address(i: usize) -> String {
    const SET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut x = 0x9E37_79B9u32.wrapping_mul(i as u32 + 7);
    let mut out = String::from("bc1q");
    for _ in 0..38 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push(SET[(x % 32) as usize] as char);
    }
    out
}

fn big_sats(i: usize) -> u64 {
    150_000 + (i as u64 * 7_919_731) % 9_000_000
}

fn btc(sats: u64) -> String {
    format!("{}.{:08} BTC", sats / 100_000_000, sats % 100_000_000)
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Example {
    Payment,
    Batch,
    Warning,
    Unknown,
    Consolidate,
    Single,
}

/// Drive the same pages and ENTER transitions as the firmware. Only the
/// already-formatted wallet values and destinations are synthetic.
pub fn paint(c: &mut Surface<'_>, example: Example, step: usize) {
    tx_step(example, step, false, |screen| screen.draw(c).unwrap());
}
pub(crate) fn tx_step<T>(
    example: Example,
    step: usize,
    oled: bool,
    mut draw: impl FnMut(catcard_ui::txreview::Screen<'_>) -> T,
) -> T {
    use Example::*;
    use catcard_ui::txreview::{self, Fee, Note, Output, Summary, Unusual};
    let batch = example == Batch;
    let high = example == Warning;
    let unknown = example == Unknown;
    let own = example == Consolidate;
    let single = example == Single;
    let batch_change = BIG_CHANGE.into_iter().map(big_sats).sum::<u64>();
    let batch_sent = btc((0..BIG_OUTPUTS).map(big_sats).sum::<u64>() - batch_change);
    let batch_back = btc(batch_change);
    let (sent, change, fee, share) = match example {
        Batch => (
            batch_sent.as_str(),
            batch_back.as_str(),
            "0.00031540 BTC",
            "0.04%",
        ),
        Warning if oled => (
            "0.01500000 BTC",
            "0.00447900 BTC",
            "0.00105000 BTC",
            "7.00%",
        ),
        Warning => (
            "0.01000000 BTC",
            "0.00500000 BTC",
            "0.00070000 BTC",
            "7.00%",
        ),
        Consolidate => (
            "1.20431577 BTC",
            "1.20431577 BTC",
            "0.00018200 BTC",
            "0.02%",
        ),
        Single => ("85000 sats", "0 sats", "255 sats", "0.30%"),
        _ => (
            "0.01500000 BTC",
            "0.00447900 BTC",
            "0.00002100 BTC",
            "0.14%",
        ),
    };
    let total = if batch {
        41
    } else if own {
        23
    } else {
        2
    };
    let summary = Summary {
        amount: sent,
        change,
        inputs: total,
        signing: if unknown { 1 } else { total },
        outputs: if batch {
            BIG_OUTPUTS
        } else if own || single {
            1
        } else {
            2
        },
        change_outputs: if batch {
            2
        } else if single {
            0
        } else {
            1
        },
        fee: (!unknown).then_some(Fee {
            amount: fee,
            share,
            high,
        }),
    };
    let notes = [
        Note {
            text: "1 input(s) unverified: fee cap not checked",
            warning: true,
        },
        Note {
            text: "Locktime: block 980000",
            warning: false,
        },
    ];
    let load = |i| {
        let back = if batch {
            BIG_CHANGE.contains(&i)
        } else {
            own || i == 1
        };
        let amount = if batch {
            btc(big_sats(i))
        } else if back {
            change.to_owned()
        } else {
            sent.to_owned()
        };
        let address = match example {
            Batch => big_address(i),
            Single => "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq000000".into(),
            Payment | Warning if oled && back => {
                "bc1q9h7garjrt0pvkhsdwhs3njzmmvm9nvr3j00000".into()
            }
            Warning if oled => "bc1qar0srrr7xfkvy5l643lydnw9re59gtzz000000".into(),
            Warning if back => {
                "TB1P0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ000000".into()
            }
            Warning => SAMPLE.into(),
            _ if back => "bc1q9h7garjt0pvkhsdwhs3njzmmvm9mvr3j000000".into(),
            _ => "bc1qar0srrr7xfkvy5l643lydnw9re59gtzz000000".into(),
        };
        let unusual = ((high && back && !oled) || (batch && i == BIG_CHANGE[0])).then(|| Unusual {
            path: (if high {
                "m/86h/1h/0h/1/22000"
            } else {
                "m/84h/0h/0h/1/4821"
            })
            .try_into()
            .unwrap(),
            reason: "index far past inputs",
        });
        Some(Output {
            amount: amount.as_str().try_into().unwrap(),
            address: address.as_str().try_into().unwrap(),
            change: back,
            p2pk: false,
            unusual,
        })
    };
    let mut image = None;
    let mut current = 0;
    let show = |screen: txreview::Screen<'_>| {
        if current == step {
            image = Some(draw(screen));
            return None;
        }
        current += 1;
        Some(catcard_ui::Key::Confirm)
    };
    let notes: &[_] = if unknown { &notes } else { &[] };
    if oled {
        txreview::mk::review(&summary, notes, load, show);
    } else {
        txreview::review(&summary, notes, load, show);
    }
    image.expect("the requested review step is reachable")
}

#[test]
fn oled_review_examples_reach_the_requested_page() {
    use Example::*;
    use catcard_ui::{Mono128x64, txreview::mk};
    for (example, last) in [
        (Payment, 3),
        (Warning, 3),
        (Unknown, 1),
        (Single, 2),
        (Batch, 22),
        (Consolidate, 0),
    ] {
        for step in 0..=last {
            tx_step(example, step, true, |page| {
                mk::draw(&mut Mono128x64::new(), page).unwrap()
            });
        }
    }
}
