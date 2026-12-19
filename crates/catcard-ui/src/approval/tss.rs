//! Destructive TSS prompts. All lines are mandatory, including the last warning.
use crate::canvas::{Canvas, INK};
use crate::icons::draw_answer_row;
use crate::text::{centred, draw_text_in, width_of};

use crate::{mk, q1};
use core::fmt::{self, Write};
use heapless::String;

#[derive(Clone, Copy)]
pub enum TssPrompt {
    Delete {
        fingerprint: [u8; 4],
        member: u8,
        members: u8,
        needed: u8,
    },
    Restore {
        needed: u8,
    },
}

impl TssPrompt {
    /// Refuse the action if the complete explanation cannot be displayed.
    pub fn draw(self, c: &mut dyn Canvas) -> fmt::Result {
        c.clear();
        let (fonts, yes, no) = match (c.width(), c.height()) {
            (128, 64) => (mk::FONTS, mk::CONFIRM, mk::CANCEL),
            (320, 224) => (q1::FONTS, q1::CONFIRM, q1::CANCEL),
            _ => return Err(fmt::Error),
        };
        let mut identity = String::<32>::new();
        let mut details = String::<32>::new();
        let mut consequence = String::<32>::new();
        let (title, lines, accept, cancel) = match self {
            Self::Delete {
                fingerprint,
                member,
                members,
                needed,
            } => {
                if !(1..=members).contains(&member) || !(2..=members).contains(&needed) {
                    return Err(fmt::Error);
                }
                identity.push_str("Wallet ").map_err(|_| fmt::Error)?;
                for byte in fingerprint {
                    write!(identity, "{byte:02X}")?;
                }
                write!(details, "Member {member} of {members}")?;
                let warning = if needed == members {
                    write!(consequence, "All {members} shares are required.")?;
                    "Wallet cannot sign without it."
                } else {
                    write!(
                        consequence,
                        "{needed} of {} others can still sign.",
                        members - 1
                    )?;
                    "This share will be erased."
                };
                (
                    "Delete share?",
                    [
                        identity.as_str(),
                        details.as_str(),
                        "",
                        consequence.as_str(),
                        warning,
                    ],
                    "delete",
                    "keep",
                )
            }
            Self::Restore { needed } => {
                if needed < 2 {
                    return Err(fmt::Error);
                }
                write!(identity, "{needed} shares needed")?;
                (
                    "Restore full key?",
                    [
                        identity.as_str(),
                        "Use files for missing shares.",
                        "This device gets the full key",
                        "and can sign alone.",
                        "This cannot be undone.",
                    ],
                    "go on",
                    "back",
                )
            }
        };
        let keys = c.height() - fonts.small.line_height() - (fonts.margin + 2) / 2;
        let width = c.width();
        let (top, first, step) = if fonts.colour {
            (8, 48, 27)
        } else {
            (0, 15, 8)
        };
        let body = if fonts.colour {
            fonts.body
        } else {
            fonts.small
        };
        if width_of(fonts.title, title) > width - 2 * fonts.margin
            || lines
                .iter()
                .any(|s| width_of(body, s) > width - 2 * fonts.margin)
            || first + (lines.len() - 1) * step + body.line_height() > keys
        {
            return Err(fmt::Error);
        }
        draw_text_in(
            c,
            fonts.title,
            centred(fonts.title, title, width),
            top,
            title,
            INK,
        );
        for (i, s) in lines.iter().enumerate() {
            draw_text_in(c, body, centred(body, s, width), first + i * step, s, INK);
        }
        draw_answer_row(c, fonts.small, keys, (yes, accept), (no, cancel));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Mono128x64,
        canvas::{Gray320x240, Inset},
    };

    fn delete(members: u8, needed: u8) -> TssPrompt {
        TssPrompt::Delete {
            fingerprint: [0x01, 0x23, 0xab, 0xcd],
            member: members,
            members,
            needed,
        }
    }

    #[test]
    fn all_supported_thresholds_fit_both_panels() {
        let mut oled = Mono128x64::new();
        let mut lcd = Gray320x240::new();
        for members in 2..=9 {
            for needed in 2..=members {
                for prompt in [delete(members, needed), TssPrompt::Restore { needed }] {
                    prompt.draw(&mut oled).unwrap();
                    prompt.draw(&mut Inset::new(&mut lcd, q1::BAR_H)).unwrap();
                }
            }
        }
        assert!(delete(2, 3).draw(&mut oled).is_err());
        assert!(delete(2, 2).draw(&mut Inset::new(&mut lcd, 40)).is_err());
    }

    #[test]
    fn the_consequence_is_visible_in_full_above_the_actions() {
        for (prompt, lines) in [
            (
                delete(3, 3),
                [
                    "Wallet 0123ABCD",
                    "Member 3 of 3",
                    "",
                    "All 3 shares are required.",
                    "Wallet cannot sign without it.",
                ],
            ),
            (
                delete(3, 2),
                [
                    "Wallet 0123ABCD",
                    "Member 3 of 3",
                    "",
                    "2 of 2 others can still sign.",
                    "This share will be erased.",
                ],
            ),
            (
                TssPrompt::Restore { needed: 2 },
                [
                    "2 shares needed",
                    "Use files for missing shares.",
                    "This device gets the full key",
                    "and can sign alone.",
                    "This cannot be undone.",
                ],
            ),
        ] {
            let mut oled = Mono128x64::new();
            let mut lcd = Gray320x240::new();
            let mut q = Inset::new(&mut lcd, q1::BAR_H);
            for (canvas, face, y, pitch) in [
                (&mut oled as &mut dyn Canvas, mk::FONTS.small, 15, 8),
                (&mut q as &mut dyn Canvas, q1::FONTS.body, 48, 27),
            ] {
                prompt.draw(canvas).unwrap();
                for (i, line) in lines.iter().enumerate() {
                    let x = centred(face, line, canvas.width());
                    for (j, ch) in line.bytes().enumerate() {
                        for dy in 0..face.line_height() {
                            for dx in 0..face.advance(ch) {
                                let actual =
                                    canvas.get(x + j * face.advance(ch) + dx, y + i * pitch + dy);
                                assert_eq!(actual != 0, face.coverage(ch, dx, dy) != 0, "{line}");
                            }
                        }
                    }
                }
            }
        }
    }
}
