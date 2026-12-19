//! Shared 128×64 OLED layouts for Mk3, Mk4 and Mk5.
use crate::icons::{self, KeyMark};

pub const FONTS: crate::scroll::Fonts<'static> = crate::scroll::Fonts {
    title: crate::widgets::Layout::compact_words().title,
    body: crate::widgets::Layout::compact_words().body,
    small: &crate::font::misc4x6::FONT,
    gap: 1,
    margin: 2,
    colour: false,
    scrollbar: 3,
};
pub const CONFIRM: KeyMark = KeyMark::Icon(&icons::CHECK);
pub const CANCEL: KeyMark = KeyMark::Icon(&icons::CROSS);
