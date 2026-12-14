# Third-party notices

CatCard is MIT, © Karpeles Lab Inc. It also distributes the material below, whose
licences require their notices to travel with it.

---

## zevv-peep bitmap fonts

`crates/catcard-ui/src/font/peep7x14.rs` and `peep10x20.rs` are converted, unmodified in
glyph content, from `zevv-peep-iso8859-15-07x14.bdf` and `-10x20.bdf`.

By Ico "Zevv" Doornekamp, after Jim Knoble's neep-alt.
Upstream: <https://github.com/netyaroze/zevv-peep>

```
The MIT License (MIT)

Copyright (c) 2007-2012 Zevv

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

**This is MIT, not public domain.** The notice above is a condition of distribution, so
it is not optional and must not be dropped when the fonts are.

---

## X11 misc-fixed 4x6

`crates/catcard-ui/src/font/misc4x6.rs` is converted from `4x6.bdf` of the X11
misc-fixed set — contributed by Janne V. Kujala, maintained by Markus Kuhn.

**Public domain.** No notice is required; recorded for provenance.

---

## Cat logo

`crates/catcard-ui/src/art/cat.rs` is the pixels of
`crates/catcard-ui/src/art/cat-60x60.png`, a Karpeles Lab asset drawn at that size for
this panel. Not third-party; listed so the provenance of every asset is in one place.

## Tibane cat logo

`crates/catcard-ui/src/art/tibane.rs` is `crates/catcard-ui/src/art/tibane-cat.svg`
rasterised on black at 120x120 and baked to indexed-colour pixels by
`tools/artgen/svg2rs.py`. The SVG is a Tibane asset, copied here from the `tibanenet`
project so the picture on the Q1 can be rebuilt from this repository alone. Not
third-party; listed for provenance.

---

## Flappy Bird sprites

`crates/catcard-ui/src/art/flappy-bird-assets/` holds the sprites Flappy Cat uses from
<https://github.com/samuelcust/flappy-bird-assets> (commit
`48937b0dfe094da66e38fa3bcffcbf5ad1cd5454`, recorded in its `UPSTREAM`): the background,
ground, pipe, game-over banner and digits, with the licence below as `LICENSE`.
`tools/artgen/flappy2rs.py` bakes them into `crates/catcard-ui/src/art/flappy.rs`, halved
to their native size and an RGB565 palette.

```
MIT License

Copyright (c) 2019 Samuel Custodio

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Flappy Cat's flying cat

`crates/catcard-ui/src/art/flappy-cat/flying-orange-cat-{up,mid,down}-34x24.png`, baked
into the same table at full size. Supplied by the maintainer for this game; listed for
provenance.

---

## Unified sighash test vectors

`crates/catcard-wallet/src/tx/unified/vectors.json` is Bitcoin Knots'
`src/test/data/unified_sighash.json`, kept verbatim so what the tests check is the file
the specification points at. Bitcoin Knots is MIT, © Bitcoin Core developers and
contributors; the same licence text as above applies. Test data only: no code from that
project is used here, and `crates/catcard-wallet/src/tx/unified/mod.rs` is written from
`doc/unified-sighash.md`, which the file accompanies.

---

## Coldcard developer signing key

`keys/dev-privkey.pem` is the secp256k1 key Coinkite publishes so that anyone can build
firmware a Coldcard bootloader will load. It is public by design and grants no
authenticity — see `keys/README.md`.

---

## Why these fonts

zevv-peep and misc-fixed are the faces a Coldcard renders with, and using them keeps the
device visually familiar. They are **upstream public fonts, not Coinkite assets**: the
glyphs coincide because both projects convert the same freely licensed BDFs, not because
anything was taken from the firmware. Sourced here from upstream and verified
byte-identical to the published files. See `CLEANROOM.md`.

---

## Unicode Character Database

`crates/catcard-wallet/src/bip39/nfkd.dat` and `ccc.dat` contain compressed
decomposition mappings and canonical combining classes generated from the
[Unicode 17.0.0 Character Database](https://www.unicode.org/Public/17.0.0/ucd/UnicodeData.txt).

```
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2025 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```
