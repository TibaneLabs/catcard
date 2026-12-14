//! RGB565 panel pixels to lossless RGB8 PNG, using the workspace's zlib and CRC.
use catcard_ui::st7789::{HEIGHT, WIDTH};

fn chunk(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = png.len();
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    let crc = outscript::bcur::crc32(&png[start..]);
    png.extend_from_slice(&crc.to_be_bytes());
}

pub fn encode(pixels: &[u16]) -> Vec<u8> {
    assert_eq!(pixels.len(), WIDTH * HEIGHT);
    let mut raw = Vec::with_capacity(HEIGHT * (1 + 3 * WIDTH));
    for row in pixels.as_chunks::<WIDTH>().0 {
        raw.push(0); // filter None
        for &p in row {
            let (r, g, b) = ((p >> 11) as u8, ((p >> 5) & 63) as u8, (p & 31) as u8);
            raw.extend_from_slice(&[
                (r << 3) | (r >> 2),
                (g << 2) | (g >> 4),
                (b << 3) | (b >> 2),
            ]);
        }
    }
    let mut compressed = vec![0; raw.len() * 2 + 1024];
    let n = compcol::embed::flate::zlib(
        &raw,
        &mut vec![0; 32768],
        compcol::embed::flate::Buffer::new(&mut compressed),
    )
    .expect("space for an uncompressed frame");
    let mut png = catcard_png::SIGNATURE.to_vec();
    let mut header = (WIDTH as u32).to_be_bytes().to_vec();
    header.extend_from_slice(&(HEIGHT as u32).to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &header);
    chunk(&mut png, b"IDAT", &compressed[..n as usize]);
    chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn every_screen_round_trips_to_the_original_panel_pixels() {
    use catcard_png::{Buffers, WINDOW, fit, header, render};
    use std::io::Read;

    let mut names = std::collections::HashSet::new();
    for screen in crate::SCREENS {
        assert!(names.insert(screen.name));
        let pixels = screen.pixels();
        let bytes = encode(&pixels);
        assert_eq!(bytes, encode(&screen.pixels()));
        let hdr = header(&bytes).unwrap();
        let plan = fit(&hdr, WIDTH, HEIGHT);
        assert_eq!((plan.w, plan.h), (WIDTH, HEIGHT));
        let mut file = bytes.as_slice();
        let mut rows = 0;
        render(
            &hdr,
            &plan,
            Buffers {
                window: &mut vec![0; WINDOW],
                lines: &mut vec![0; hdr.lines_needed()],
                acc: &mut vec![0; Buffers::acc_needed(WIDTH)],
                out: &mut vec![0; WIDTH],
            },
            [0; 3],
            |buf| Ok(file.read(buf).unwrap()),
            |y, row| {
                assert_eq!(rows, y);
                assert_eq!(row, &pixels[y * WIDTH..][..WIDTH], "{}", screen.name);
                rows += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(rows, HEIGHT);
    }
}
