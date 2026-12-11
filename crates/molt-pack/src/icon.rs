//! `.ico` to PNG conversion.
//!
//! Icons store each image either as an embedded PNG or as a DIB (a BMP
//! without its file header) followed by a 1-bit transparency mask. This
//! module picks the largest image and returns it as PNG, decoding DIBs with
//! 1, 4, 8, 24 or 32 bits per pixel.

const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
/// Largest icon side accepted when decoding a DIB.
const MAX_SIDE: u32 = 1024;

struct Entry<'a> {
    width: u32,
    height: u32,
    bits: u16,
    data: &'a [u8],
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn entries(ico: &[u8]) -> Vec<Entry<'_>> {
    if u16_at(ico, 0) != Some(0) || u16_at(ico, 2) != Some(1) {
        return Vec::new();
    }
    let count = usize::from(u16_at(ico, 4).unwrap_or(0));
    (0..count)
        .filter_map(|i| {
            let at = i.checked_mul(16)?.checked_add(6)?;
            let side = |v: u8| if v == 0 { 256 } else { u32::from(v) };
            let width = side(*ico.get(at)?);
            let height = side(*ico.get(at.checked_add(1)?)?);
            let bits = u16_at(ico, at.checked_add(6)?)?;
            let byte_len = usize::try_from(u32_at(ico, at.checked_add(8)?)?).ok()?;
            let offset = usize::try_from(u32_at(ico, at.checked_add(12)?)?).ok()?;
            let data = ico.get(offset..offset.checked_add(byte_len)?)?;
            Some(Entry {
                width,
                height,
                bits,
                data,
            })
        })
        .collect()
}

/// Returns the largest image in `ico` as PNG bytes.
#[must_use]
pub fn best_png(ico: &[u8]) -> Option<Vec<u8>> {
    let mut list = entries(ico);
    list.sort_by_key(|e| (e.width.saturating_mul(e.height), e.bits));
    list.iter().rev().find_map(|e| {
        if e.data.starts_with(PNG_MAGIC) {
            Some(e.data.to_vec())
        } else {
            let (w, h, rgba) = decode_dib(e.data)?;
            encode_png(w, h, &rgba)
        }
    })
}

/// Decodes a DIB icon image into RGBA rows, top to bottom.
fn decode_dib(dib: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let header = usize::try_from(u32_at(dib, 0)?).ok()?;
    if header < 40 {
        return None;
    }
    let width = u32::try_from(i32::from_le_bytes(dib.get(4..8)?.try_into().ok()?)).ok()?;
    // The height covers both the colour image and the mask.
    let height = u32::try_from(i32::from_le_bytes(dib.get(8..12)?.try_into().ok()?)).ok()? / 2;
    let bits = u16_at(dib, 14)?;
    let compression = u32_at(dib, 16)?;
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE || compression != 0 {
        return None;
    }
    let colors = match bits {
        1 | 4 | 8 => {
            let declared = u32_at(dib, 32)?;
            if declared == 0 {
                1_u32 << bits
            } else {
                declared.min(256)
            }
        }
        24 | 32 => 0,
        _ => return None,
    };
    let palette_at = header;
    let pixels_at = palette_at.checked_add(usize::try_from(colors).ok()?.checked_mul(4)?)?;
    let cols = usize::try_from(width).ok()?;
    let rows = usize::try_from(height).ok()?;
    let stride = row_bytes(cols, usize::from(bits))?;
    let mask_stride = row_bytes(cols, 1)?;
    let mask_at = pixels_at.checked_add(stride.checked_mul(rows)?)?;

    let mut rgba = vec![0_u8; cols.checked_mul(rows)?.checked_mul(4)?];
    let mut any_alpha = false;
    for y in 0..rows {
        // DIB rows are stored bottom-up.
        let flipped = rows.checked_sub(y)?.checked_sub(1)?;
        let src = pixels_at.checked_add(stride.checked_mul(flipped)?)?;
        let line = dib.get(src..src.checked_add(stride)?)?;
        for x in 0..cols {
            let pixel = match bits {
                32 => {
                    let p = line.get(x.checked_mul(4)?..x.checked_mul(4)?.checked_add(4)?)?;
                    [*p.get(2)?, *p.get(1)?, *p.first()?, *p.get(3)?]
                }
                24 => {
                    let p = line.get(x.checked_mul(3)?..x.checked_mul(3)?.checked_add(3)?)?;
                    [*p.get(2)?, *p.get(1)?, *p.first()?, 255]
                }
                _ => {
                    let index = palette_index(line, x, bits)?;
                    let p = palette_at.checked_add(usize::from(index).checked_mul(4)?)?;
                    let c = dib.get(p..p.checked_add(4)?)?;
                    [*c.get(2)?, *c.get(1)?, *c.first()?, 255]
                }
            };
            any_alpha |= bits == 32 && pixel[3] != 0;
            let o = y.checked_mul(cols)?.checked_add(x)?.checked_mul(4)?;
            rgba.get_mut(o..o.checked_add(4)?)?.copy_from_slice(&pixel);
        }
    }

    // Apply the AND mask unless a 32-bit image already carries alpha.
    if !any_alpha {
        for y in 0..rows {
            let flipped = rows.checked_sub(y)?.checked_sub(1)?;
            let src = mask_at.checked_add(mask_stride.checked_mul(flipped)?)?;
            let Some(line) = dib.get(src..src.checked_add(mask_stride)?) else {
                break;
            };
            for x in 0..cols {
                let transparent = line.get(x / 8).is_some_and(|b| {
                    b & 0x80_u8
                        .checked_shr(u32::try_from(x % 8).unwrap_or(0))
                        .unwrap_or(0)
                        != 0
                });
                let o = y
                    .checked_mul(cols)?
                    .checked_add(x)?
                    .checked_mul(4)?
                    .checked_add(3)?;
                *rgba.get_mut(o)? = if transparent { 0 } else { 255 };
            }
        }
    }
    Some((width, height, rgba))
}

/// Bytes per DIB row: rows are padded to 4 bytes.
fn row_bytes(width: usize, bits: usize) -> Option<usize> {
    (width.checked_mul(bits)?.checked_add(31)? / 32).checked_mul(4)
}

/// Reads a 1, 4 or 8-bit palette index from a row, most significant bits first.
fn palette_index(line: &[u8], x: usize, bits: u16) -> Option<u8> {
    let bit = x.checked_mul(usize::from(bits))?;
    let byte = *line.get(bit / 8)?;
    let shift = 8_u32
        .checked_sub(u32::from(bits))?
        .checked_sub(u32::try_from(bit % 8).ok()?)?;
    let mask = match bits {
        1 => 0x01,
        4 => 0x0f,
        _ => 0xff,
    };
    Some(byte.checked_shr(shift)? & mask)
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(rgba).ok()?;
    writer.finish().ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::arithmetic_side_effects
    )]

    use super::{PNG_MAGIC, best_png, decode_dib};

    /// A `w`x`w` 32-bit DIB where every pixel is `bgra`.
    fn dib32(w: u32, bgra: [u8; 4]) -> Vec<u8> {
        let mut d = vec![0_u8; 40];
        d[0..4].copy_from_slice(&40_u32.to_le_bytes());
        d[4..8].copy_from_slice(&(w as i32).to_le_bytes());
        d[8..12].copy_from_slice(&((w * 2) as i32).to_le_bytes());
        d[12..14].copy_from_slice(&1_u16.to_le_bytes());
        d[14..16].copy_from_slice(&32_u16.to_le_bytes());
        for _ in 0..w * w {
            d.extend_from_slice(&bgra);
        }
        d.extend(std::iter::repeat_n(0, (w.div_ceil(32) * 4 * w) as usize));
        d
    }

    fn ico(images: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0];
        out.extend_from_slice(&(images.len() as u16).to_le_bytes());
        let mut offset = 6 + 16 * images.len();
        for (side, data) in images {
            out.extend_from_slice(&[*side, *side, 0, 0, 1, 0, 32, 0]);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += data.len();
        }
        for (_, data) in images {
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn decodes_32bit_dib() {
        let (w, h, rgba) = decode_dib(&dib32(2, [10, 20, 30, 128])).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(&rgba[..4], &[30, 20, 10, 128]);
    }

    #[test]
    fn picks_largest_and_encodes_png() {
        let png = best_png(&ico(&[
            (16, dib32(16, [0; 4])),
            (32, dib32(32, [1, 2, 3, 255])),
        ]))
        .unwrap();
        assert!(png.starts_with(PNG_MAGIC));
        let decoder = png::Decoder::new(std::io::Cursor::new(&png));
        let reader = decoder.read_info().unwrap();
        assert_eq!(reader.info().width, 32);
    }

    #[test]
    fn passes_embedded_png_through() {
        let mut embedded = PNG_MAGIC.to_vec();
        embedded.extend_from_slice(b"rest");
        assert_eq!(best_png(&ico(&[(0, embedded.clone())])).unwrap(), embedded);
    }

    #[test]
    fn rejects_garbage() {
        assert!(best_png(b"").is_none());
        assert!(best_png(b"\0\0\x01\0\x01\0garbage").is_none());
        assert!(decode_dib(&[0; 10]).is_none());
    }
}
