//! Reads an uploaded logo. The picture is untrusted: only PNG of a limited
//! size is decoded, and what is stored is written again from the pixels.

use std::io::Cursor;

/// Largest accepted file.
pub const MAX_BYTES: usize = 256 * 1024;
/// Largest accepted width and height.
pub const MAX_SIDE: u32 = 1024;

/// Pixels of a logo, 8 bits per channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logo {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
    pub alpha: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum LogoError {
    #[error("the logo must be a PNG file of at most 256 KB")]
    Size,
    #[error("the logo must be at most {MAX_SIDE} by {MAX_SIDE} pixels")]
    Dimensions,
    #[error("the logo is not a readable PNG file")]
    Unreadable,
}

impl Logo {
    /// Decode an upload.
    pub fn from_upload(png: &[u8]) -> Result<Self, LogoError> {
        if png.is_empty() || png.len() > MAX_BYTES {
            return Err(LogoError::Size);
        }
        Self::decode(png)
    }

    /// Decode a PNG file.
    pub fn decode(png: &[u8]) -> Result<Self, LogoError> {
        let unreadable = |_| LogoError::Unreadable;
        let mut decoder = png::Decoder::new_with_limits(
            Cursor::new(png),
            png::Limits {
                bytes: 16 * 1024 * 1024,
            },
        );
        decoder.set_transformations(png::Transformations::normalize_to_color8());
        let mut reader = decoder.read_info().map_err(unreadable)?;
        let (width, height) = reader.info().size();
        if width > MAX_SIDE || height > MAX_SIDE {
            return Err(LogoError::Dimensions);
        }
        let mut buf = vec![0; reader.output_buffer_size().ok_or(LogoError::Unreadable)?];
        let frame = reader.next_frame(&mut buf).map_err(unreadable)?;
        buf.truncate(frame.buffer_size());
        let pixels = width as usize * height as usize;
        let mut logo = Logo {
            width,
            height,
            rgb: Vec::with_capacity(pixels * 3),
            alpha: Vec::with_capacity(pixels),
        };
        for p in buf.chunks_exact(frame.color_type.samples()) {
            let (rgb, a) = match *p {
                [v] => ([v, v, v], 255),
                [v, a] => ([v, v, v], a),
                [r, g, b] => ([r, g, b], 255),
                [r, g, b, a] => ([r, g, b], a),
                _ => return Err(LogoError::Unreadable),
            };
            logo.rgb.extend(rgb);
            logo.alpha.push(a);
        }
        if logo.alpha.len() != pixels {
            return Err(LogoError::Unreadable);
        }
        Ok(logo)
    }

    /// Write the pixels as a new PNG file, without any other content.
    pub fn encode(&self) -> Result<Vec<u8>, png::EncodingError> {
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, self.width, self.height);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        e.set_compression(png::Compression::High);
        let mut w = e.write_header()?;
        let data: Vec<u8> = self
            .rgb
            .chunks_exact(3)
            .zip(&self.alpha)
            .flat_map(|(c, a)| [c[0], c[1], c[2], *a])
            .collect();
        w.write_image_data(&data)?;
        w.finish()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logo(width: u32, height: u32) -> Logo {
        let n = width as usize * height as usize;
        Logo {
            width,
            height,
            rgb: [10, 20, 30].repeat(n),
            alpha: (0..n).map(|i| (i % 256) as u8).collect(),
        }
    }

    #[test]
    fn pixels_survive_and_extra_content_does_not() {
        let l = logo(40, 10);
        let mut png = l.encode().expect("encode");
        assert_eq!(Logo::from_upload(&png).expect("decode"), l);
        png.extend(b"<script>alert(1)</script>");
        let again = Logo::from_upload(&png)
            .expect("decode")
            .encode()
            .expect("encode");
        assert!(!again.windows(7).any(|w| w == b"<script"));
    }

    #[test]
    fn grey_pictures_are_read() {
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, 2, 1);
        e.set_color(png::ColorType::Grayscale);
        let mut w = e.write_header().expect("header");
        w.write_image_data(&[0, 200]).expect("data");
        w.finish().expect("finish");
        let l = Logo::from_upload(&out).expect("decode");
        assert_eq!(
            (l.rgb, l.alpha),
            (vec![0, 0, 0, 200, 200, 200], vec![255, 255])
        );
    }

    #[test]
    fn other_files_and_sizes_are_refused() {
        for bad in [
            &b""[..],
            b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>",
            b"\x89PNG\r\n\x1a\n",
            b"\xff\xd8\xff\xe0",
            &logo(8, 8).encode().expect("encode")[..60],
            &vec![0; MAX_BYTES + 1],
        ] {
            assert!(Logo::from_upload(bad).is_err());
        }
        let wide = logo(MAX_SIDE + 1, 1).encode().expect("encode");
        assert!(matches!(
            Logo::from_upload(&wide),
            Err(LogoError::Dimensions)
        ));
        // A small file that claims a huge picture.
        let mut bomb = logo(8, 8).encode().expect("encode");
        bomb[16..24].copy_from_slice(&[0, 1, 0, 0, 0, 1, 0, 0]);
        assert!(Logo::from_upload(&bomb).is_err());
    }
}
