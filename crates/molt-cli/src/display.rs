//! A private X server for smoke tests, and screenshots of it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Display numbers tried when looking for a free one.
const DISPLAYS: std::ops::Range<u32> = 90..190;

/// An `Xvfb` server that is stopped when dropped.
pub(crate) struct VirtualDisplay {
    server: Child,
    number: u32,
}

impl VirtualDisplay {
    /// Starts `Xvfb` on the first free display number.
    pub(crate) fn start() -> Option<Self> {
        let number = DISPLAYS.into_iter().find(|n| {
            !Path::new(&format!("/tmp/.X11-unix/X{n}")).exists()
                && !Path::new(&format!("/tmp/.X{n}-lock")).exists()
        })?;
        let server = Command::new("Xvfb")
            .arg(format!(":{number}"))
            .args(["-screen", "0", "1280x800x24", "-nolisten", "tcp"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let display = Self { server, number };
        let socket = PathBuf::from(format!("/tmp/.X11-unix/X{number}"));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if socket.exists() {
                return Some(display);
            }
            thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// Value for `DISPLAY`.
    pub(crate) fn name(&self) -> String {
        format!(":{}", self.number)
    }

    /// Saves the whole screen as PNG with ImageMagick's `import`.
    pub(crate) fn screenshot(&self, path: &Path) -> bool {
        Command::new("import")
            .args(["-display", &self.name(), "-window", "root"])
            .arg(format!("png:{}", path.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
            && path.is_file()
    }
}

impl Drop for VirtualDisplay {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

/// Whether every pixel of a PNG has the same colour, meaning nothing was
/// drawn. `None` if the file cannot be decoded.
pub(crate) fn is_blank(path: &Path) -> Option<bool> {
    let file = fs::File::open(path).ok()?;
    let mut reader = png::Decoder::new(std::io::BufReader::new(file))
        .read_info()
        .ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let pixel = info.color_type.samples();
    let data = buf.get(..info.buffer_size())?;
    let first = data.get(..pixel)?;
    Some(data.chunks_exact(pixel).all(|p| p == first))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::is_blank;

    fn png(path: &std::path::Path, pixels: &[u8]) {
        let file = std::fs::File::create(path).unwrap();
        let mut enc = png::Encoder::new(std::io::BufWriter::new(file), 2, 1);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header()
            .unwrap()
            .write_image_data(pixels)
            .unwrap();
    }

    #[test]
    fn detects_blank_images() {
        let dir = tempfile::tempdir().unwrap();
        let blank = dir.path().join("b.png");
        png(&blank, &[0, 0, 0, 0, 0, 0]);
        assert_eq!(is_blank(&blank), Some(true));
        let drawn = dir.path().join("d.png");
        png(&drawn, &[0, 0, 0, 255, 255, 255]);
        assert_eq!(is_blank(&drawn), Some(false));
        assert_eq!(is_blank(&dir.path().join("missing.png")), None);
    }
}
