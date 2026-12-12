//! Finding the CTAP hybrid QR code (a `FIDO:/` URL) in a picture or in the
//! frames of a camera. The URL is a session secret: it is never logged and
//! lives in zeroizing memory.
use std::{
    io::Cursor,
    path::Path,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use image::{imageops, GrayImage, ImageFormat};
use zeroize::Zeroizing;

const PREFIX: &str = "FIDO:/";
// A phone screenshot is about 1080x2340; refuse pictures that cannot be one.
const MAX_SIDE: u32 = 8192;

fn scan(image: &GrayImage) -> Option<Zeroizing<String>> {
    let result = rxing::helpers::detect_in_luma(
        image.as_raw().clone(),
        image.width(),
        image.height(),
        Some(rxing::BarcodeFormat::QR_CODE),
    )
    .ok()?;
    let text = Zeroizing::new(result.getText().to_owned());
    text.trim()
        .starts_with(PREFIX)
        .then(|| Zeroizing::new(text.trim().to_owned()))
}

/// Chrome on Android draws the code as light dots on a dark background, so
/// the picture is tried as it is and inverted.
fn find(image: &GrayImage) -> Option<Zeroizing<String>> {
    scan(image).or_else(|| {
        let mut light_on_dark = image.clone();
        imageops::invert(&mut light_on_dark);
        scan(&light_on_dark)
    })
}

fn decode_picture(bytes: &[u8]) -> anyhow::Result<GrayImage> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .context("could not read the picture")?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    reader.limits(limits);
    Ok(reader
        .decode()
        .context("not a PNG or JPEG picture")?
        .to_luma8())
}

/// The URL of the QR code in a PNG or JPEG file, such as a screenshot.
pub fn from_image_file(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let image = decode_picture(&bytes)?;
    find(&image).with_context(|| {
        format!("no FIDO QR code found in {}", path.display())
    })
}

/// Where the camera pictures are shown while looking for the code.
pub enum Preview {
    Window(rbw::unlock_ui::Preview),
    Kitty(KittyPreview),
}

impl Preview {
    /// The window, to keep it for the rest of the sign-in; a terminal preview
    /// ends here instead.
    pub fn into_window(self) -> Option<rbw::unlock_ui::Preview> {
        match self {
            Self::Window(window) => Some(window),
            Self::Kitty(_) => None,
        }
    }

    fn show(
        &mut self,
        width: u32,
        height: u32,
        luma: &[u8],
    ) -> anyhow::Result<()> {
        match self {
            Self::Window(window) => window.show(width, height, luma),
            Self::Kitty(kitty) => kitty.show(width, height, luma),
        }
    }
}

/// Camera pictures drawn into the terminal with the kitty graphics protocol
/// (`kitty`, `WezTerm`, `Ghostty`), in a box of rows reserved below the cursor
/// and redrawn in place. Inside tmux the commands go through its passthrough
/// (`set -g allow-passthrough on`).
pub struct KittyPreview {
    last: Option<Instant>,
    tmux: bool,
    // The picture on screen (image id 1 or 2, 0 before the first) and the
    // stacking order of the next one. A new picture goes on top of the old
    // one, which is removed only then: no blank moment between the two.
    shown: u32,
    layer: i32,
    // The terminal settings from before echo was switched off.
    settings: Option<rustix::termios::Termios>,
}

const SEARCH_INTERVAL: Duration = Duration::from_millis(200);
const KITTY_COLUMNS: u32 = 48;
const KITTY_ROWS: u16 = 14;
const KITTY_WIDTH: u32 = 480;
const KITTY_HEIGHT: u32 = 270;
const KITTY_INTERVAL: Duration = Duration::from_millis(33);
// Through tmux every picture crosses one more layer: fewer of them.
const KITTY_INTERVAL_TMUX: Duration = Duration::from_millis(100);

/// `Some(wrap)` when graphics commands can reach the terminal: `wrap` inside
/// tmux (which has to be told to pass them on), else plain. `None` when tmux
/// would swallow them.
fn graphics_path() -> Option<bool> {
    if std::env::var_os("TMUX").is_none() {
        return Some(false);
    }
    let output = std::process::Command::new("tmux")
        .args(["show-options", "-gv", "allow-passthrough"])
        .output()
        .ok()?;
    matches!(String::from_utf8_lossy(&output.stdout).trim(), "on" | "all")
        .then_some(true)
}

impl KittyPreview {
    /// Whether the terminal looks like one that draws kitty graphics.
    fn looks_capable() -> bool {
        let env = |name: &str| std::env::var(name).unwrap_or_default();
        env("TERM").contains("kitty")
            || env("TERM") == "xterm-ghostty"
            || std::env::var_os("KITTY_WINDOW_ID").is_some()
            || matches!(env("TERM_PROGRAM").as_str(), "WezTerm" | "ghostty")
    }

    /// `force`: the user asked for the terminal interface, so try it even when
    /// the terminal is not recognized (inside tmux, `TERM` says nothing about
    /// the real terminal).
    pub fn open(force: bool) -> Option<Self> {
        use std::io::{IsTerminal as _, Write as _};
        if !std::io::stderr().is_terminal() {
            return None;
        }
        let tmux = graphics_path()?;
        if !force && !tmux && !Self::looks_capable() {
            return None;
        }
        // Typed characters would be echoed and move the cursor, and with it
        // the picture: switch echo off until the preview is closed.
        let settings = rustix::termios::tcgetattr(std::io::stdin()).ok();
        if let Some(settings) = &settings {
            let mut quiet = settings.clone();
            // No echo, and keys arrive at once instead of at Enter, Ctrl-C
            // included: `q` and Ctrl-C then end the scan cleanly.
            quiet.local_modes.remove(
                rustix::termios::LocalModes::ECHO
                    | rustix::termios::LocalModes::ECHONL
                    | rustix::termios::LocalModes::ICANON
                    | rustix::termios::LocalModes::ISIG,
            );
            quiet.special_codes[rustix::termios::SpecialCodeIndex::VMIN] = 0;
            quiet.special_codes[rustix::termios::SpecialCodeIndex::VTIME] = 0;
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Now,
                &quiet,
            );
        }
        // Reserve the rows, come back to the top of them and remember that
        // place: every picture is drawn from there.
        let mut err = std::io::stderr().lock();
        if settings.is_some() {
            writeln!(err, "Press q or Ctrl-C to cancel.").ok()?;
        }
        write!(
            err,
            "{}\x1b[{KITTY_ROWS}A\x1b7",
            "\n".repeat(usize::from(KITTY_ROWS))
        )
        .ok()?;
        err.flush().ok()?;
        Some(Self {
            last: None,
            tmux,
            shown: 0,
            layer: 0,
            settings,
        })
    }

    /// One graphics command (an APC sequence), wrapped for tmux when needed.
    fn command(
        &self,
        err: &mut impl std::io::Write,
        control: &str,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let mut sequence = Vec::with_capacity(payload.len() + 64);
        sequence.extend_from_slice(b"\x1b_G");
        sequence.extend_from_slice(control.as_bytes());
        if !payload.is_empty() {
            sequence.push(b';');
            sequence.extend_from_slice(payload);
        }
        sequence.extend_from_slice(b"\x1b\\");
        if self.tmux {
            err.write_all(b"\x1bPtmux;")?;
            for byte in sequence {
                if byte == 0x1b {
                    err.write_all(&[0x1b])?;
                }
                err.write_all(&[byte])?;
            }
            err.write_all(b"\x1b\\")
        } else {
            err.write_all(&sequence)
        }
    }

    /// Whether the user pressed `q`, Escape or Ctrl-C meanwhile.
    fn cancelled(&self) -> bool {
        if self.settings.is_none() {
            return false;
        }
        let mut keys = [0_u8; 32];
        let mut stop = false;
        while let Ok(count @ 1..) =
            rustix::io::read(std::io::stdin(), &mut keys)
        {
            stop |= keys[..count]
                .iter()
                .any(|key| matches!(key, b'q' | b'Q' | 0x03 | 0x1b));
        }
        stop
    }

    fn show(
        &mut self,
        width: u32,
        height: u32,
        luma: &[u8],
    ) -> anyhow::Result<()> {
        use base64::Engine as _;
        use std::io::Write as _;
        anyhow::ensure!(!self.cancelled(), "camera scan cancelled");
        let interval = if self.tmux {
            KITTY_INTERVAL_TMUX
        } else {
            KITTY_INTERVAL
        };
        if self.last.is_some_and(|last| last.elapsed() < interval) {
            return Ok(());
        }
        self.last = Some(Instant::now());
        let gray = GrayImage::from_raw(width, height, luma.to_vec())
            .context("unexpected camera picture size")?;
        let small = imageops::thumbnail(&gray, KITTY_WIDTH, KITTY_HEIGHT);
        let rgb: Vec<u8> = small
            .as_raw()
            .iter()
            .flat_map(|value| [*value, *value, *value])
            .collect();
        // Grey pictures shrink a lot: less to push through the terminal (and
        // tmux), which is what limits the frame rate.
        let mut packed = flate2::write::ZlibEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        );
        packed.write_all(&rgb)?;
        let data = base64::engine::general_purpose::STANDARD
            .encode(packed.finish()?);
        let mut err = std::io::stderr().lock();
        // Back to the saved place, wherever the cursor wandered off to.
        err.write_all(b"\x1b8")?;
        let id = if self.shown == 1 { 2 } else { 1 };
        self.layer += 1;
        let layer = self.layer;
        let chunks: Vec<&[u8]> = data.as_bytes().chunks(4096).collect();
        for (index, chunk) in chunks.iter().enumerate() {
            let more = u8::from(index + 1 < chunks.len());
            let control = if index == 0 {
                format!(
                    "a=T,f=24,s={},v={},i={id},p=1,z={layer},o=z,\
                     c={KITTY_COLUMNS},r={KITTY_ROWS},C=1,q=2,m={more}",
                    small.width(),
                    small.height(),
                )
            } else {
                format!("m={more}")
            };
            self.command(&mut err, &control, chunk)?;
        }
        if self.shown != 0 {
            // `I`: also free the old picture's data.
            self.command(
                &mut err,
                &format!("a=d,d=I,i={},q=2", self.shown),
                b"",
            )?;
        }
        self.shown = id;
        err.flush()?;
        Ok(())
    }
}

impl Drop for KittyPreview {
    fn drop(&mut self) {
        use std::io::Write as _;
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(b"\x1b8");
        for id in [1, 2] {
            let _ =
                self.command(&mut err, &format!("a=d,d=I,i={id},q=2"), b"");
        }
        let _ = write!(err, "\x1b[{KITTY_ROWS}B\r");
        let _ = err.flush();
        if let Some(settings) = &self.settings {
            // What was typed meanwhile is not for the shell.
            let _ = rustix::termios::tcflush(
                std::io::stdin(),
                rustix::termios::QueueSelector::IFlush,
            );
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Now,
                settings,
            );
        }
    }
}

/// Watch a V4L2 camera until a QR code with a FIDO URL is in view.
///
/// With a `preview`, every picture is shown to the user as it is looked at.
pub fn from_camera(
    device: &str,
    timeout: Duration,
    mut preview: Option<&mut Preview>,
) -> anyhow::Result<Zeroizing<String>> {
    use linuxvideo::format::{PixFormat, PixelFormat};
    let camera = linuxvideo::Device::open(Path::new(device))
        .with_context(|| format!("could not open the camera {device}"))?;
    let capture = camera
        .video_capture(PixFormat::new(1280, 720, PixelFormat::MJPG))
        .with_context(|| format!("could not set up the camera {device}"))?;
    let format = capture.format();
    let (width, height) = (format.width(), format.height());
    let mjpeg = format.pixel_format() == PixelFormat::MJPG;
    anyhow::ensure!(
        mjpeg || format.pixel_format() == PixelFormat::YUYV,
        "the camera offers neither MJPEG nor YUYV pictures"
    );
    let mut stream = capture.into_stream()?;
    let deadline = Instant::now() + timeout;
    let mut closed = None;
    // Looking for the QR code costs far more than showing the picture: do it
    // a few times a second, so the preview keeps its pace.
    let mut last_search: Option<Instant> = None;
    while Instant::now() < deadline {
        let found = stream.dequeue(|frame| {
            let image = if mjpeg {
                // Cameras drop frames while they start up.
                image::load_from_memory_with_format(&frame, ImageFormat::Jpeg)
                    .ok()
                    .map(|image| image.to_luma8())
            } else {
                GrayImage::from_raw(
                    width,
                    height,
                    frame.iter().step_by(2).copied().collect(),
                )
            };
            if let (Some(preview), Some(image)) = (preview.as_mut(), &image) {
                if let Err(error) = preview.show(
                    image.width(),
                    image.height(),
                    image.as_raw(),
                ) {
                    closed = Some(error);
                    return Ok(None);
                }
            }
            if preview.is_some()
                && last_search
                    .is_some_and(|at| at.elapsed() < SEARCH_INTERVAL)
            {
                return Ok(None);
            }
            last_search = Some(Instant::now());
            Ok(image.and_then(|image| find(&image)))
        })?;
        if let Some(error) = closed.take() {
            return Err(error);
        }
        if let Some(url) = found {
            return Ok(url);
        }
    }
    anyhow::bail!("no FIDO QR code came into view of {device}")
}

#[cfg(test)]
mod tests {
    use super::{decode_picture, find, PREFIX};
    use image::{GrayImage, ImageFormat, Luma};

    fn url() -> String {
        format!("{PREFIX}{}", "1234567890".repeat(18))
    }

    /// Dark modules as `dark`, everything else (also the quiet zone) `light`.
    /// `dots`: the style of Chrome on Android, where data modules are round
    /// and the three finder patterns stay solid.
    fn render(
        text: &str,
        scale: u8,
        dark: u8,
        light: u8,
        dots: bool,
    ) -> GrayImage {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let width = code.width();
        let quiet = 4_u32;
        let scale = u32::from(scale);
        let side = (u32::try_from(width).unwrap() + 2 * quiet) * scale;
        let mut image = GrayImage::from_pixel(side, side, Luma([light]));
        for (index, color) in code.to_colors().into_iter().enumerate() {
            if color != qrcode::Color::Dark {
                continue;
            }
            let (mx, my) = (index % width, index / width);
            let finder = (my < 7 && (mx < 7 || mx >= width - 7))
                || (mx < 7 && my >= width - 7);
            let (mx, my) =
                (u32::try_from(mx).unwrap(), u32::try_from(my).unwrap());
            for dy in 0..scale {
                for dx in 0..scale {
                    if dots && !finder {
                        let half =
                            f32::from(u8::try_from(scale).unwrap()) / 2.0;
                        let fx = f32::from(u8::try_from(dx).unwrap()) - half;
                        let fy = f32::from(u8::try_from(dy).unwrap()) - half;
                        if fx.hypot(fy) > half * 0.72 {
                            continue;
                        }
                    }
                    image.put_pixel(
                        (mx + quiet) * scale + dx,
                        (my + quiet) * scale + dy,
                        Luma([dark]),
                    );
                }
            }
        }
        image
    }

    fn found(image: &GrayImage) -> bool {
        find(image).is_some_and(|found| *found == url())
    }

    #[test]
    fn dark_on_light_is_found() {
        assert!(found(&render(&url(), 6, 0, 255, false)));
    }

    #[test]
    fn light_on_dark_is_found() {
        assert!(found(&render(&url(), 6, 255, 0, false)));
    }

    #[test]
    fn light_dots_on_dark_are_found() {
        let dotted = render(&url(), 10, 255, 0, true);
        assert!(found(&dotted));
    }

    #[test]
    fn other_codes_are_ignored() {
        let other = render("https://example.com/not-fido", 6, 0, 255, false);
        assert!(find(&other).is_none());
    }

    #[test]
    fn pictures_come_from_png_and_nothing_else() {
        let image = render(&url(), 6, 0, 255, false);
        let mut png = Vec::new();
        image
            .write_to(&mut std::io::Cursor::new(&mut png), ImageFormat::Png)
            .unwrap();
        assert!(found(&decode_picture(&png).unwrap()));
        assert!(decode_picture(b"FIDO:/not a picture").is_err());
    }
}
