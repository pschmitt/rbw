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

/// Watch a V4L2 camera until a QR code with a FIDO URL is in view.
///
/// With a `preview`, every picture is shown to the user as it is looked at.
pub fn from_camera(
    device: &str,
    timeout: Duration,
    mut preview: Option<&mut rbw::unlock_ui::Preview>,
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
