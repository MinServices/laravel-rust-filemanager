//! Pure-Rust image thumbnail (`cover_down` 80x80) and preview rendering.

use std::io::Cursor;

use image::imageops::FilterType;
use image::{ImageError, ImageFormat, ImageReader, Limits};

use crate::error::{FileManagerError, FmResult};
use crate::path::is_active_web_mime;

/// Maximum thumbnail width/height accepted on thumbnail generation.
pub const MAX_THUMBNAIL_DIMENSION: u32 = 1024;
/// Maximum source raster width/height allowed before thumbnail decoding aborts.
pub const MAX_DECODE_DIMENSION: u32 = 8192;
/// Maximum cumulative decoded pixel count (`8192 * 2048` / `4096 * 4096`).
pub const MAX_DECODE_PIXELS: u64 = 16_777_216;
/// Maximum decoder allocation budget enforced on `image::Limits`.
pub const MAX_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;

const SAFE_RASTER_FALLBACK_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/jpg",
    "image/gif",
    "image/webp",
    "image/bmp",
    "image/x-icon",
    "image/vnd.microsoft.icon",
    "image/tiff",
    "image/avif",
];

/// Rendered binary image response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedImage {
    /// Encoded image bytes.
    pub bytes: Vec<u8>,
    /// MIME content type.
    pub content_type: String,
}

fn safe_decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DECODE_DIMENSION);
    limits.max_image_height = Some(MAX_DECODE_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);
    limits
}

/// Validates thumbnail dimensions against `1..=MAX_THUMBNAIL_DIMENSION`.
pub fn validate_thumbnail_dimensions(width: u32, height: u32) -> FmResult<()> {
    if width == 0
        || height == 0
        || width > MAX_THUMBNAIL_DIMENSION
        || height > MAX_THUMBNAIL_DIMENSION
    {
        return Err(FileManagerError::validation(format!(
            "thumbnail width and height must be between 1 and {MAX_THUMBNAIL_DIMENSION}"
        )));
    }
    Ok(())
}

/// Renders a center-cropped thumbnail up to `(width, height)` without upscaling.
///
/// Mirrors PHP Intervention Image `coverDown(80, 80)`: images smaller than the target box keep
/// their dimensions instead of stretching. If bytes are SVG or another safe non-raster format,
/// returns the raw bytes with `fallback_mime`. Rejects decompression bombs exceeding safe pixel or
/// allocation bounds without falling back to raw bytes.
pub fn render_thumbnail(
    bytes: &[u8],
    width: u32,
    height: u32,
    fallback_mime: Option<&str>,
    max_image_bytes: u64,
) -> FmResult<RenderedImage> {
    validate_thumbnail_dimensions(width, height)?;

    if bytes.len() as u64 > max_image_bytes {
        return Err(FileManagerError::FileTooLarge(format!(
            "image exceeds configured limit of {max_image_bytes} bytes"
        )));
    }

    if is_svg_or_vector(bytes, fallback_mime) {
        return Ok(RenderedImage {
            bytes: bytes.to_vec(),
            content_type: fallback_mime.unwrap_or("image/svg+xml").to_owned(),
        });
    }

    let limits = safe_decode_limits();
    let mut dim_reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|err| {
            FileManagerError::ImageError(format!("failed reading image header: {err}"))
        })?;
    let guessed = dim_reader.format();
    dim_reader.limits(limits.clone());

    if let Ok((src_w, src_h)) = dim_reader.into_dimensions()
        && (src_w > MAX_DECODE_DIMENSION
            || src_h > MAX_DECODE_DIMENSION
            || u64::from(src_w).saturating_mul(u64::from(src_h)) > MAX_DECODE_PIXELS)
    {
        return Err(FileManagerError::ImageError(format!(
            "image dimensions {src_w}x{src_h} exceed safe processing limits"
        )));
    }

    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|err| {
            FileManagerError::ImageError(format!("failed reading image header: {err}"))
        })?;
    reader.limits(limits);

    let img = match reader.decode() {
        Ok(decoded) => decoded,
        Err(ImageError::Limits(_)) => {
            return Err(FileManagerError::FileTooLarge(
                "decoded image exceeds safe memory or dimension limits".to_owned(),
            ));
        }
        Err(_) => {
            let clean_mime = fallback_mime
                .and_then(|m| m.split(';').next())
                .map(|m| m.trim().to_ascii_lowercase());
            if let Some(mime) = clean_mime
                .as_deref()
                .filter(|m| SAFE_RASTER_FALLBACK_MIMES.contains(m) && !is_active_web_mime(m))
            {
                let sample = std::str::from_utf8(&bytes[..bytes.len().min(512)])
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !sample.contains("<html")
                    && !sample.contains("<script")
                    && !sample.contains("<svg")
                {
                    return Ok(RenderedImage {
                        bytes: bytes.to_vec(),
                        content_type: mime.to_owned(),
                    });
                }
            }
            return Err(FileManagerError::ImageError(
                "failed to decode image for thumbnail generation".to_owned(),
            ));
        }
    };

    let src_w = img.width().max(1);
    let src_h = img.height().max(1);
    if src_w > MAX_DECODE_DIMENSION
        || src_h > MAX_DECODE_DIMENSION
        || u64::from(src_w).saturating_mul(u64::from(src_h)) > MAX_DECODE_PIXELS
    {
        return Err(FileManagerError::ImageError(format!(
            "image dimensions {src_w}x{src_h} exceed safe processing limits"
        )));
    }

    let target_w = width.min(src_w);
    let target_h = height.min(src_h);

    let resized = if src_w <= width && src_h <= height {
        img
    } else {
        img.resize_to_fill(target_w, target_h, FilterType::Triangle)
    };

    let encode_format = match guessed {
        Some(ImageFormat::Jpeg) => ImageFormat::Jpeg,
        Some(ImageFormat::Gif) => ImageFormat::Gif,
        _ => ImageFormat::Png,
    };

    let mut out = Cursor::new(Vec::new());
    resized.write_to(&mut out, encode_format).map_err(|err| {
        FileManagerError::ImageError(format!("failed to encode thumbnail: {err}"))
    })?;

    Ok(RenderedImage {
        bytes: out.into_inner(),
        content_type: mime_for_format(encode_format).to_owned(),
    })
}

/// Validates and returns full-resolution preview bytes and MIME type.
pub fn render_preview(
    bytes: &[u8],
    fallback_mime: Option<&str>,
    max_image_bytes: u64,
) -> FmResult<RenderedImage> {
    if bytes.len() as u64 > max_image_bytes {
        return Err(FileManagerError::FileTooLarge(format!(
            "image exceeds configured limit of {max_image_bytes} bytes"
        )));
    }

    let content_type = image::guess_format(bytes)
        .ok()
        .map(mime_for_format)
        .map(str::to_owned)
        .or_else(|| fallback_mime.map(str::to_owned))
        .unwrap_or_else(|| "application/octet-stream".to_owned());

    Ok(RenderedImage {
        bytes: bytes.to_vec(),
        content_type,
    })
}

fn is_svg_or_vector(bytes: &[u8], fallback_mime: Option<&str>) -> bool {
    if fallback_mime.is_some_and(|m| m.eq_ignore_ascii_case("image/svg+xml")) {
        return true;
    }
    let sample = std::str::from_utf8(&bytes[..bytes.len().min(256)]).unwrap_or_default();
    sample.contains("<svg")
}

const fn mime_for_format(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Png => "image/png",
        ImageFormat::Jpeg => "image/jpeg",
        ImageFormat::Gif => "image/gif",
        ImageFormat::WebP => "image/webp",
        ImageFormat::Bmp => "image/bmp",
        ImageFormat::Ico => "image/x-icon",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgba};

    fn make_png(w: u32, h: u32) -> Vec<u8> {
        let img = ImageBuffer::from_pixel(w, h, Rgba([20u8, 120u8, 220u8, 255u8]));
        let mut buf = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut buf, ImageFormat::Png)
            .unwrap();
        buf.into_inner()
    }

    #[test]
    fn downscales_large_images_and_never_upscales_small_images() {
        let large = make_png(200, 100);
        let thumb = render_thumbnail(&large, 80, 80, Some("image/png"), 1024 * 1024).unwrap();
        let decoded = image::load_from_memory(&thumb.bytes).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (80, 80));

        let small = make_png(40, 30);
        let small_thumb = render_thumbnail(&small, 80, 80, Some("image/png"), 1024 * 1024).unwrap();
        let decoded_small = image::load_from_memory(&small_thumb.bytes).unwrap();
        assert_eq!((decoded_small.width(), decoded_small.height()), (40, 30));
    }

    #[test]
    fn rejects_oversized_dimensions_invalid_targets_and_active_web_raw_fallback() {
        let valid = make_png(40, 40);
        assert!(matches!(
            render_thumbnail(&valid, 0, 80, Some("image/png"), 1024 * 1024),
            Err(FileManagerError::Validation { .. })
        ));
        assert!(matches!(
            render_thumbnail(
                &valid,
                MAX_THUMBNAIL_DIMENSION + 1,
                80,
                Some("image/png"),
                1024 * 1024
            ),
            Err(FileManagerError::Validation { .. })
        ));

        let wide_bomb = make_png(MAX_DECODE_DIMENSION + 1, 1);
        let err =
            render_thumbnail(&wide_bomb, 80, 80, Some("image/png"), 10 * 1024 * 1024).unwrap_err();
        assert!(matches!(
            err,
            FileManagerError::FileTooLarge(_) | FileManagerError::ImageError(_)
        ));

        let non_image = b"<html><script>alert(1)</script></html>";
        let fallback_err =
            render_thumbnail(non_image, 80, 80, Some("image/html"), 1024 * 1024).unwrap_err();
        assert!(matches!(fallback_err, FileManagerError::ImageError(_)));
        let sniff_err =
            render_thumbnail(non_image, 80, 80, Some("image/png"), 1024 * 1024).unwrap_err();
        assert!(matches!(sniff_err, FileManagerError::ImageError(_)));
    }
}
