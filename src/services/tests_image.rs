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
