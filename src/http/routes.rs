//! Route registration for all backend file manager endpoints.

use laravel::http::middleware::LimitUploads;
use laravel::http::{Method, MiddlewareGroup};
use laravel::routing::Router;

use super::handlers;

/// Registers file manager routes under `prefix` with the supplied middleware and optional upload limit.
pub(crate) fn register_routes(
    route: &mut Router,
    prefix: &str,
    middleware: MiddlewareGroup,
    upload_limit_bytes: Option<usize>,
) {
    let mut group = route.prefix(prefix);
    group = group.middleware(middleware);
    group.group(|route| {
        route.get("/initialize", handlers::initialize);
        route.get("/content", handlers::content);
        route.get("/tree", handlers::tree);
        route.get("/select-disk", handlers::select_disk);

        if let Some(limit) = upload_limit_bytes {
            route
                .post("/upload", handlers::upload)
                .middleware(LimitUploads::bytes(limit));
            route
                .post("/update-file", handlers::update_file)
                .middleware(LimitUploads::bytes(limit));
        } else {
            route.post("/upload", handlers::upload);
            route.post("/update-file", handlers::update_file);
        }

        let no_multipart = LimitUploads::bytes(0);

        route
            .post("/delete", handlers::delete)
            .middleware(no_multipart);
        route
            .post("/paste", handlers::paste)
            .middleware(no_multipart);
        route
            .post("/rename", handlers::rename)
            .middleware(no_multipart);

        route.get("/download", handlers::download);
        route.get("/thumbnails", handlers::thumbnails);
        route.get("/preview", handlers::preview);
        route.get("/url", handlers::url);
        route
            .on(
                &[Method::GET, Method::POST],
                "/presigned-url",
                handlers::presigned_url,
            )
            .middleware(no_multipart);
        route
            .post("/presigned-upload-url", handlers::presigned_upload_url)
            .middleware(no_multipart);
        route.get("/stream-file", handlers::stream_file);

        route
            .on(&[Method::GET, Method::POST], "/info", handlers::info)
            .middleware(no_multipart);
        route
            .on(
                &[Method::GET, Method::POST],
                "/directory-exists",
                handlers::directory_exists,
            )
            .middleware(no_multipart);

        route
            .post("/create-directory", handlers::create_directory)
            .middleware(no_multipart);
        route
            .post("/create-file", handlers::create_file)
            .middleware(no_multipart);

        #[cfg(feature = "zip")]
        {
            route.post("/zip", handlers::zip).middleware(no_multipart);
            route
                .post("/unzip", handlers::unzip)
                .middleware(no_multipart);
        }
    });
}
