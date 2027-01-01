//! Embedded `apps/web/dist` static Web UI serving via `rust-embed` (`R022`, `T017.3`).
//!
//! Serves pre-built Web UI assets directly from compiled binary memory (`debug-embed` enabled
//! for 100% CWD-independent serving in both debug and release builds), never shadows `/api/*`,
//! rejects path traversal fail-closed, supports `GET`/`HEAD` + `ETag`/`304`, and stamps strict
//! self-only Web UI security headers.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;

use crate::error::ApiError;

/// Strict self-only Content-Security-Policy applied to embedded Web UI documents and assets.
pub const WEB_UI_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

const MAX_ASSET_PATH_BYTES: usize = 512;

/// Compile-time embedded pre-built assets from `apps/web/dist`.
#[derive(Debug, RustEmbed)]
#[folder = "../../apps/web/dist"]
pub struct WebAssets;

/// Return the embedded file names compiled into the binary (useful for diagnostics and tests).
#[must_use]
pub fn embedded_asset_paths() -> Vec<String> {
    let mut paths: Vec<String> = WebAssets::iter().map(|p| p.into_owned()).collect();
    paths.sort();
    paths
}

/// Handler serving embedded `apps/web/dist` root (`/`), static assets, and SPA routes.
///
/// - Never shadows `/api` or `/api/*` (always returns `404 JSON` [`ApiError::not_found`]).
/// - Strictly refuses path traversal, NUL/control chars, backslashes, and encoded traversal tokens.
/// - Permits only `GET` and `HEAD` (returns `405 Method Not Allowed` with `Allow: GET, HEAD`).
/// - Missing `/assets/*` or dot-extension files return `404 Not Found` (never `index.html`).
/// - Clean SPA client-side routes fall back to embedded `index.html`.
pub async fn serve_embedded_web(method: Method, uri: Uri, headers: HeaderMap) -> Response {
    let raw_path = uri.path();

    // Never shadow API or multi-host proxy routes with SPA HTML fallback.
    if raw_path == "/api"
        || raw_path.starts_with("/api/")
        || raw_path == "/hosts"
        || raw_path.starts_with("/hosts/")
    {
        return ApiError::not_found("not_found", "API endpoint not found.").into_response();
    }

    if !matches!(method, Method::GET | Method::HEAD) {
        return (
            [(header::ALLOW, "GET, HEAD")],
            ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Embedded Web UI routes only permit GET and HEAD.",
            ),
        )
            .into_response();
    }
    if let Some(problem) = asset_path_problem(raw_path) {
        return ApiError::bad_request("invalid_path", problem).into_response();
    }

    let path = raw_path.trim_start_matches('/');
    let requested = if path.is_empty() {
        None
    } else {
        WebAssets::get(path)
    };
    let (asset_path, asset) = match requested {
        Some(asset) => (path, asset),
        None if path.starts_with("assets/")
            || path
                .rsplit('/')
                .next()
                .is_some_and(|name| name.contains('.')) =>
        {
            return ApiError::not_found("asset_not_found", "Static asset was not found.")
                .into_response();
        }
        // Clean SPA routes fall back to the embedded index.
        None => {
            let Some(index) = WebAssets::get("index.html") else {
                return ApiError::not_found(
                    "asset_not_found",
                    "Embedded Web UI asset is unavailable.",
                )
                .into_response();
            };
            ("index.html", index)
        }
    };

    let etag_val = format!("\"{}\"", hex::encode(asset.metadata.sha256_hash()));
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(',')
                .map(str::trim)
                .any(|tag| tag == etag_val || tag == "*")
        });

    let status = if not_modified {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };

    let body = if not_modified || method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(asset.data.into_owned())
    };

    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, mime_type_for_path(asset_path)),
            (header::ETAG, etag_val.as_str()),
        ],
        body,
    )
        .into_response();
    apply_web_ui_security_headers(response.headers_mut(), asset_path.ends_with(".html"));
    response
}

fn asset_path_problem(path: &str) -> Option<&'static str> {
    if path.len() > MAX_ASSET_PATH_BYTES {
        return Some("Request path exceeds maximum length.");
    }
    if path.chars().any(char::is_control) {
        return Some("Request path cannot contain control characters.");
    }
    if path.contains("//") || path.contains('\\') {
        return Some("Path contains disallowed separators.");
    }
    let lower = path.to_ascii_lowercase();
    if ["%00", "%2e", "%5c", "%2f"]
        .iter()
        .any(|token| lower.contains(token))
    {
        return Some("Encoded path traversal tokens are forbidden.");
    }
    if path.split('/').any(|segment| matches!(segment, "." | "..")) {
        return Some("Path traversal segments are forbidden.");
    }
    None
}

/// Apply strict Web UI defensive headers (self-only CSP, frame denial, referrer isolation).
pub fn apply_web_ui_security_headers(headers: &mut HeaderMap, is_html: bool) {
    let cache = if is_html {
        "no-store"
    } else {
        "public, max-age=300"
    };
    for (key, value) in [
        (header::CACHE_CONTROL, cache),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CONTENT_SECURITY_POLICY, WEB_UI_CSP_HEADER),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(key, HeaderValue::from_static(value));
    }
}

#[must_use]
fn mime_type_for_path(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_web_assets_are_self_contained_csp_safe_and_cdn_free() {
        let paths = embedded_asset_paths();
        assert!(
            paths.iter().any(|p| p == "index.html"),
            "embedded WebAssets must contain index.html; got {paths:?}"
        );
        let js_paths: Vec<&String> = paths
            .iter()
            .filter(|p| p.starts_with("assets/") && p.ends_with(".js"))
            .collect();
        let css_paths: Vec<&String> = paths
            .iter()
            .filter(|p| p.starts_with("assets/") && p.ends_with(".css"))
            .collect();
        assert!(
            !js_paths.is_empty(),
            "embedded WebAssets must contain a built JS bundle; got {paths:?}"
        );
        assert!(
            !css_paths.is_empty(),
            "embedded WebAssets must contain a built CSS bundle; got {paths:?}"
        );

        let html_asset = WebAssets::get("index.html");
        assert!(html_asset.is_some());
        if let Some(asset) = html_asset {
            let html = String::from_utf8_lossy(&asset.data);
            assert!(html.contains("Anvil State"));
            assert!(html.contains("<div id=\"root\"></div>"));
            assert!(
                !html.contains("http://") && !html.contains("https://"),
                "embedded index.html must contain zero external CDN URLs: {html}"
            );
            assert!(
                !html.to_ascii_lowercase().contains("<style"),
                "embedded index.html must contain zero inline <style> tags"
            );
            for js in &js_paths {
                let needle = format!("src=\"/{js}\"");
                assert!(
                    html.contains(&needle),
                    "index.html must reference built JS bundle {needle}"
                );
            }
            for css in &css_paths {
                let needle = format!("href=\"/{css}\"");
                assert!(
                    html.contains(&needle),
                    "index.html must reference built CSS bundle {needle}"
                );
            }
            // Every <script> element must load an external local /assets/* module (no inline script bodies).
            let mut rest = html.as_ref();
            while let Some(idx) = rest.find("<script") {
                let after = &rest[idx..];
                let end_tag = after.find("</script>");
                assert!(end_tag.is_some(), "unclosed <script> tag in index.html");
                if let Some(end) = end_tag {
                    let snippet = &after[..end];
                    assert!(
                        snippet.contains("src=\"/assets/"),
                        "inline script forbidden under self-only CSP: {snippet}"
                    );
                    if let Some(open_end) = snippet.find('>') {
                        let inner = snippet[open_end + 1..].trim();
                        assert!(
                            inner.is_empty(),
                            "inline script body forbidden under self-only CSP: {inner:?}"
                        );
                    }
                    rest = &after[end + "</script>".len()..];
                }
            }
        }

        for css in &css_paths {
            if let Some(asset) = WebAssets::get(css) {
                let text = String::from_utf8_lossy(&asset.data);
                assert!(
                    !text.contains("http://") && !text.contains("https://"),
                    "embedded CSS {css} must contain zero external CDN URLs"
                );
                assert!(
                    !text.contains("@import"),
                    "embedded CSS {css} must not use external @import rules"
                );
            }
        }

        // Strict self-only CSP contract: no unsafe-inline / unsafe-eval / wildcards.
        assert!(WEB_UI_CSP_HEADER.contains("default-src 'self'"));
        assert!(WEB_UI_CSP_HEADER.contains("script-src 'self'"));
        assert!(WEB_UI_CSP_HEADER.contains("style-src 'self'"));
        assert!(WEB_UI_CSP_HEADER.contains("connect-src 'self'"));
        assert!(WEB_UI_CSP_HEADER.contains("object-src 'none'"));
        assert!(WEB_UI_CSP_HEADER.contains("frame-ancestors 'none'"));
        assert!(!WEB_UI_CSP_HEADER.contains("unsafe-inline"));
        assert!(!WEB_UI_CSP_HEADER.contains("unsafe-eval"));
    }
}
