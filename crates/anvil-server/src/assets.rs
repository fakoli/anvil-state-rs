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

    if method != Method::GET && method != Method::HEAD {
        let mut resp = ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "Embedded Web UI routes only permit GET and HEAD.",
        )
        .into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return resp;
    }

    if let Err(err) = validate_asset_uri_path(raw_path) {
        return err.into_response();
    }

    let trimmed = raw_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return serve_asset_response(&method, &headers, "index.html", true);
    }

    if WebAssets::get(trimmed).is_some() {
        let is_html = trimmed.ends_with(".html");
        return serve_asset_response(&method, &headers, trimmed, is_html);
    }

    // Missing explicit assets (anything under `assets/` or carrying a file extension) MUST 404.
    let final_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if trimmed.starts_with("assets/") || final_segment.contains('.') {
        return ApiError::not_found("asset_not_found", "Static asset was not found.")
            .into_response();
    }

    // Clean SPA client route (for example `/board`, `/repos/<id>`, `/inbox`).
    serve_asset_response(&method, &headers, "index.html", true)
}

fn validate_asset_uri_path(raw_path: &str) -> Result<(), ApiError> {
    if raw_path.len() > MAX_ASSET_PATH_BYTES {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Request path exceeds maximum length.",
        ));
    }
    if raw_path.chars().any(|c| c.is_control()) {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Request path cannot contain control characters.",
        ));
    }
    if raw_path.contains('\\') || raw_path.contains("//") {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Path contains disallowed separators.",
        ));
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Encoded path traversal tokens are forbidden.",
        ));
    }
    for segment in raw_path.split('/') {
        if segment == ".." || segment == "." {
            return Err(ApiError::bad_request(
                "invalid_path",
                "Path traversal segments are forbidden.",
            ));
        }
    }
    Ok(())
}

fn serve_asset_response(
    method: &Method,
    req_headers: &HeaderMap,
    asset_path: &str,
    is_html: bool,
) -> Response {
    let Some(asset) = WebAssets::get(asset_path) else {
        return ApiError::not_found("asset_not_found", "Embedded Web UI asset is unavailable.")
            .into_response();
    };

    let etag_val = format!("\"{}\"", hex::encode(asset.metadata.sha256_hash()));
    let not_modified = req_headers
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

    let body = if not_modified || *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(asset.data.into_owned())
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(mime_type_for_path(asset_path)),
    );
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        headers.insert(header::ETAG, hv);
    }
    apply_web_ui_security_headers(headers, is_html);
    resp
}

/// Apply strict Web UI defensive headers (self-only CSP, frame denial, referrer isolation).
pub fn apply_web_ui_security_headers(headers: &mut HeaderMap, is_html: bool) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if is_html {
            "no-store"
        } else {
            "public, max-age=300"
        }),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(WEB_UI_CSP_HEADER),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
}

#[must_use]
fn mime_type_for_path(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        "map" => "application/json; charset=utf-8",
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
