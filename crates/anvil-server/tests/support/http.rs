//! Shared Axum requests for the loopback API tests. Callers can amend any
//! header before sending for the authorization and malformed request cases.

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::response::Response;
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use tower::ServiceExt;

const LOOPBACK_HOST: &str = "127.0.0.1:8780";

pub fn get_req(uri: &str) -> Request<Body> {
    get_req_at(LOOPBACK_HOST, uri)
}

pub fn get_req_at(host: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, host)
        .body(Body::empty())
        .expect("build get")
}

pub fn post_json_req(uri: &str, csrf: &str, body: &impl serde::Serialize) -> Request<Body> {
    post_json_req_at(LOOPBACK_HOST, uri, csrf, body)
}

pub fn post_json_req_at(
    host: &str,
    uri: &str,
    csrf: &str,
    body: &impl serde::Serialize,
) -> Request<Body> {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, host)
        .header(header::ORIGIN, format!("http://{host}"))
        .header("X-Anvil-CSRF", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .expect("build post")
}

pub async fn read_json<T: DeserializeOwned>(resp: Response) -> (StatusCode, T) {
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let parsed = serde_json::from_slice::<T>(&bytes).unwrap_or_else(|err| {
        panic!(
            "failed to deserialize status={status} body={}: {err}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

pub async fn send(router: &Router, request: Request<Body>) -> Response {
    router
        .clone()
        .oneshot(request)
        .await
        .expect("infallible router")
}

pub async fn expect_json<T: DeserializeOwned>(
    router: &Router,
    request: Request<Body>,
    expected: StatusCode,
) -> T {
    let uri = request.uri().clone();
    let response = send(router, request).await;
    assert_eq!(
        response.status(),
        expected,
        "unexpected HTTP status for {}",
        uri.path()
    );
    read_json(response).await.1
}

pub async fn get_json<T: DeserializeOwned>(router: &Router, uri: &str) -> T {
    expect_json(router, get_req(uri), StatusCode::OK).await
}

pub async fn post_json<T: DeserializeOwned>(
    router: &Router,
    uri: &str,
    csrf: &str,
    body: &impl serde::Serialize,
) -> T {
    expect_json(router, post_json_req(uri, csrf, body), StatusCode::OK).await
}
