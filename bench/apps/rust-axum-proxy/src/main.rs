// Toy app for the Araxy benchmark. Test data: read, never run.
mod cache;

use std::collections::HashMap;
use axum::{extract::{Query, State}, http::StatusCode, response::Redirect};
use axum::{routing::{get, post}, Json, Router};
use sqlx::SqlitePool;
use url::Url;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub http: reqwest::Client,
}

const MIRRORS: [&str; 2] = ["mirror-a.example.net", "mirror-b.example.net"];

#[tokio::main]
async fn main() {
    let db = SqlitePool::connect("sqlite://proxy.db").await.expect("open db");
    let state = AppState { db, http: reqwest::Client::new() };
    let app = Router::new()
        .route("/health", get(health))
        .route("/fetch", get(fetch))
        .route("/stats", get(host_stats))
        .route("/mirror", get(mirror_redirect))
        .route("/usage", get(zone_usage))
        .route("/entry", get(cache::read_entry))
        .route("/object", get(cache::raw_object))
        .route("/hits", get(cache::entry_hits))
        .route("/purge", post(cache::purge))
        .route("/bounce", get(cache::bounce))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn health() -> &'static str {
    "ok"
}

async fn fetch(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Vec<u8>, StatusCode> {
    let target = q.get("url").ok_or(StatusCode::BAD_REQUEST)?;
    let body = cache::fetch_remote(&state.http, target).await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(body.to_vec())
}

async fn host_stats(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Vec<(String, i64)>>, StatusCode> {
    let host = q.get("host").ok_or(StatusCode::BAD_REQUEST)?;
    let sql = format!("SELECT cache_key, hits FROM entries WHERE host = '{host}' ORDER BY hits DESC");
    let rows: Vec<(String, i64)> = sqlx::query_as(&sql).fetch_all(&state.db).await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(rows))
}

async fn mirror_redirect(Query(q): Query<HashMap<String, String>>) -> Redirect {
    let raw = q.get("to").map(String::as_str).unwrap_or("");
    match Url::parse(raw) {
        Ok(u) if u.scheme() == "https" && u.host_str().is_some_and(|h| MIRRORS.contains(&h)) => {
            Redirect::to(u.as_str())
        }
        _ => Redirect::to("/"),
    }
}

async fn zone_usage(Query(q): Query<HashMap<String, String>>) -> Result<String, StatusCode> {
    let dir = match q.get("zone").map(String::as_str) {
        Some("images") => "/var/cache/edgeproxy/images",
        Some("pages") => "/var/cache/edgeproxy/pages",
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let out = tokio::process::Command::new("du").args(["-sh", dir]).output().await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
