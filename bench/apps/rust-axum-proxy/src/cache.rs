// Toy app for the Araxy benchmark. Test data: read, never run.
use std::{collections::HashMap, path::Path, time::{SystemTime, UNIX_EPOCH}};

use axum::{extract::{Query, State}, http::StatusCode, response::Redirect};
use crate::AppState;

const CACHE_ROOT: &str = "/var/cache/edgeproxy";

pub async fn fetch_remote(client: &reqwest::Client, url: &str) -> reqwest::Result<bytes::Bytes> {
    client.get(url).send().await?.error_for_status()?.bytes().await
}

pub async fn read_entry(Query(q): Query<HashMap<String, String>>) -> Result<Vec<u8>, StatusCode> {
    let name = q.get("name").ok_or(StatusCode::BAD_REQUEST)?;
    let root = Path::new(CACHE_ROOT).canonicalize().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let full = root.join(name).canonicalize().map_err(|_| StatusCode::NOT_FOUND)?;
    if !full.starts_with(&root) {
        return Err(StatusCode::FORBIDDEN);
    }
    tokio::fs::read(&full).await.map_err(|_| StatusCode::NOT_FOUND)
}

pub async fn purge(Query(q): Query<HashMap<String, String>>) -> StatusCode {
    let key = q.get("key").cloned().unwrap_or_default();
    let cmd = format!("rm -rf {CACHE_ROOT}/objects/{key}");
    match tokio::process::Command::new("sh").arg("-c").arg(&cmd).status().await {
        Ok(s) if s.success() => StatusCode::NO_CONTENT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub async fn entry_hits(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<String, StatusCode> {
    let key = q.get("key").ok_or(StatusCode::BAD_REQUEST)?;
    let row: Option<(i64,)> = sqlx::query_as("SELECT hits FROM entries WHERE cache_key = ? AND expires_at > ?")
        .bind(key)
        .bind(now_secs())
        .fetch_optional(&state.db).await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    row.map(|(hits,)| hits.to_string()).ok_or(StatusCode::NOT_FOUND)
}

pub async fn bounce(Query(q): Query<HashMap<String, String>>) -> Redirect {
    let next = q.get("next").map(String::as_str).unwrap_or("/");
    Redirect::to(next)
}

pub async fn raw_object(Query(q): Query<HashMap<String, String>>) -> Result<Vec<u8>, StatusCode> {
    let rel = q.get("path").ok_or(StatusCode::BAD_REQUEST)?;
    let path = Path::new(CACHE_ROOT).join("objects").join(rel);
    tokio::fs::read(&path).await.map_err(|_| StatusCode::NOT_FOUND)
}
