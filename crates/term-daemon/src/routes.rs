use crate::auth::AuthConfig;
use crate::pty_session::SessionManager;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use term_core::{ClientMessage, ServerMessage, ShellKind};

#[derive(Clone)]
pub struct AppState {
    pub auth: AuthConfig,
    pub sessions: SessionManager,
    pub web_dir: PathBuf,
}

#[derive(Deserialize, Default)]
pub struct TokenQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateSessionReq {
    #[serde(default)]
    pub shell: ShellKind,
    pub title: Option<String>,
    pub cwd: Option<String>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}

fn default_cols() -> u16 {
    120
}
fn default_rows() -> u16 {
    32
}

#[derive(Deserialize)]
pub struct RunCommandReq {
    pub command: String,
    #[serde(default = "default_source")]
    pub source: String,
}

fn default_source() -> String {
    "web_agent".to_string()
}

#[derive(Deserialize)]
pub struct ResizeReq {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Deserialize)]
pub struct LockReq {
    pub locked: bool,
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/vendor/:file", get(serve_vendor))
        .route("/api/health", get(health))
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route("/api/sessions/:id", get(get_session).delete(delete_session))
        .route("/api/sessions/:id/run", post(run_command))
        .route("/api/sessions/:id/interrupt", post(interrupt_session))
        .route("/api/sessions/:id/resize", post(resize_session))
        .route("/api/sessions/:id/lock", post(lock_session))
        .route("/ws/sessions/:id", get(ws_session))
        .with_state(state)
}

fn check_auth(state: &AppState, headers: &HeaderMap, q: Option<&str>) -> Result<(), Response> {
    if !state.auth.validate_origin(headers) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: "Origin not allowed.".to_string(),
            }),
        )
            .into_response());
    }
    if !state.auth.validate_token(headers, q) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ApiError {
                error: "Missing or invalid auth token.".to_string(),
            }),
        )
            .into_response());
    }
    Ok(())
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "chrome-win-terminal",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn serve_index(State(state): State<Arc<AppState>>) -> Response {
    serve_static_file(&state.web_dir.join("index.html"), "text/html; charset=utf-8")
}

async fn serve_css(State(state): State<Arc<AppState>>) -> Response {
    serve_static_file(&state.web_dir.join("styles.css"), "text/css; charset=utf-8")
}

async fn serve_js(State(state): State<Arc<AppState>>) -> Response {
    serve_static_file(
        &state.web_dir.join("app.js"),
        "application/javascript; charset=utf-8",
    )
}

async fn serve_vendor(
    State(state): State<Arc<AppState>>,
    Path(file): Path<String>,
) -> Response {
    if file.contains("..") || file.contains('/') || file.contains('\\') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let content_type = if file.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if file.ends_with(".wasm") {
        "application/wasm"
    } else {
        "application/javascript; charset=utf-8"
    };
    serve_static_file(&state.web_dir.join("vendor").join(file), content_type)
}

fn serve_static_file(path: &PathBuf, content_type: &'static str) -> Response {
    match std::fs::read(path) {
        Ok(bytes) => ([(header::CONTENT_TYPE, content_type)], bytes).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

async fn list_sessions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    Json(state.sessions.list()).into_response()
}

async fn create_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(req): Json<CreateSessionReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    match state
        .sessions
        .create(req.shell, req.title, req.cwd, req.cols, req.rows)
    {
        Ok(sess) => (StatusCode::CREATED, Json(sess.snapshot())).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiError { error: e }),
        )
            .into_response(),
    }
}

async fn get_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    match state.sessions.get(&id) {
        Some(sess) => Json(sess.snapshot()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response(),
    }
}

async fn delete_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    if state.sessions.remove(&id) {
        Json(serde_json::json!({ "deleted": true })).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response()
    }
}

async fn run_command(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(req): Json<RunCommandReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    let Some(sess) = state.sessions.get(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response();
    };
    match sess.run_command(req.command, req.source).await {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, Json(ApiError { error: e })).into_response(),
    }
}

async fn interrupt_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    let Some(sess) = state.sessions.get(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response();
    };
    match sess.interrupt() {
        Ok(()) => Json(sess.snapshot()).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiError { error: e }),
        )
            .into_response(),
    }
}

async fn resize_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(req): Json<ResizeReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    let Some(sess) = state.sessions.get(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response();
    };
    match sess.resize(req.cols, req.rows) {
        Ok(()) => Json(sess.snapshot()).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiError { error: e }),
        )
            .into_response(),
    }
}

async fn lock_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    Json(req): Json<LockReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    let Some(sess) = state.sessions.get(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response();
    };
    Json(sess.set_agent_lock(req.locked)).into_response()
}

async fn ws_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers, q.token.as_deref()) {
        return resp;
    }
    let Some(sess) = state.sessions.get(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "Session not found.".to_string(),
            }),
        )
            .into_response();
    };
    ws.on_upgrade(move |socket| handle_ws(socket, sess))
}

async fn handle_ws(socket: WebSocket, sess: Arc<crate::pty_session::PtySession>) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = sess.subscribe();

    // Send initial replay + snapshot immediately on connect/reconnect.
    let replay = sess.replay_bytes();
    if !replay.is_empty() {
        let msg = ServerMessage::Output { data: replay };
        if let Ok(text) = serde_json::to_string(&msg) {
            let _ = sender.send(Message::Text(text)).await;
        }
    }
    let initial_snap = ServerMessage::Snapshot {
        snapshot: sess.snapshot(),
    };
    if let Ok(text) = serde_json::to_string(&initial_snap) {
        let _ = sender.send(Message::Text(text)).await;
    }

    let send_task = tokio::spawn(async move {
        while let Ok(msg) = rx.recv().await {
            if let Ok(text) = serde_json::to_string(&msg) {
                if sender.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(text) => {
                if let Ok(cmd) = serde_json::from_str::<ClientMessage>(&text) {
                    match cmd {
                        ClientMessage::Input { data } => {
                            let _ = sess.write_raw(&data);
                        }
                        ClientMessage::RunCommand { command, source } => {
                            let sess_clone = Arc::clone(&sess);
                            let src = if source.is_empty() {
                                "ws_agent".to_string()
                            } else {
                                source
                            };
                            tokio::spawn(async move {
                                let _ = sess_clone.run_command(command, src).await;
                            });
                        }
                        ClientMessage::Interrupt => {
                            let _ = sess.interrupt();
                        }
                        ClientMessage::Resize { cols, rows } => {
                            let _ = sess.resize(cols, rows);
                        }
                        ClientMessage::RequestSnapshot => {
                            let snap = sess.snapshot();
                            // Snapshot refresh is broadcast via resize/poll or REST;
                            // push directly through a no-op lock state or ignore.
                            let _ = snap;
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    send_task.abort();
}
