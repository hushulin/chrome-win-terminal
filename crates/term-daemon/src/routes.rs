use crate::auth::AuthConfig;
use crate::executions::{ExecutionRegistry, SubmitReq};
use crate::pty_session::SessionManager;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{Sink, SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use term_core::{ClientMessage, ServerMessage, ShellKind};

#[derive(Clone)]
pub struct AppState {
    pub auth: AuthConfig,
    pub sessions: SessionManager,
    pub web_dir: PathBuf,
    pub executions: ExecutionRegistry,
}

#[derive(Deserialize, Default)]
pub struct ListSessionsQuery {
    owner: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateSessionReq {
    #[serde(default)]
    pub shell: ShellKind,
    pub title: Option<String>,
    pub cwd: Option<String>,
    pub owner: Option<String>,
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
        .route("/api/sessions/:id/history", get(get_session_history))
        .route("/api/sessions/:id/run", post(run_command))
        .route("/api/sessions/:id/interrupt", post(interrupt_session))
        .route("/api/sessions/:id/resize", post(resize_session))
        .route("/api/sessions/:id/lock", post(lock_session))
        .route("/api/execution-bindings", post(bind_execution))
        .route("/api/executions", post(submit_execution))
        .route("/api/executions/:id", get(get_execution))
        .route("/api/executions/:id/events", get(get_execution_events))
        .route("/api/executions/:id/cancel", post(cancel_execution))
        .route("/ws/sessions/:id", get(ws_session))
        .with_state(state)
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if !state.auth.validate_host(headers) || !state.auth.validate_origin(headers) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: "Only loopback Host/Origin allowed.".to_string(),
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
    serve_static_file(
        &state.web_dir.join("index.html"),
        "text/html; charset=utf-8",
    )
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

async fn serve_vendor(State(state): State<Arc<AppState>>, Path(file): Path<String>) -> Response {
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
    Query(q): Query<ListSessionsQuery>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    Json(state.sessions.list_by_owner(q.owner.as_deref())).into_response()
}

async fn create_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    match state
        .sessions
        .create(req.shell, req.title, req.cwd, req.owner, req.cols, req.rows)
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
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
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

async fn get_session_history(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    match state.sessions.get(&id) {
        Some(sess) => Json(sess.command_history()).into_response(),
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
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
        return resp;
    }
    if state
        .sessions
        .get(&id)
        .map(|s| s.managed_by().is_some())
        .unwrap_or(false)
    {
        return (
            StatusCode::CONFLICT,
            Json(ApiError {
                error: "Session is managed by an executions client.".to_string(),
            }),
        )
            .into_response();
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
    Json(req): Json<RunCommandReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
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
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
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
    if sess.managed_by().is_some() {
        return (
            StatusCode::CONFLICT,
            Json(ApiError {
                error: "Session is managed by an executions client.".to_string(),
            }),
        )
            .into_response();
    }
    let sess_clone = Arc::clone(&sess);
    let res = tokio::task::spawn_blocking(move || sess_clone.interrupt())
        .await
        .map_err(|e| format!("Interrupt task failed: {e}"))
        .and_then(|r| r);
    match res {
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
    Json(req): Json<ResizeReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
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
    let sess_clone = Arc::clone(&sess);
    let cols = req.cols;
    let rows = req.rows;
    let res = tokio::task::spawn_blocking(move || sess_clone.resize(cols, rows))
        .await
        .map_err(|e| format!("Resize task failed: {e}"))
        .and_then(|r| r);
    match res {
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
    Json(req): Json<LockReq>,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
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
    if sess.managed_by().is_some() {
        return (
            StatusCode::CONFLICT,
            Json(ApiError {
                error: "Session is managed by an executions client.".to_string(),
            }),
        )
            .into_response();
    }
    Json(sess.set_agent_lock(req.locked)).into_response()
}

fn execution_client(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    check_auth(state, headers)?;
    if !state.executions.is_enabled() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError {
                error: "executions interface is disabled".to_string(),
            }),
        )
            .into_response());
    }
    state.executions.authenticate(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ApiError {
                error: "valid client credential required".to_string(),
            }),
        )
            .into_response()
    })
}

async fn bind_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<crate::executions::bindings::Request>,
) -> Response {
    let client = match execution_client(&state, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match state.executions.bind(&client, req, &state.sessions) {
        Ok(binding) => Json(binding).into_response(),
        Err((status, error)) => (status, Json(ApiError { error })).into_response(),
    }
}

async fn submit_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    parsed: Result<Json<SubmitReq>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let client = match execution_client(&state, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // Do not echo rejected enum values, patterns or paths in parse errors.
    let Json(req) = match parsed {
        Ok(body) => body,
        Err(e) => {
            return (
                e.status(),
                Json(ApiError {
                    error: "invalid execution payload".into(),
                }),
            )
                .into_response()
        }
    };
    match state.executions.submit(&client, req, &state.sessions) {
        Ok((view, created)) => {
            let status = if created {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            (status, Json(view)).into_response()
        }
        Err((status, error)) => (status, Json(ApiError { error })).into_response(),
    }
}

async fn get_execution(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let client = match execution_client(&state, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match state.executions.get(&client, &id) {
        Some(view) => Json(view).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "execution not found".to_string(),
            }),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
pub struct EventsQuery {
    after: Option<u64>,
    wait_ms: Option<u64>,
}

async fn get_execution_events(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    let client = match execution_client(&state, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match state
        .executions
        .wait_events(
            &client,
            &id,
            q.after.unwrap_or(0),
            std::time::Duration::from_millis(q.wait_ms.unwrap_or(0).min(5000)),
        )
        .await
    {
        Some((events, gap)) => {
            Json(serde_json::json!({ "events": events, "gap": gap })).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "execution not found".to_string(),
            }),
        )
            .into_response(),
    }
}

async fn cancel_execution(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let client = match execution_client(&state, &headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match state.executions.cancel(&client, &id, &state.sessions) {
        Some(view) => Json(view).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "execution not found".to_string(),
            }),
        )
            .into_response(),
    }
}

async fn ws_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(resp) = check_auth(&state, &headers) {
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

async fn forward_broadcast_to_sink<S, E, F>(
    mut rx: tokio::sync::broadcast::Receiver<ServerMessage>,
    mut sink: S,
    mut make_snapshot: F,
) where
    S: Sink<Message, Error = E> + Unpin,
    F: FnMut() -> term_core::SessionSnapshot,
{
    loop {
        match rx.recv().await {
            Ok(msg) => {
                if let Ok(text) = serde_json::to_string(&msg) {
                    if sink.send(Message::Text(text)).await.is_err() {
                        break;
                    }
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(
                    skipped,
                    "WebSocket broadcast lagged; pushing recovery snapshot and resuming"
                );
                let recovery = ServerMessage::Snapshot {
                    snapshot: make_snapshot(),
                };
                if let Ok(text) = serde_json::to_string(&recovery) {
                    if sink.send(Message::Text(text)).await.is_err() {
                        break;
                    }
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn handle_ws(socket: WebSocket, sess: Arc<crate::pty_session::PtySession>) {
    let (mut sender, mut receiver) = socket.split();
    let rx = sess.subscribe();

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

    let sess_for_send = Arc::clone(&sess);
    let send_task = tokio::spawn(async move {
        forward_broadcast_to_sink(rx, sender, move || sess_for_send.snapshot()).await;
    });

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(text) => {
                if let Ok(cmd) = serde_json::from_str::<ClientMessage>(&text) {
                    match cmd {
                        ClientMessage::Input { data } => {
                            let sess_clone = Arc::clone(&sess);
                            let _ =
                                tokio::task::spawn_blocking(move || sess_clone.write_raw(&data))
                                    .await;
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
                            let sess_clone = Arc::clone(&sess);
                            let _ =
                                tokio::task::spawn_blocking(move || sess_clone.interrupt()).await;
                        }
                        ClientMessage::Resize { cols, rows } => {
                            let sess_clone = Arc::clone(&sess);
                            let _ =
                                tokio::task::spawn_blocking(move || sess_clone.resize(cols, rows))
                                    .await;
                        }
                        ClientMessage::RequestSnapshot => {
                            sess.push_snapshot();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use term_core::{CommandState, SessionSnapshot};

    struct VecSink {
        messages: Vec<ServerMessage>,
    }

    impl Sink<Message> for VecSink {
        type Error = ();

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            if let Message::Text(text) = item {
                let parsed: ServerMessage =
                    serde_json::from_str(&text).expect("valid ServerMessage JSON");
                self.messages.push(parsed);
            }
            Ok(())
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
    }

    fn dummy_snapshot(
        state: CommandState,
        exit_code: Option<i32>,
        version: u64,
        text: &str,
    ) -> SessionSnapshot {
        SessionSnapshot {
            id: "sess-1".to_string(),
            owner: term_core::DEFAULT_OWNER.to_string(),
            title: "Test".to_string(),
            shell: ShellKind::GitBash,
            state,
            cwd: ".".to_string(),
            last_command: Some("find ~".to_string()),
            last_exit_code: exit_code,
            running_secs: None,
            cols: 80,
            rows: 24,
            agent_input_locked: false,
            version,
            screen_text: text.to_string(),
            recent_output: text.to_string(),
            recent_output_truncated: false,
            recent_output_total_bytes: text.len() as u64,
            recent_output_shown_bytes: text.len() as u64,
            command_history: Vec::new(),
        }
    }

    #[tokio::test]
    async fn ws_forward_recovers_from_broadcast_lagged_and_delivers_command_finished() {
        let (tx, rx) = tokio::sync::broadcast::channel::<ServerMessage>(4);

        // Overflow the 4-slot broadcast channel before the receiver starts draining.
        for i in 0..12 {
            let _ = tx.send(ServerMessage::Output {
                data: format!("chunk-{i}\n"),
            });
        }
        // Final completion snapshot (CommandFinished with exit code 0).
        let _ = tx.send(ServerMessage::Snapshot {
            snapshot: dummy_snapshot(CommandState::Idle, Some(0), 15, "done"),
        });
        drop(tx);

        let mut sink = VecSink {
            messages: Vec::new(),
        };
        let recovery_calls = Arc::new(AtomicUsize::new(0));
        let recovery_calls_clone = Arc::clone(&recovery_calls);

        forward_broadcast_to_sink(rx, &mut sink, move || {
            recovery_calls_clone.fetch_add(1, Ordering::SeqCst);
            dummy_snapshot(CommandState::Running, None, 14, "recovery-snap")
        })
        .await;

        assert_eq!(
            recovery_calls.load(Ordering::SeqCst),
            1,
            "Lagged error should trigger exactly one recovery snapshot"
        );
        assert!(
            matches!(
                sink.messages.first(),
                Some(ServerMessage::Snapshot { snapshot })
                    if snapshot.screen_text == "recovery-snap" && snapshot.version == 14
            ),
            "first forwarded message after lag must be the full recovery snapshot"
        );
        assert!(
            sink.messages.iter().any(|m| matches!(
                m,
                ServerMessage::Snapshot { snapshot }
                    if snapshot.state == CommandState::Idle
                        && snapshot.last_exit_code == Some(0)
                        && snapshot.version == 15
            )),
            "CommandFinished snapshot must still be delivered after Lagged recovery"
        );
    }

    fn build_test_state() -> (Arc<AppState>, PathBuf, crate::approval::AuditLogger) {
        let tmp_dir =
            std::env::temp_dir().join(format!("cwt-routes-test-{}", uuid::Uuid::new_v4().simple()));
        let audit = crate::approval::AuditLogger::new(tmp_dir.clone(), true);
        let sessions = SessionManager::new(tmp_dir.clone(), tmp_dir.clone(), audit.clone());
        let executions = ExecutionRegistry::disabled(audit.clone());
        let state = Arc::new(AppState {
            auth: AuthConfig,
            sessions,
            web_dir: tmp_dir.clone(),
            executions,
        });
        (state, tmp_dir, audit)
    }

    #[tokio::test]
    async fn binding_route_is_disabled_by_default() {
        let (state, tmp, _) = build_test_state();
        let request = crate::executions::bindings::Request::Create {
            startup_key: "fixture".into(),
        };
        let response = bind_execution(State(state.clone()), HeaderMap::new(), Json(request)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(state.sessions.list().is_empty());
        let _ = std::fs::remove_dir_all(tmp);
    }

    #[tokio::test]
    async fn api_list_sessions_filters_by_owner_or_returns_all_when_omitted() {
        let (state, tmp_dir, audit) = build_test_state();
        let (s1, _, _) = crate::pty_session::tests::build_mock_session_with_owner(
            "s-def",
            None,
            ShellKind::GitBash,
            audit.clone(),
        );
        let (s2, _, _) = crate::pty_session::tests::build_mock_session_with_owner(
            "s-cg",
            Some("codegraph"),
            ShellKind::Pwsh,
            audit,
        );
        state.sessions.insert_for_test("s-def".to_string(), s1);
        state.sessions.insert_for_test("s-cg".to_string(), s2);

        // No owner query => returns all sessions.
        let resp_all = list_sessions(
            State(Arc::clone(&state)),
            HeaderMap::new(),
            Query(ListSessionsQuery { owner: None }),
        )
        .await;
        assert_eq!(resp_all.status(), StatusCode::OK);
        let body_all = axum::body::to_bytes(resp_all.into_body(), usize::MAX)
            .await
            .unwrap();
        let all: Vec<SessionSnapshot> = serde_json::from_slice(&body_all).unwrap();
        assert_eq!(all.len(), 2);

        // ?owner=codegraph => returns only codegraph session with owner exposed.
        let resp_cg = list_sessions(
            State(Arc::clone(&state)),
            HeaderMap::new(),
            Query(ListSessionsQuery {
                owner: Some("codegraph".to_string()),
            }),
        )
        .await;
        assert_eq!(resp_cg.status(), StatusCode::OK);
        let body_cg = axum::body::to_bytes(resp_cg.into_body(), usize::MAX)
            .await
            .unwrap();
        let cg: Vec<SessionSnapshot> = serde_json::from_slice(&body_cg).unwrap();
        assert_eq!(cg.len(), 1);
        assert_eq!(cg[0].id, "s-cg");
        assert_eq!(cg[0].owner, "codegraph");
        assert_eq!(cg[0].title, "[codegraph] PowerShell 7 (s-cg)");

        // ?owner=default => returns only default session.
        let resp_def = list_sessions(
            State(Arc::clone(&state)),
            HeaderMap::new(),
            Query(ListSessionsQuery {
                owner: Some("default".to_string()),
            }),
        )
        .await;
        assert_eq!(resp_def.status(), StatusCode::OK);
        let body_def = axum::body::to_bytes(resp_def.into_body(), usize::MAX)
            .await
            .unwrap();
        let def: Vec<SessionSnapshot> = serde_json::from_slice(&body_def).unwrap();
        assert_eq!(def.len(), 1);
        assert_eq!(def[0].id, "s-def");
        assert_eq!(def[0].owner, "default");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn api_get_session_history_returns_entries_and_404_for_missing_session() {
        let (state, tmp_dir, audit) = build_test_state();
        let (sess, _, _) = crate::pty_session::tests::build_mock_session_with_owner(
            "s-hist",
            Some("codegraph"),
            ShellKind::Pwsh,
            audit,
        );
        state
            .sessions
            .insert_for_test("s-hist".to_string(), Arc::clone(&sess));

        sess.run_command("echo hello".to_string(), "chrome_agent_ui".to_string())
            .await
            .unwrap();
        let _ = sess
            .run_command(
                "cat ~/.ssh/id_rsa".to_string(),
                "chrome_agent_ui".to_string(),
            )
            .await;

        let resp = get_session_history(
            State(Arc::clone(&state)),
            Path("s-hist".to_string()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let entries: Vec<term_core::CommandHistoryEntry> = serde_json::from_slice(&body).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].command, "echo hello");
        assert_eq!(entries[0].status, term_core::CommandRunStatus::Running);
        assert_eq!(entries[1].command, "cat ~/.ssh/id_rsa");
        assert_eq!(entries[1].status, term_core::CommandRunStatus::Blocked);

        let resp_missing = get_session_history(
            State(state),
            Path("does-not-exist".to_string()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(resp_missing.status(), StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    #[tokio::test]
    async fn api_lock_session_conflicts_while_managed_and_works_when_unmanaged() {
        let (state, tmp_dir, audit) = build_test_state();
        let (sess, _, _) = crate::pty_session::tests::build_mock_session_with_owner(
            "s-lock",
            None,
            ShellKind::Pwsh,
            audit,
        );
        state
            .sessions
            .insert_for_test("s-lock".to_string(), Arc::clone(&sess));
        // Unmanaged: controller freeze/release via the real route.
        let resp = lock_session(
            State(Arc::clone(&state)),
            Path("s-lock".to_string()),
            HeaderMap::new(),
            Json(LockReq { locked: true }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = lock_session(
            State(Arc::clone(&state)),
            Path("s-lock".to_string()),
            HeaderMap::new(),
            Json(LockReq { locked: false }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        // Managed: freeze/release stays closed (409) by design; it is
        // an activation gate, not an unauthorized control path.
        sess.try_bind_managed("pb", "exec-1").unwrap();
        let resp = lock_session(
            State(state),
            Path("s-lock".to_string()),
            HeaderMap::new(),
            Json(LockReq { locked: true }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
