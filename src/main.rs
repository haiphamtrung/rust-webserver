use axum::body::Body;
use axum::{
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Counter toàn cục cho jti refresh token
static JTI_COUNTER: AtomicU64 = AtomicU64::new(0);
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Trạng thái toàn cục của server
#[derive(Clone)]
struct AppState {
    start_time: Instant,
    request_count: Arc<AtomicUsize>,
    jwt_secret: String,
    access_ttl_secs: u64,
    refresh_ttl_secs: u64,
    /// jti của các refresh token đã dùng (rotation: dùng 1 lần). Production phải dùng store bền.
    used_refresh_jti: Arc<Mutex<HashSet<String>>>,
    /// jti của các refresh token đã bị thu hồi bởi logout (SPEC §2.8)
    revoked_refresh_jti: Arc<Mutex<HashSet<String>>>,
    /// Lock chung cho thao tác check-and-insert jti giữa refresh & logout,
    /// tránh race: 1 token được cả refresh VÀ logout cùng thành công (SPEC §2.7)
    jti_lock: Arc<Mutex<()>>,
}

impl AppState {
    fn new() -> Self {
        Self::with_secret_and_refresh(
            resolve_jwt_secret(),
            std::env::var("TOKEN_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3600),
            std::env::var("REFRESH_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(604800),
        )
    }

    /// Alias tiện cho test: chỉ đặt TTL access, refresh mặc định 7 ngày.
    #[cfg(test)]
    fn with_secret(jwt_secret: String, access_ttl_secs: u64) -> Self {
        Self::with_secret_and_refresh(jwt_secret, access_ttl_secs, 604800)
    }

    fn with_secret_and_refresh(jwt_secret: String, access_ttl: u64, refresh_ttl: u64) -> Self {
        Self {
            start_time: Instant::now(),
            request_count: Arc::new(AtomicUsize::new(0)),
            jwt_secret,
            access_ttl_secs: access_ttl,
            refresh_ttl_secs: refresh_ttl,
            used_refresh_jti: Arc::new(Mutex::new(HashSet::new())),
            revoked_refresh_jti: Arc::new(Mutex::new(HashSet::new())),
            jti_lock: Arc::new(Mutex::new(())),
        }
    }
}

/// JWT secret từ env; nếu không có (hoặc < 16 ký tự) thì dùng dev secret + cảnh báo.
fn resolve_jwt_secret() -> String {
    match std::env::var("JWT_SECRET") {
        Ok(s) if s.len() >= 16 => s,
        _ => {
            eprintln!("⚠️  JWT_SECRET chưa đặt (hoặc < 16 ký tự) — dùng secret dev, KHÔNG dùng cho production!");
            "dev-secret-change-me-please".to_string()
        }
    }
}

// ---------------------------------------------------------------------------
// JWT
// ---------------------------------------------------------------------------

/// Claims bên trong JWT
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Claims {
    sub: String,         // username
    role: String,        // vai trò (vd: "user", "admin")
    exp: usize,          // hết hạn (unix timestamp)
    typ: Option<String>, // "access" | "refresh"
    jti: Option<String>, // id duy nhất (refresh token dùng để chống dùng lại)
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct TokenPairResponse {
    access_token: String,
    refresh_token: String,
    token_type: &'static str,
    access_expires_in: u64,
    refresh_expires_in: u64,
}

fn encode_token(secret: &str, claims: &Claims) -> Result<String, jsonwebtoken::errors::Error> {
    encode(
        &Header::default(),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
}

/// Phát hành cặp access + refresh token cho một username (SPEC §1, §3).
fn issue_token_pair(
    state: &AppState,
    username: &str,
) -> Result<TokenPairResponse, jsonwebtoken::errors::Error> {
    let now = now_unix();
    let access = encode_token(
        &state.jwt_secret,
        &Claims {
            sub: username.to_string(),
            role: "user".to_string(),
            exp: (now + state.access_ttl_secs) as usize,
            typ: Some("access".to_string()),
            jti: None,
        },
    )?;
    let refresh = encode_token(
        &state.jwt_secret,
        &Claims {
            sub: username.to_string(),
            role: "user".to_string(),
            exp: (now + state.refresh_ttl_secs) as usize,
            typ: Some("refresh".to_string()),
            // jti phải duy nhất tuyệt đối: thêm nanos + counter chống trùng
            // khi hai token được phát hành trong cùng một giây
            jti: Some(format!(
                "{}-{}-{}",
                username,
                now,
                JTI_COUNTER.fetch_add(1, Ordering::Relaxed)
            )),
        },
    )?;
    Ok(TokenPairResponse {
        access_token: access,
        refresh_token: refresh,
        token_type: "Bearer",
        access_expires_in: state.access_ttl_secs,
        refresh_expires_in: state.refresh_ttl_secs,
    })
}

/// Giải mã token với leeway = 0 (SPEC §3).
fn decode_token(secret: &str, token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::default();
    validation.leeway = 0;
    decode(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map(|d| d.claims)
}

/// POST /api/login — đăng nhập nhận user/password demo, trả cặp JWT
/// (Demo: hardcoded user. Thực tế nên kiểm tra qua DB.)
async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<TokenPairResponse>, (StatusCode, Json<serde_json::Value>)> {
    // User demo — đọc từ env hoặc dùng mặc định
    let demo_user = std::env::var("DEMO_USER").unwrap_or_else(|_| "admin".to_string());
    let demo_pass = std::env::var("DEMO_PASS").unwrap_or_else(|_| "secret123".to_string());

    if payload.username != demo_user || payload.password != demo_pass {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "sai tên đăng nhập hoặc mật khẩu" })),
        ));
    }

    issue_token_pair(&state, &payload.username)
        .map(Json)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
        })
}

#[derive(Deserialize)]
struct RefreshRequest {
    refresh_token: String,
}

/// POST /api/auth/logout — thu hồi refresh token (SPEC §2.8).
/// Nhận cùng body với refresh: {"refresh_token": "..."}.
/// Access token không thu hồi ngay (stateless) — SPEC ghi rõ là trade-off.
async fn logout(State(state): State<AppState>, Json(payload): Json<RefreshRequest>) -> Response {
    // 1. Giải mã + kiểm tra hết hạn
    let claims = match decode_token(&state.jwt_secret, &payload.refresh_token) {
        Ok(c) => c,
        Err(_) => return unauthorized("token không hợp lệ hoặc đã hết hạn"),
    };

    // 2. Đúng loại refresh token (access token -> 401 sai loại)
    if claims.typ.as_deref() != Some("refresh") {
        return unauthorized("sai loại token, cần refresh token");
    }

    // 3. Ghi jti vào danh sách thu hồi; logout lại token đã thu hồi -> 401.
    //    Cùng lock chung với refresh để tránh cả hai cùng 200 (SPEC §2.7).
    let jti = match claims.jti {
        Some(j) => j,
        None => return unauthorized("refresh token thiếu jti"),
    };
    let _guard = state.jti_lock.lock().unwrap();
    if state.revoked_refresh_jti.lock().unwrap().contains(&jti) {
        return unauthorized("refresh token đã bị thu hồi");
    }
    // Token đã được dùng để refresh -> không logout được nữa
    if state.used_refresh_jti.lock().unwrap().contains(&jti) {
        return unauthorized("refresh token đã được sử dụng");
    }
    state.revoked_refresh_jti.lock().unwrap().insert(jti);

    Json(serde_json::json!({ "status": "logged_out" })).into_response()
}

/// POST /api/auth/refresh — đổi refresh token lấy cặp token mới (SPEC §2.7, §3).
/// Rotation: refresh token dùng 1 lần; dùng lại -> 401.
async fn refresh(State(state): State<AppState>, Json(payload): Json<RefreshRequest>) -> Response {
    // 1. Giải mã + kiểm tra hết hạn
    let claims = match decode_token(&state.jwt_secret, &payload.refresh_token) {
        Ok(c) => c,
        Err(_) => {
            return unauthorized("token không hợp lệ hoặc đã hết hạn");
        }
    };

    // 2. Đúng loại refresh token
    if claims.typ.as_deref() != Some("refresh") {
        return unauthorized("sai loại token, cần refresh token");
    }

    // 3. Kiểm tra revoke (SPEC §2.8) rồi rotation — check-and-insert trong cùng
    //    một lock chung để an toàn concurrency (SPEC §2.7): đúng 1 request thắng.
    let jti = match claims.jti {
        Some(j) => j,
        None => return unauthorized("refresh token thiếu jti"),
    };
    let _guard = state.jti_lock.lock().unwrap();
    if state.revoked_refresh_jti.lock().unwrap().contains(&jti) {
        return unauthorized("refresh token đã bị thu hồi");
    }
    if !state.used_refresh_jti.lock().unwrap().insert(jti.clone()) {
        return unauthorized("refresh token đã được sử dụng");
    }
    drop(_guard);

    // 4. Phát cặp token mới (SPEC §2.8)
    match issue_token_pair(&state, &claims.sub) {
        Ok(pair) => Json(pair).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Middleware xác thực JWT cho nhóm route /api.
/// Yêu cầu header: `Authorization: Bearer <token>`. /api/login không cần auth
/// (route đó đã được tách riêng trong `public_routes`).
async fn require_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request<Body>,
    next: Next,
) -> Response {
    // Lấy token từ header Authorization
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string());

    let Some(token) = token else {
        return unauthorized("thiếu header Authorization: Bearer <token>");
    };

    // Giải mã & xác thực chữ ký + hết hạn
    match decode_token(&state.jwt_secret, &token) {
        Ok(claims) => {
            // Chỉ access token mới được gọi protected route (SPEC §2.6)
            if claims.typ.as_deref() != Some("access") {
                return unauthorized("sai loại token, cần access token");
            }
            // Attach claims vào request để handler sau này dùng được
            let mut req = request;
            req.extensions_mut().insert(claims);
            next.run(req).await
        }
        Err(_) => unauthorized("token không hợp lệ hoặc đã hết hạn"),
    }
}

fn unauthorized(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// GET /health — health check kèm uptime & số request (không cần auth)
async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        uptime_secs: state.start_time.elapsed().as_secs(),
        request_count: (*state.request_count).load(Ordering::Relaxed),
    })
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    uptime_secs: u64,
    request_count: usize,
}

#[derive(Serialize)]
struct MessageResponse {
    message: String,
}

/// GET /api/hello — trả lời chào kèm username từ JWT
async fn api_hello(claims: axum::Extension<Claims>) -> Json<MessageResponse> {
    Json(MessageResponse {
        message: format!("Xin chào {} từ Rust webserver!", claims.sub),
    })
}

#[derive(Deserialize)]
struct EchoRequest {
    message: String,
}

#[derive(Serialize)]
struct EchoResponse {
    echo: String,
    received_at_unix: u64,
}

/// POST /api/echo — nhận JSON và trả lại
async fn api_echo(Json(payload): Json<EchoRequest>) -> Json<EchoResponse> {
    Json(EchoResponse {
        echo: payload.message,
        received_at_unix: now_unix(),
    })
}

/// Route /api/* không khớp endpoint nào -> 404 JSON (không rơi về trang HTML).
/// Lưu ý: uri.path() bên trong nest() đã bị strip prefix "/api", nên tự thêm lại.
async fn api_not_found(uri: axum::http::Uri) -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": format!("không tìm thấy endpoint /api{}", uri.path())
        })),
    )
}

/// Middleware đếm số request
async fn count_requests(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    state.request_count.fetch_add(1, Ordering::Relaxed);
    next.run(request).await
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Dựng router từ state — dùng chung cho `main` lẫn integration tests.
fn build_app(state: AppState) -> Router {
    // Static files: phục vụ thư mục ./public (fallback về index.html)
    let static_files = ServeDir::new("public").fallback(ServeFile::new("public/index.html"));

    // Nhóm route công khai: login + refresh + logout không cần access token
    let public_routes = Router::new()
        .route("/login", post(login))
        .route("/auth/refresh", post(refresh))
        .route("/auth/logout", post(logout));

    // Nhóm route cần JWT
    let protected_routes = Router::new()
        .route("/hello", get(api_hello))
        .route("/echo", post(api_echo))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    Router::new()
        .nest(
            "/api",
            // fallback bên trong nest: /api/* lạ -> 404 JSON
            public_routes
                .merge(protected_routes)
                .fallback(api_not_found),
        )
        .route("/health", get(health))
        // Route tĩnh (catch-all)
        .fallback_service(static_files)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            count_requests,
        ))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);

    let state = AppState::new();
    let app = build_app(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    println!("🦀 Rust webserver đang chạy tại http://localhost:{}", port);
    println!("   - GET  /              -> trang chủ (static)");
    println!("   - GET  /health        -> health check (JSON, không cần auth)");
    println!("   - POST /api/login     -> lấy JWT {{username, password}}");
    println!("   - GET  /api/hello     -> cần Bearer token");
    println!("   - POST /api/echo      -> cần Bearer token");

    axum::serve(listener, app).await.unwrap();
}

// ---------------------------------------------------------------------------
// Integration tests — lưới verify chính (xem SPEC.md §8)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body as AxumBody;
    use tower::ServiceExt; // cho .oneshot()

    const TEST_SECRET: &str = "test-secret-0123456789abcdef";

    fn test_state(ttl: u64) -> AppState {
        AppState::with_secret(TEST_SECRET.to_string(), ttl)
    }

    /// Tạo token tự ký với exp/typ/jti tuỳ ý.
    fn make_token(secret: &str, sub: &str, exp: usize, typ: &str, jti: Option<&str>) -> String {
        encode(
            &Header::default(),
            &Claims {
                sub: sub.to_string(),
                role: "user".to_string(),
                exp,
                typ: Some(typ.to_string()),
                jti: jti.map(|s| s.to_string()),
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn access_token(secret: &str, ttl: u64) -> String {
        make_token(secret, "admin", (now_unix() + ttl) as usize, "access", None)
    }

    fn refresh_token(secret: &str, ttl: u64, jti: &str) -> String {
        make_token(
            secret,
            "admin",
            (now_unix() + ttl) as usize,
            "refresh",
            Some(jti),
        )
    }

    async fn call(
        app: Router,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, serde_json::Value) {
        use http_body_util::BodyExt;
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(*k, *v);
        }
        let body = match body {
            Some(b) => AxumBody::from(b.to_string()),
            None => AxumBody::empty(),
        };
        let req = builder.body(body).unwrap();
        let res = app.oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({}));
        (status, json)
    }

    fn json_headers() -> Vec<(&'static str, &'static str)> {
        vec![("content-type", "application/json")]
    }

    // --- Public routes -----------------------------------------------------

    #[tokio::test]
    async fn health_is_public_and_reports_ok() {
        let app = build_app(test_state(3600));
        let (status, body) = call(app, "GET", "/health", &[], None).await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");
        assert!(body["uptime_secs"].is_number());
        assert!(body["request_count"].is_number());
    }

    #[tokio::test]
    async fn login_wrong_password_returns_401() {
        let app = build_app(test_state(3600));
        let (status, body) = call(
            app,
            "POST",
            "/api/login",
            &json_headers(),
            Some(r#"{"username":"admin","password":"wrong"}"#),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "sai tên đăng nhập hoặc mật khẩu");
    }

    #[tokio::test]
    async fn login_ok_returns_token_pair_and_ttls() {
        // login đọc DEMO_USER/DEMO_PASS từ env — set chắc chắn trong test này
        std::env::set_var("DEMO_USER", "admin");
        std::env::set_var("DEMO_PASS", "secret123");
        let state = AppState::with_secret_and_refresh(TEST_SECRET.to_string(), 7200, 99999);
        let app = build_app(state);
        let (status, body) = call(
            app,
            "POST",
            "/api/login",
            &json_headers(),
            Some(r#"{"username":"admin","password":"secret123"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["access_expires_in"], 7200);
        assert_eq!(body["refresh_expires_in"], 99999);
        assert_eq!(body["access_token"].as_str().unwrap().split('.').count(), 3);
        assert_eq!(
            body["refresh_token"].as_str().unwrap().split('.').count(),
            3
        );
        assert_ne!(body["access_token"], body["refresh_token"]);
    }

    // --- Protected routes: thiếu / sai token -------------------------------

    #[tokio::test]
    async fn protected_without_token_returns_401() {
        let app = build_app(test_state(3600));
        let (status, body) = call(app, "GET", "/api/hello", &[], None).await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "thiếu header Authorization: Bearer <token>");
    }

    #[tokio::test]
    async fn protected_with_garbage_token_returns_401() {
        let app = build_app(test_state(3600));
        let headers = [("authorization", "Bearer fake.token.here")];
        let (status, body) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "token không hợp lệ hoặc đã hết hạn");
    }

    #[tokio::test]
    async fn protected_with_token_signed_by_wrong_secret_returns_401() {
        let token = make_token(
            "another-secret-0123456789abcdef",
            "admin",
            (now_unix() + 3600) as usize,
            "access",
            None,
        );
        let auth = format!("Bearer {token}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, _) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 401);
    }

    #[tokio::test]
    async fn expired_token_returns_401() {
        // exp ở quá khứ — không cần sleep, không phụ thuộc đồng hồ
        let expired = make_token(
            TEST_SECRET,
            "admin",
            (now_unix() - 60) as usize,
            "access",
            None,
        );
        let auth = format!("Bearer {expired}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, body) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "token không hợp lệ hoặc đã hết hạn");
    }

    #[tokio::test]
    async fn refresh_token_rejected_on_protected_route() {
        // SPEC §2.6: refresh token không được dùng làm access token
        let rt = refresh_token(TEST_SECRET, 3600, "jti-rt-1");
        let auth = format!("Bearer {rt}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, body) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "sai loại token, cần access token");
    }

    // --- Protected routes: token hợp lệ ------------------------------------

    #[tokio::test]
    async fn hello_with_valid_token_returns_username_from_claims() {
        let token = access_token(TEST_SECRET, 3600);
        let auth = format!("Bearer {token}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, body) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 200);
        assert_eq!(body["message"], "Xin chào admin từ Rust webserver!");
    }

    #[tokio::test]
    async fn echo_with_valid_token_returns_message_and_timestamp() {
        let token = access_token(TEST_SECRET, 3600);
        let auth = format!("Bearer {token}");
        let app = build_app(test_state(3600));
        let mut headers = json_headers();
        headers.push(("authorization", auth.as_str()));
        let (status, body) = call(
            app,
            "POST",
            "/api/echo",
            &headers,
            Some(r#"{"message":"xin chao"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["echo"], "xin chao");
        assert!(body["received_at_unix"].as_u64().unwrap() > 0);
    }

    // --- Refresh token (SPEC §2.7) ------------------------------------------

    #[tokio::test]
    async fn refresh_with_valid_token_returns_new_pair() {
        let rt = refresh_token(TEST_SECRET, 3600, "jti-ok-1");
        let state = test_state(3600);
        let app = build_app(state.clone());
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let (status, resp) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(status, 200);
        assert!(resp["access_token"].as_str().unwrap().split('.').count() == 3);
        assert!(resp["refresh_token"].as_str().unwrap().split('.').count() == 3);
        // cặp token mới phải khác cặp cũ
        assert_ne!(resp["refresh_token"].as_str().unwrap(), rt.as_str());
    }

    #[tokio::test]
    async fn refresh_token_can_only_be_used_once() {
        // Rotation (SPEC §2.7): dùng refresh token lần 2 -> 401
        let rt = refresh_token(TEST_SECRET, 3600, "jti-once-1");
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let state = test_state(3600);
        let app = build_app(state);

        let (s1, _) = call(
            app.clone(),
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(s1, 200);
        let (s2, body2) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(s2, 401);
        assert_eq!(body2["error"], "refresh token đã được sử dụng");
    }

    #[tokio::test]
    async fn refresh_with_expired_token_returns_401() {
        let expired = make_token(
            TEST_SECRET,
            "admin",
            (now_unix() - 60) as usize,
            "refresh",
            Some("jti-exp-1"),
        );
        let body = format!(r#"{{"refresh_token":"{expired}"}}"#);
        let app = build_app(test_state(3600));
        let (status, resp) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(resp["error"], "token không hợp lệ hoặc đã hết hạn");
    }

    #[tokio::test]
    async fn refresh_with_access_token_returns_401_wrong_type() {
        // SPEC §2.6: access token không được dùng ở endpoint refresh
        let at = access_token(TEST_SECRET, 3600);
        let body = format!(r#"{{"refresh_token":"{at}"}}"#);
        let app = build_app(test_state(3600));
        let (status, resp) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(resp["error"], "sai loại token, cần refresh token");
    }

    #[tokio::test]
    async fn refresh_with_garbage_token_returns_401() {
        let body = r#"{"refresh_token":"fake.token.here"}"#;
        let app = build_app(test_state(3600));
        let (status, resp) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(body),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(resp["error"], "token không hợp lệ hoặc đã hết hạn");
    }

    // --- Logout / revoke (SPEC §2.8) ---------------------------------------

    // --- Concurrency (SPEC §2.7): race condition trên cùng refresh token ---

    #[tokio::test]
    async fn concurrent_refresh_same_token_exactly_one_wins() {
        // N request song song cùng 1 token -> đúng 1 thành công, còn lại 401 đã dùng
        const N: usize = 16;
        let rt = refresh_token(TEST_SECRET, 3600, "jti-race-1");
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let state = test_state(3600);
        let app = build_app(state.clone());

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..N {
            let app = app.clone();
            let body = body.clone();
            set.spawn(async move {
                call(
                    app,
                    "POST",
                    "/api/auth/refresh",
                    &json_headers(),
                    Some(&body),
                )
                .await
            });
        }

        let mut ok = 0;
        let mut used_401 = 0;
        while let Some(res) = set.join_next().await {
            let (status, resp) = res.unwrap();
            match status {
                200 => ok += 1,
                401 if resp["error"] == "refresh token đã được sử dụng" => used_401 += 1,
                other => panic!("kỳ vọng 200/401-đã-dùng, nhận được: {other:?} body={resp}"),
            }
        }
        assert_eq!(ok, 1, "đúng 1 request được refresh");
        assert_eq!(used_401, N - 1, "còn lại đều 401 đã sử dụng");
        // store chỉ ghi đúng 1 jti
        assert_eq!(state.used_refresh_jti.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn concurrent_logout_and_refresh_same_token_are_consistent() {
        // Logout + refresh song song: không thể cùng thành công một cách vô nghĩa.
        // Quy ước: refresh thắng -> token vào used set; logout thắng -> token vào revoked set.
        let rt = refresh_token(TEST_SECRET, 3600, "jti-race-2");
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let state = test_state(3600);
        let app = build_app(state.clone());

        let r1 = {
            let app = app.clone();
            let body = body.clone();
            tokio::spawn(async move {
                call(
                    app,
                    "POST",
                    "/api/auth/refresh",
                    &json_headers(),
                    Some(&body),
                )
                .await
            })
        };
        let r2 = {
            let app = app.clone();
            tokio::spawn(async move {
                call(
                    app,
                    "POST",
                    "/api/auth/logout",
                    &json_headers(),
                    Some(&body),
                )
                .await
            })
        };
        let (s_refresh, _) = r1.await.unwrap();
        let (s_logout, _) = r2.await.unwrap();

        let used = state
            .used_refresh_jti
            .lock()
            .unwrap()
            .contains("jti-race-2");
        let revoked = state
            .revoked_refresh_jti
            .lock()
            .unwrap()
            .contains("jti-race-2");
        match (s_refresh, s_logout) {
            (200, 401) => assert!(used && !revoked, "refresh thắng: token phải ở used set"),
            (401, 200) => assert!(revoked && !used, "logout thắng: token phải ở revoked set"),
            (401, 401) => {
                panic!("không thể cả hai cùng 401 — token hợp lệ mà không bên nào xử lý được")
            }
            other => panic!(
                "kết quả bất ngờ: refresh={:?} logout={:?}",
                other.0, other.1
            ),
        }
    }

    #[tokio::test]
    async fn logout_valid_token_returns_logged_out() {
        let rt = refresh_token(TEST_SECRET, 3600, "jti-logout-1");
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let app = build_app(test_state(3600));
        let (status, resp) = call(
            app,
            "POST",
            "/api/auth/logout",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(resp["status"], "logged_out");
    }

    #[tokio::test]
    async fn revoked_token_cannot_be_used_for_refresh() {
        // SPEC §2.8: logout rồi dùng token đó để refresh -> 401 đã thu hồi
        let rt = refresh_token(TEST_SECRET, 3600, "jti-revoke-1");
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let state = test_state(3600);
        let app = build_app(state.clone());

        let (s1, _) = call(
            app.clone(),
            "POST",
            "/api/auth/logout",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(s1, 200);
        let (s2, resp) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(s2, 401);
        assert_eq!(resp["error"], "refresh token đã bị thu hồi");
    }

    #[tokio::test]
    async fn revoked_token_cannot_be_logged_out_again() {
        let rt = refresh_token(TEST_SECRET, 3600, "jti-revoke-2");
        let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
        let app = build_app(test_state(3600));

        let (s1, _) = call(
            app.clone(),
            "POST",
            "/api/auth/logout",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(s1, 200);
        let (s2, resp) = call(
            app,
            "POST",
            "/api/auth/logout",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(s2, 401);
        assert_eq!(resp["error"], "refresh token đã bị thu hồi");
    }

    #[tokio::test]
    async fn logout_with_access_token_returns_401_wrong_type() {
        // SPEC §2.8: access token không thu hồi qua logout này
        let at = access_token(TEST_SECRET, 3600);
        let body = format!(r#"{{"refresh_token":"{at}"}}"#);
        let app = build_app(test_state(3600));
        let (status, resp) = call(
            app,
            "POST",
            "/api/auth/logout",
            &json_headers(),
            Some(&body),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(resp["error"], "sai loại token, cần refresh token");
    }

    #[tokio::test]
    async fn logout_does_not_affect_other_tokens() {
        // Thu hồi 1 token không ảnh hưởng token khác cùng user
        let rt1 = refresh_token(TEST_SECRET, 3600, "jti-iso-1");
        let rt2 = refresh_token(TEST_SECRET, 3600, "jti-iso-2");
        let body1 = format!(r#"{{"refresh_token":"{rt1}"}}"#);
        let body2 = format!(r#"{{"refresh_token":"{rt2}"}}"#);
        let app = build_app(test_state(3600));

        call(
            app.clone(),
            "POST",
            "/api/auth/logout",
            &json_headers(),
            Some(&body1),
        )
        .await;
        let (status, _) = call(
            app,
            "POST",
            "/api/auth/refresh",
            &json_headers(),
            Some(&body2),
        )
        .await;
        assert_eq!(status, 200);
    }

    // --- 404 JSON cho /api/* lạ (SPEC §4) ----------------------------------

    #[tokio::test]
    async fn unknown_api_route_returns_json_404_not_html() {
        let app = build_app(test_state(3600));
        let (status, body) = call(app, "GET", "/api/khong-ton-tai", &[], None).await;
        assert_eq!(status, 404);
        assert!(body["error"]
            .as_str()
            .unwrap()
            .contains("/api/khong-ton-tai"));
    }

    #[tokio::test]
    async fn unknown_non_api_route_falls_back_to_static_html() {
        let app = build_app(test_state(3600));
        let (status, _) = call(app, "GET", "/trang-chu-bat-ky", &[], None).await;
        // fallback SPA: trả index.html với status 200
        assert_eq!(status, 200);
    }

    // --- Bộ đếm request ------------------------------------------------------

    #[tokio::test]
    async fn request_counter_increments() {
        let state = test_state(3600);
        let before = state.request_count.load(Ordering::Relaxed);
        let app = build_app(state.clone());
        call(app.clone(), "GET", "/health", &[], None).await;
        call(app, "GET", "/api/hello", &[], None).await;
        assert_eq!(state.request_count.load(Ordering::Relaxed), before + 2);
    }
}
