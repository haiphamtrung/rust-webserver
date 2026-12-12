use axum::{
    extract::State,
    http::{HeaderMap, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum::body::Body;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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
    token_ttl_secs: u64,
}

impl AppState {
    fn new() -> Self {
        Self::with_secret(
            resolve_jwt_secret(),
            std::env::var("TOKEN_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3600),
        )
    }

    fn with_secret(jwt_secret: String, token_ttl_secs: u64) -> Self {
        Self {
            start_time: Instant::now(),
            request_count: Arc::new(AtomicUsize::new(0)),
            jwt_secret,
            token_ttl_secs,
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
    sub: String,  // username
    role: String, // vai trò (vd: "user", "admin")
    exp: usize,   // hết hạn (unix timestamp)
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    token_type: &'static str,
    expires_in: u64,
}

/// POST /api/login — đăng nhập nhận user/password demo, trả JWT
/// (Demo: hardcoded user. Thực tế nên kiểm tra qua DB.)
async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, (StatusCode, Json<serde_json::Value>)> {
    // User demo — đọc từ env hoặc dùng mặc định
    let demo_user = std::env::var("DEMO_USER").unwrap_or_else(|_| "admin".to_string());
    let demo_pass = std::env::var("DEMO_PASS").unwrap_or_else(|_| "secret123".to_string());

    if payload.username != demo_user || payload.password != demo_pass {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "sai tên đăng nhập hoặc mật khẩu" })),
        ));
    }

    let expires_at = now_unix() + state.token_ttl_secs;
    let claims = Claims {
        sub: payload.username.clone(),
        role: "user".to_string(),
        exp: expires_at as usize,
    };

    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(state.jwt_secret.as_bytes()),
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
    })?;

    Ok(Json(LoginResponse {
        token,
        token_type: "Bearer",
        expires_in: state.token_ttl_secs,
    }))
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
    // leeway = 0: token hết hạn phải bị từ chối ngay, không chấp nhận dung sai
    let mut validation = Validation::default();
    validation.leeway = 0;
    match decode::<Claims>(
        &token,
        &DecodingKey::from_secret(state.jwt_secret.as_bytes()),
        &validation,
    ) {
        Ok(data) => {
            // Attach claims vào request để handler sau này dùng được
            let mut req = request;
            req.extensions_mut().insert(data.claims);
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

    // Nhóm route công khai: login không cần token
    let public_routes = Router::new().route("/login", post(login));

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
            public_routes.merge(protected_routes).fallback(api_not_found),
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
    use axum::body::{Body as AxumBody, HttpBody};
    use tower::ServiceExt; // cho .oneshot()

    const TEST_SECRET: &str = "test-secret-0123456789abcdef";

    fn test_state(ttl: u64) -> AppState {
        AppState::with_secret(TEST_SECRET.to_string(), ttl)
    }

    /// Tạo token tự ký với exp tuỳ ý (dùng cho case hết hạn / hợp lệ).
    fn make_token(secret: &str, sub: &str, exp: usize) -> String {
        encode(
            &Header::default(),
            &Claims {
                sub: sub.to_string(),
                role: "user".to_string(),
                exp,
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    async fn call(app: Router, method: &str, uri: &str, headers: &[(&str, &str)], body: Option<&str>) -> (u16, serde_json::Value) {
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
    async fn login_ok_returns_bearer_token_and_ttl() {
        // login đọc DEMO_USER/DEMO_PASS từ env — set chắc chắn trong test này
        std::env::set_var("DEMO_USER", "admin");
        std::env::set_var("DEMO_PASS", "secret123");
        let app = build_app(test_state(7200));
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
        assert_eq!(body["expires_in"], 7200);
        assert!(body["token"].as_str().unwrap().split('.').count() == 3);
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
        let token = make_token("another-secret-0123456789abcdef", "admin", now_unix() as usize + 3600);
        let auth = format!("Bearer {token}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, _) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 401);
    }

    #[tokio::test]
    async fn expired_token_returns_401() {
        // exp ở quá khứ — không cần sleep, không phụ thuộc đồng hồ
        let expired = make_token(TEST_SECRET, "admin", (now_unix() - 60) as usize);
        let auth = format!("Bearer {expired}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, body) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "token không hợp lệ hoặc đã hết hạn");
    }

    // --- Protected routes: token hợp lệ ------------------------------------

    #[tokio::test]
    async fn hello_with_valid_token_returns_username_from_claims() {
        let token = make_token(TEST_SECRET, "admin", (now_unix() + 3600) as usize);
        let auth = format!("Bearer {token}");
        let app = build_app(test_state(3600));
        let headers = [("authorization", auth.as_str())];
        let (status, body) = call(app, "GET", "/api/hello", &headers, None).await;
        assert_eq!(status, 200);
        assert_eq!(body["message"], "Xin chào admin từ Rust webserver!");
    }

    #[tokio::test]
    async fn echo_with_valid_token_returns_message_and_timestamp() {
        let token = make_token(TEST_SECRET, "admin", (now_unix() + 3600) as usize);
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

    // --- 404 JSON cho /api/* lạ (SPEC §4) ----------------------------------

    #[tokio::test]
    async fn unknown_api_route_returns_json_404_not_html() {
        let app = build_app(test_state(3600));
        let (status, body) = call(app, "GET", "/api/khong-ton-tai", &[], None).await;
        assert_eq!(status, 404);
        assert!(body["error"].as_str().unwrap().contains("/api/khong-ton-tai"));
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

