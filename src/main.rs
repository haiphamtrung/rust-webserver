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

/// Thời hạn token: 1 giờ
const TOKEN_TTL_SECS: u64 = 3600;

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

    let expires_at = now_unix() + TOKEN_TTL_SECS;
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
        expires_in: TOKEN_TTL_SECS,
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
    match decode::<Claims>(
        &token,
        &DecodingKey::from_secret(state.jwt_secret.as_bytes()),
        &Validation::default(),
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
// Handlers hiện có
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
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);

    // JWT secret từ env; nếu không có thì dùng secret dev (cảnh báo khi chạy prod)
    let jwt_secret = match std::env::var("JWT_SECRET") {
        Ok(s) if s.len() >= 16 => s,
        _ => {
            eprintln!("⚠️  JWT_SECRET chưa đặt (hoặc < 16 ký tự) — dùng secret dev, KHÔNG dùng cho production!");
            "dev-secret-change-me-please".to_string()
        }
    };

    let state = AppState {
        start_time: Instant::now(),
        request_count: Arc::new(AtomicUsize::new(0)),
        jwt_secret,
    };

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

    let app = Router::new()
        .nest("/api", public_routes.merge(protected_routes))
        .route("/health", get(health))
        // Route tĩnh (catch-all)
        .fallback_service(static_files)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            count_requests,
        ))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state);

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
