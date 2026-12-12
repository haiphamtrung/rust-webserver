use axum::body::Body;
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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

/// Store SQLite bền: users (Argon2 hash) + jti đã dùng/đã thu hồi (SPEC §5, §3)
#[derive(Clone)]
struct Db {
    conn: Arc<Mutex<rusqlite::Connection>>,
}

impl Db {
    /// Mở (tạo mới nếu chưa có) file SQLite, tạo schema, seed user admin lần đầu.
    fn open(path: &str) -> Self {
        if let Some(dir) = std::path::Path::new(path).parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).expect("tạo thư mục DB thất bại");
            }
        }
        let conn = rusqlite::Connection::open(path)
            .unwrap_or_else(|e| panic!("không mở được SQLite {path}: {e}"));
        Self::from_conn(conn)
    }

    /// DB in-memory cho test — isolation hoàn toàn giữa các test.
    #[cfg(test)]
    fn open_in_memory() -> Self {
        let conn = rusqlite::Connection::open_in_memory().expect("mở SQLite in-memory thất bại");
        Self::from_conn(conn)
    }

    fn from_conn(conn: rusqlite::Connection) -> Self {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS used_jti (
                jti TEXT PRIMARY KEY,
                used_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS revoked_jti (
                jti TEXT PRIMARY KEY,
                revoked_at INTEGER NOT NULL
            );",
        )
        .expect("tạo schema SQLite thất bại");

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.seed_admin_if_empty();
        db
    }

    /// Seed user admin lần đầu khi bảng users còn trống (SPEC §5).
    fn seed_admin_if_empty(&self) {
        let count: i64 = self
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .expect("đếm users thất bại");
        if count > 0 {
            return;
        }
        let admin = std::env::var("ADMIN_USER").unwrap_or_else(|_| "admin".to_string());
        let pass = std::env::var("ADMIN_PASS").unwrap_or_else(|_| "ChaoRust2024!".to_string());
        let hash = hash_password(&pass);
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO users (username, password_hash) VALUES (?1, ?2)",
                rusqlite::params![admin, hash],
            )
            .expect("seed admin thất bại");
        eprintln!("👤 Đã seed user admin vào SQLite (lần chạy đầu).");
    }

    /// Chạy SQL tuỳ ý — chỉ dùng cho test seed nhanh.
    #[cfg(test)]
    fn execute_test(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) {
        self.conn
            .lock()
            .unwrap()
            .execute(sql, rusqlite::params_from_iter(params))
            .expect("execute_test thất bại");
    }

    /// Verify user/password bằng Argon2 (SPEC §5). Sai/thiếu user cùng 1 thông báo.
    fn verify_user(&self, username: &str, password: &str) -> bool {
        let hash: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT password_hash FROM users WHERE username = ?1",
                rusqlite::params![username],
                |r| r.get(0),
            )
            .ok();
        match hash {
            Some(h) => verify_password(&h, password),
            // user không tồn tại: trả false, cùng thông báo với sai mật khẩu
            None => false,
        }
    }

    /// jti đã nằm trong revoked_jti chưa?
    fn is_revoked(&self, jti: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT 1 FROM revoked_jti WHERE jti = ?1")
            .unwrap();
        stmt.exists(rusqlite::params![jti]).unwrap()
    }

    /// Đánh dấu jti đã dùng (rotation). Trả về false nếu đã dùng rồi.
    fn mark_used(&self, jti: &str) -> bool {
        let now = now_unix() as i64;
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO used_jti (jti, used_at) VALUES (?1, ?2)",
                rusqlite::params![jti, now],
            )
            .unwrap()
            > 0
    }

    fn is_used(&self, jti: &str) -> bool {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT 1 FROM used_jti WHERE jti = ?1")
            .unwrap();
        stmt.exists(rusqlite::params![jti]).unwrap()
    }

    /// Thu hồi jti. Trả về false nếu đã thu hồi rồi.
    fn revoke(&self, jti: &str) -> bool {
        let now = now_unix() as i64;
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO revoked_jti (jti, revoked_at) VALUES (?1, ?2)",
                rusqlite::params![jti, now],
            )
            .unwrap()
            > 0
    }

    /// Đếm số jti đã dùng — chỉ dùng cho test.
    #[cfg(test)]
    fn used_count(&self) -> i64 {
        self.conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM used_jti", [], |r| r.get(0))
            .unwrap()
    }
}

/// Hash mật khẩu Argon2 (salt ngẫu nhiên nhúng trong hash, chuẩn PHC).
fn hash_password(password: &str) -> String {
    use argon2::password_hash::{rand_core::OsRng, SaltString};
    use argon2::{Argon2, PasswordHasher};
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("hash mật khẩu thất bại")
        .to_string()
}

/// Verify mật khẩu so với hash Argon2 đã lưu.
fn verify_password(hash: &str, password: &str) -> bool {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Bộ đếm login sai theo IP — sliding window đơn giản (SPEC §5.1).
/// Mỗi IP giữ {số lần sai, thời điểm lần sai gần nhất}; quá ngưỡng trong cửa sổ
/// -> chặn (429 + Retry-After), không kiểm tra credential. Login đúng -> xóa bộ đếm.
#[derive(Default)]
struct LoginLimiter {
    /// ip -> (số lần sai trong cửa sổ, unix secs của lần sai gần nhất)
    fails: HashMap<String, (u32, u64)>,
    max_fails: u32,
    window_secs: u64,
}

impl LoginLimiter {
    fn new(max_fails: u32, window_secs: u64) -> Self {
        Self {
            fails: HashMap::new(),
            max_fails,
            window_secs,
        }
    }

    /// IP đang bị chặn? Trả về số giây còn phải chờ (>= 1) nếu bị chặn.
    fn blocked_for(&self, ip: &str) -> Option<u64> {
        if self.max_fails == 0 {
            return None; // tắt limiter hoàn toàn (SPEC §5.1)
        }
        let (count, last) = self.fails.get(ip)?;
        if *count < self.max_fails {
            return None;
        }
        let now = now_unix();
        let elapsed = now.saturating_sub(*last);
        if elapsed >= self.window_secs {
            None // cửa sổ trôi qua -> coi như 0 ở lần check kế tiếp
        } else {
            Some(self.window_secs - elapsed)
        }
    }

    /// Ghi nhận 1 lần đăng nhập sai.
    /// Trả về `Some(giây còn chờ)` nếu IP đã CHẶN TRƯỚC request này,
    /// `None` nếu vẫn được thử (kể cả khi lần sai này vừa chạm ngưỡng —
    /// lần đó vẫn nhận 401 như các lần sai trước, SPEC §5.1 "lần thứ 6 trở đi").
    fn record_fail(&mut self, ip: &str) -> Option<u64> {
        // Đã chặn từ trước? (chưa cập nhật bộ đếm)
        if let Some(retry_after) = self.blocked_for(ip) {
            return Some(retry_after);
        }
        let now = now_unix();
        let entry = self.fails.entry(ip.to_string()).or_insert((0, now));
        if now.saturating_sub(entry.1) >= self.window_secs {
            // cửa sổ mới: reset bộ đếm
            *entry = (1, now);
        } else {
            entry.0 += 1;
            // mốc cửa sổ tính từ lần sai ĐẦU TIÊN trong chuỗi — không trượt theo
            // từng lần sai, để Retry-After không bị kéo dài vô hạn.
        }
        None
    }

    /// Đăng nhập thành công -> xóa bộ đếm của IP (SPEC §5.1).
    fn record_success(&mut self, ip: &str) {
        self.fails.remove(ip);
    }
}

/// Trạng thái toàn cục của server
#[derive(Clone)]
struct AppState {
    start_time: Instant,
    request_count: Arc<AtomicUsize>,
    jwt_secret: String,
    access_ttl_secs: u64,
    refresh_ttl_secs: u64,
    /// Store bền: users + used_jti + revoked_jti trong SQLite (SPEC §5, §3)
    db: Db,
    /// Lock chung cho thao tác check-and-insert jti giữa refresh & logout,
    /// tránh race: 1 token được cả refresh VÀ logout cùng thành công (SPEC §2.7).
    /// SQLite single-writer nên một lock process-wide là đủ cho 1 instance.
    jti_lock: Arc<Mutex<()>>,
    /// Rate limiter cho /api/login theo IP (SPEC §5.1). max_fails <= 0 = tắt.
    login_limiter: Arc<Mutex<LoginLimiter>>,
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

    fn with_secret_and_refresh(jwt_secret: String, access_ttl: u64, refresh_ttl: u64) -> Self {
        let db_path = std::env::var("DATABASE_URL").unwrap_or_else(|_| "data/app.db".to_string());
        Self::with_db(Db::open(&db_path), jwt_secret, access_ttl, refresh_ttl)
    }

    /// Như trên nhưng dùng DB có sẵn (test dùng in-memory).
    fn with_db(db: Db, jwt_secret: String, access_ttl: u64, refresh_ttl: u64) -> Self {
        let max_fails = std::env::var("LOGIN_MAX_FAILS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);
        let window_secs = std::env::var("LOGIN_WINDOW_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(60);
        Self {
            start_time: Instant::now(),
            request_count: Arc::new(AtomicUsize::new(0)),
            jwt_secret,
            access_ttl_secs: access_ttl,
            refresh_ttl_secs: refresh_ttl,
            db,
            jti_lock: Arc::new(Mutex::new(())),
            login_limiter: Arc::new(Mutex::new(LoginLimiter::new(max_fails, window_secs))),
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

/// POST /api/login — đăng nhập kiểm tra user qua SQLite (Argon2), trả cặp JWT (SPEC §5).
/// Kèm rate limiting theo IP (SPEC §5.1): quá ngưỡng sai -> 429 + Retry-After.
async fn login(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    Json(payload): Json<LoginRequest>,
) -> Response {
    let ip = peer
        .map(|p| p.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    // 1. Check limiter TRƯỚC khi verify credential (SPEC §5.1: không kiểm tra
    //    user/password trong lúc bị chặn).
    if let Some(retry_after) = state.login_limiter.lock().unwrap().blocked_for(&ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", retry_after.to_string())],
            Json(serde_json::json!({
                "error": format!("quá nhiều lần đăng nhập sai, thử lại sau {retry_after}s")
            })),
        )
            .into_response();
    }

    // 2. Verify qua Argon2 trong SQLite; sai/thiếu user cùng 1 thông báo chung.
    //    record_fail trả Some nếu IP đã bị chặn TRƯỚC request này -> 429 ngay.
    if !state.db.verify_user(&payload.username, &payload.password) {
        if let Some(secs) = state.login_limiter.lock().unwrap().record_fail(&ip) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", secs.to_string())],
                Json(serde_json::json!({
                    "error": format!("quá nhiều lần đăng nhập sai, thử lại sau {secs}s")
                })),
            )
                .into_response();
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "sai tên đăng nhập hoặc mật khẩu" })),
        )
            .into_response();
    }

    // 3. Đăng nhập thành công -> xóa bộ đếm của IP (SPEC §5.1)
    state.login_limiter.lock().unwrap().record_success(&ip);

    match issue_token_pair(&state, &payload.username) {
        Ok(pair) => Json(pair).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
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
    if state.db.is_revoked(&jti) {
        return unauthorized("refresh token đã bị thu hồi");
    }
    // Token đã được dùng để refresh -> không logout được nữa
    if state.db.is_used(&jti) {
        return unauthorized("refresh token đã được sử dụng");
    }
    state.db.revoke(&jti);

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
    if state.db.is_revoked(&jti) {
        return unauthorized("refresh token đã bị thu hồi");
    }
    if !state.db.mark_used(&jti) {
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
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            // SPEC §6: port bận → thông báo thân thiện, không panic
            eprintln!("❌ Không bind được cổng {port}: {e}");
            eprintln!("   Kiểm tra tiến trình đang dùng cổng hoặc chạy với PORT=<port-khác>, vd: PORT=3001 ./rust-webserver");
            std::process::exit(1);
        }
    };
    println!("🦀 Rust webserver đang chạy tại http://localhost:{}", port);
    println!("   - GET  /              -> trang chủ (static)");
    println!("   - GET  /health        -> health check (JSON, không cần auth)");
    println!("   - POST /api/login     -> lấy JWT {{username, password}}");
    println!("   - GET  /api/hello     -> cần Bearer token");
    println!("   - POST /api/echo      -> cần Bearer token");

    // ConnectInfo<SocketAddr> để login limiter biết IP nguồn (SPEC §5.1)
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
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

    const TEST_ADMIN_USER: &str = "admin";
    const TEST_ADMIN_PASS: &str = "ChaoRust2024!";

    /// State với DB in-memory riêng — các test không dùng chung file DB.
    fn test_state(ttl: u64) -> AppState {
        test_state_with_db(Db::open_in_memory(), ttl)
    }

    fn test_state_with_db(db: Db, ttl: u64) -> AppState {
        AppState::with_db(db, TEST_SECRET.to_string(), ttl, 604800)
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
        // seed admin bằng env riêng cho test này (DB in-memory)
        std::env::set_var("ADMIN_USER", TEST_ADMIN_USER);
        std::env::set_var("ADMIN_PASS", TEST_ADMIN_PASS);
        let state = AppState::with_db(Db::open_in_memory(), TEST_SECRET.to_string(), 7200, 99999);
        let app = build_app(state);
        let body = format!(r#"{{"username":"{TEST_ADMIN_USER}","password":"{TEST_ADMIN_PASS}"}}"#);
        let (status, body) = call(app, "POST", "/api/login", &json_headers(), Some(&body)).await;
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

    #[tokio::test]
    async fn login_with_hashed_password_succeeds_and_plaintext_not_stored() {
        // SPEC §5: mật khẩu lưu dạng Argon2 hash, không plaintext
        std::env::set_var("ADMIN_USER", TEST_ADMIN_USER);
        std::env::set_var("ADMIN_PASS", TEST_ADMIN_PASS);
        let db = Db::open_in_memory();
        let hash: String = db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT password_hash FROM users WHERE username = ?1",
                rusqlite::params![TEST_ADMIN_USER],
                |r| r.get(0),
            )
            .unwrap();
        assert!(hash.starts_with("$argon2"), "hash phải là Argon2: {hash}");
        assert!(!hash.contains(TEST_ADMIN_PASS), "hash không chứa plaintext");
        assert!(db.verify_user(TEST_ADMIN_USER, TEST_ADMIN_PASS));
        assert!(!db.verify_user(TEST_ADMIN_USER, "sai-mat-khau"));
        assert!(!db.verify_user("khong-ton-tai", TEST_ADMIN_PASS));
    }

    #[tokio::test]
    async fn token_store_survives_reopen_of_same_db_file() {
        // SPEC §3: token store bền — jti đã dùng sống qua "restart" (mở lại cùng file)
        let dir = std::env::temp_dir().join(format!("rust-webserver-test-{}", now_unix()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("app.db");
        let path_str = db_path.to_str().unwrap().to_string();

        // "restart" 1: dùng token, rotation ghi jti vào DB
        std::env::set_var("DATABASE_URL", &path_str);
        let jti = "jti-persist-1";
        {
            let state = test_state_with_db(Db::open(&path_str), 3600);
            let rt = refresh_token(TEST_SECRET, 3600, jti);
            let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
            let app = build_app(state.clone());
            let (status, _) = call(
                app,
                "POST",
                "/api/auth/refresh",
                &json_headers(),
                Some(&body),
            )
            .await;
            assert_eq!(status, 200);
        }
        // "restart" 2: mở lại cùng file — jti vẫn còn trong used_jti
        {
            let db = Db::open(&path_str);
            assert!(db.is_used(jti), "jti phải sống qua restart");
            let rt = refresh_token(TEST_SECRET, 3600, jti);
            let body = format!(r#"{{"refresh_token":"{rt}"}}"#);
            let app = build_app(test_state_with_db(db, 3600));
            let (status, resp) = call(
                app,
                "POST",
                "/api/auth/refresh",
                &json_headers(),
                Some(&body),
            )
            .await;
            assert_eq!(status, 401);
            assert_eq!(resp["error"], "refresh token đã được sử dụng");
        }
        std::fs::remove_dir_all(&dir).ok();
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
        assert_eq!(state.db.used_count(), 1);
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

        let used = state.db.is_used("jti-race-2");
        let revoked = state.db.is_revoked("jti-race-2");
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

    // --- Rate limiting /api/login (SPEC §5.1) ---------------------------------

    /// State test với limiter tuỳ chỉnh; DB in-memory + seed sẵn admin.
    fn limited_state(max_fails: u32, window_secs: u64) -> AppState {
        let state = test_state(3600);
        {
            let mut l = state.login_limiter.lock().unwrap();
            l.max_fails = max_fails;
            l.window_secs = window_secs;
        }
        state.db.execute_test(
            "INSERT OR REPLACE INTO users (username, password_hash) VALUES (?, ?)",
            &[&TEST_ADMIN_USER, &crate::hash_password(TEST_ADMIN_PASS)],
        );
        state
    }

    const TEST_IP: &str = "203.0.113.7";

    /// Gọi /api/login kèm ConnectInfo để giả lập IP nguồn.
    async fn call_login_from(
        app: Router,
        ip: &str,
        body: &str,
    ) -> (u16, serde_json::Value, Option<String>) {
        use http_body_util::BodyExt;
        let peer: SocketAddr = format!("{ip}:54321").parse().unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/api/login")
            .header("content-type", "application/json")
            .extension(ConnectInfo(peer))
            .body(AxumBody::from(body.to_string()))
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let retry_after = res
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({}));
        (status, json, retry_after)
    }

    #[tokio::test]
    async fn login_rate_limit_blocks_after_max_fails() {
        // 5 lần sai trong cửa sổ 60s -> lần 6 trở đi 429 + Retry-After (SPEC §5.1)
        let app = build_app(limited_state(5, 60));
        let body = r#"{"username":"admin","password":"wrong"}"#;
        // 5 lần sai đầu -> 401 (lần chạm ngưỡng vẫn 401, SPEC "lần thứ 6 trở đi")
        for i in 1..=5 {
            let (status, _, _) = call_login_from(app.clone(), TEST_IP, body).await;
            assert_eq!(status, 401, "lần sai thứ {i} phải là 401");
        }
        // Lần thứ 6 (đã chặn từ trước) -> 429 + Retry-After
        let (status, json, retry_after) = call_login_from(app, TEST_IP, body).await;
        assert_eq!(status, 429);
        assert!(json["error"]
            .as_str()
            .unwrap()
            .contains("quá nhiều lần đăng nhập sai"));
        let ra: u64 = retry_after
            .expect("phải có header Retry-After")
            .parse()
            .unwrap();
        assert!((1..=60).contains(&ra));
    }

    #[tokio::test]
    async fn login_rate_limit_blocked_does_not_check_credentials() {
        // Đang bị chặn: dù password ĐÚNG cũng phải 429, không verify credential
        let app = build_app(limited_state(3, 60));
        let wrong = r#"{"username":"admin","password":"wrong"}"#;
        let ok = format!(r#"{{"username":"{TEST_ADMIN_USER}","password":"{TEST_ADMIN_PASS}"}}"#);
        for _ in 1..=3 {
            call_login_from(app.clone(), TEST_IP, wrong).await;
        }
        let (status, _, _) = call_login_from(app, TEST_IP, &ok).await;
        assert_eq!(status, 429);
    }

    #[tokio::test]
    async fn login_success_resets_counter() {
        // Login đúng giữa chừng -> xóa bộ đếm; IP không bị chặn kể cả sau đó
        let app = build_app(limited_state(3, 60));
        let wrong = r#"{"username":"admin","password":"wrong"}"#;
        let ok = format!(r#"{{"username":"{TEST_ADMIN_USER}","password":"{TEST_ADMIN_PASS}"}}"#);
        call_login_from(app.clone(), TEST_IP, wrong).await; // sai 1
        call_login_from(app.clone(), TEST_IP, wrong).await; // sai 2
        let (status, _, _) = call_login_from(app.clone(), TEST_IP, &ok).await;
        assert_eq!(status, 200, "login đúng giữa chừng phải thành công");
        // Sau reset: sai 1, sai 2 -> 401; sai 3 chạm ngưỡng nhưng vẫn 401
        // (chặn từ lần THỨ 4 trở đi — cùng semantics với case đầu)
        call_login_from(app.clone(), TEST_IP, wrong).await;
        let (status, _, _) = call_login_from(app.clone(), TEST_IP, wrong).await;
        assert_eq!(status, 401);
        let (status, _, _) = call_login_from(app, TEST_IP, wrong).await;
        assert_eq!(status, 401, "lần chạm ngưỡng sau reset vẫn 401");
    }

    #[tokio::test]
    async fn login_rate_limit_is_per_ip() {
        // IP khác không bị ảnh hưởng bởi IP đang bị chặn
        let app = build_app(limited_state(2, 60));
        let wrong = r#"{"username":"admin","password":"wrong"}"#;
        call_login_from(app.clone(), TEST_IP, wrong).await;
        call_login_from(app.clone(), TEST_IP, wrong).await;
        let other = "198.51.100.9";
        let (status, _, _) = call_login_from(app.clone(), other, wrong).await;
        assert_eq!(status, 401, "IP khác vẫn được thử bình thường");
        let (status, _, _) = call_login_from(app, TEST_IP, wrong).await;
        assert_eq!(status, 429);
    }

    #[tokio::test]
    async fn login_window_expiry_resets_counter() {
        // Hết cửa sổ không có lần sai mới -> bộ đếm coi như 0 (SPEC §5.1).
        // Window 2s: chạm ngưỡng, chờ hết cửa sổ, lần kế tiếp phải là 401 lại
        // (không phải 429) vì chuỗi sai cũ đã trôi qua cửa sổ.
        // Window >= 2s để tránh flaky khi 3 request rơi qua mép giây Unix.
        let app = build_app(limited_state(2, 2));
        let wrong = r#"{"username":"admin","password":"wrong"}"#;
        call_login_from(app.clone(), TEST_IP, wrong).await; // sai 1
        call_login_from(app.clone(), TEST_IP, wrong).await; // sai 2 -> chạm ngưỡng
        let (status, _, _) = call_login_from(app.clone(), TEST_IP, wrong).await;
        assert_eq!(status, 429, "đã chặn");
        tokio::time::sleep(std::time::Duration::from_millis(2300)).await;
        let (status, _, _) = call_login_from(app, TEST_IP, wrong).await;
        assert_eq!(status, 401, "hết cửa sổ -> cho thử lại");
    }

    #[tokio::test]
    async fn login_limiter_disabled_by_non_positive_max() {
        // LOGIN_MAX_FAILS <= 0 tắt limiter (SPEC §5.1) — sai vô hạn vẫn 401
        let app = build_app(limited_state(0, 60));
        let wrong = r#"{"username":"admin","password":"wrong"}"#;
        for _ in 1..=10 {
            let (status, _, ra) = call_login_from(app.clone(), TEST_IP, wrong).await;
            assert_eq!(status, 401);
            assert!(ra.is_none());
        }
    }
}
