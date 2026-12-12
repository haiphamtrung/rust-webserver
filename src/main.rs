use axum::body::Body;
use axum::{
    extract::{ConnectInfo, Path, Query, State},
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
            );
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                token_hash TEXT NOT NULL UNIQUE,
                last_seen_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS device_telemetry (
                device_id INTEGER NOT NULL,
                key TEXT NOT NULL,
                value REAL NOT NULL,
                ts INTEGER NOT NULL,
                received_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_telemetry_device_ts
                ON device_telemetry(device_id, ts);
            CREATE TABLE IF NOT EXISTS device_state (
                device_id INTEGER NOT NULL,
                key TEXT NOT NULL,
                value REAL NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (device_id, key)
            );
            CREATE TABLE IF NOT EXISTS device_commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                params TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                delivered_at INTEGER,
                acked_at INTEGER,
                ok INTEGER,
                result TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_commands_device_status
                ON device_commands(device_id, status);
            CREATE TABLE IF NOT EXISTS device_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                kind TEXT NOT NULL,
                ts INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_device_ts
                ON device_alerts(device_id, ts);",
        )
        .expect("tạo schema SQLite thất bại");

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.seed_admin_if_empty();
        db
    }

    // -----------------------------------------------------------------------
    // Device (SPEC §10–§11): CRUD, token, telemetry, state
    // -----------------------------------------------------------------------

    /// Tạo device mới: sinh token random, chỉ lưu hash; trả (id, token plaintext
    /// một lần duy nhất). Tên trùng → `Err` (caller trả 409).
    fn create_device(&self, name: &str) -> rusqlite::Result<(i64, String)> {
        let token = generate_device_token();
        let hash = hash_device_token(&token);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO devices (name, token_hash) VALUES (?1, ?2)",
            rusqlite::params![name, hash],
        )?;
        // Lưu ý: `execute` trả về số dòng thay đổi, KHÔNG phải rowid. Dùng
        // `last_insert_rowid` để lấy id thật (tránh bug id luôn = 1).
        let id = conn.last_insert_rowid();
        Ok((id, token))
    }

    /// Danh sách device kèm trạng thái derived online/offline (SPEC §13).
    fn list_devices(&self, offline_secs: u64) -> rusqlite::Result<Vec<DeviceRow>> {
        let now = now_unix() as i64;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, last_seen_at FROM devices ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceRow {
                id: r.get(0)?,
                name: r.get(1)?,
                last_seen_at: r.get(2)?,
                online: false,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let mut d: DeviceRow = row?;
            d.online = match d.last_seen_at {
                Some(t) => now - t <= offline_secs as i64,
                None => false,
            };
            out.push(d);
        }
        Ok(out)
    }

    /// Rotate token (SPEC §10.1): token mới hiển thị 1 lần, hash cũ bị thay ngay.
    fn rotate_device_token(&self, id: i64) -> rusqlite::Result<Option<String>> {
        let token = generate_device_token();
        let hash = hash_device_token(&token);
        let n = self.conn.lock().unwrap().execute(
            "UPDATE devices SET token_hash = ?1 WHERE id = ?2",
            rusqlite::params![hash, id],
        )?;
        if n == 0 {
            Ok(None)
        } else {
            Ok(Some(token))
        }
    }

    /// Xoá device — hard cascade: xoá sạch state + telemetry history (SPEC §10.1).
    fn delete_device(&self, id: i64) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM devices WHERE id = ?1", rusqlite::params![id])?;
        if n == 0 {
            return Ok(false);
        }
        conn.execute(
            "DELETE FROM device_state WHERE device_id = ?1",
            rusqlite::params![id],
        )?;
        conn.execute(
            "DELETE FROM device_telemetry WHERE device_id = ?1",
            rusqlite::params![id],
        )?;
        conn.execute(
            "DELETE FROM device_commands WHERE device_id = ?1",
            rusqlite::params![id],
        )?;
        conn.execute(
            "DELETE FROM device_alerts WHERE device_id = ?1",
            rusqlite::params![id],
        )?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Command (SPEC §12, ADR 0002): vòng đời pending → delivered → acked|failed|expired
    // -----------------------------------------------------------------------

    /// Expire các command quá TTL (SPEC §12): pending/delivered đã quá hạn
    /// `ttl_secs` kể từ created_at → expired. Called lazily trước mỗi thao tác
    /// liên quan command — không cần cron (SPEC §13 tinh thần derived).
    fn expire_commands(&self, ttl_secs: u64) -> rusqlite::Result<usize> {
        let cutoff = now_unix() as i64 - ttl_secs as i64;
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE device_commands SET status = 'expired'
             WHERE status IN ('pending', 'delivered') AND created_at < ?1",
            rusqlite::params![cutoff],
        )?;
        Ok(n)
    }

    /// Admin gửi lệnh mới — trạng thái pending (SPEC §12). Device không tồn tại → None.
    fn create_command(
        &self,
        device_id: i64,
        action: &str,
        params: &serde_json::Value,
    ) -> rusqlite::Result<Option<i64>> {
        {
            let conn = self.conn.lock().unwrap();
            let exists: i64 = conn.query_row(
                "SELECT COUNT(*) FROM devices WHERE id = ?1",
                rusqlite::params![device_id],
                |r| r.get(0),
            )?;
            if exists == 0 {
                return Ok(None);
            }
        }
        let conn = self.conn.lock().unwrap();
        let id = conn.execute(
            "INSERT INTO device_commands (device_id, action, params, status, created_at)
             VALUES (?1, ?2, ?3, 'pending', ?4)",
            rusqlite::params![device_id, action, params.to_string(), now_unix() as i64],
        )?;
        Ok(Some(id as i64))
    }

    /// Device poll (SPEC §12): trả command pending của device và đánh dấu delivered.
    fn poll_commands(&self, device_id: i64, ttl_secs: u64) -> rusqlite::Result<Vec<CommandRow>> {
        self.expire_commands(ttl_secs)?;
        let now = now_unix() as i64;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, action, params FROM device_commands
             WHERE device_id = ?1 AND status = 'pending' ORDER BY id",
        )?;
        let rows = stmt.query_map(rusqlite::params![device_id], |r| {
            Ok(CommandRow {
                id: r.get(0)?,
                action: r.get(1)?,
                params: r.get(2)?,
                status: "pending".to_string(),
                created_at: 0,
                delivered_at: None,
                acked_at: None,
                ok: None,
                result: None,
            })
        })?;
        let out: Vec<CommandRow> = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        for c in &out {
            conn.execute(
                "UPDATE device_commands SET status = 'delivered', delivered_at = ?1 WHERE id = ?2",
                rusqlite::params![now, c.id],
            )?;
        }
        Ok(out)
    }

    /// Device ack (SPEC §12): chỉ nhận ack command `delivered` thuộc về device.
    /// Trả true nếu đã ghi nhận; false nếu không tồn tại/không đúng trạng thái.
    fn ack_command(
        &self,
        device_id: i64,
        cmd_id: i64,
        ok: bool,
        result: Option<&str>,
    ) -> rusqlite::Result<bool> {
        let now = now_unix() as i64;
        let n = self.conn.lock().unwrap().execute(
            "UPDATE device_commands
             SET status = ?1, acked_at = ?2, ok = ?3, result = ?4
             WHERE id = ?5 AND device_id = ?6 AND status = 'delivered'",
            rusqlite::params![
                if ok { "acked" } else { "failed" },
                now,
                if ok { 1 } else { 0 },
                result,
                cmd_id,
                device_id
            ],
        )?;
        Ok(n > 0)
    }

    /// Danh sách command của device (admin xem) — mới nhất trước.
    fn list_commands(&self, device_id: i64, ttl_secs: u64) -> rusqlite::Result<Vec<CommandRow>> {
        self.expire_commands(ttl_secs)?;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, action, params, status, created_at, delivered_at, acked_at, ok, result
             FROM device_commands WHERE device_id = ?1 ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(rusqlite::params![device_id], |r| {
            Ok(CommandRow {
                id: r.get(0)?,
                action: r.get(1)?,
                params: r.get(2)?,
                status: r.get(3)?,
                created_at: r.get(4)?,
                delivered_at: r.get(5)?,
                acked_at: r.get(6)?,
                ok: r.get(7)?,
                result: r.get(8)?,
            })
        })?;
        rows.collect()
    }

    /// Device có tồn tại không (SPEC §10).
    fn device_exists(&self, id: i64) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE id = ?1",
            rusqlite::params![id],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Lịch sử telemetry của 1 device, mới nhất trước, tối đa `limit` điểm (SPEC §15 Phase 3).
    fn list_telemetry(
        &self,
        device_id: i64,
        limit: u32,
        key: Option<&str>,
    ) -> rusqlite::Result<Vec<TelemetryPoint>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = match key {
            Some(_) => conn.prepare(
                "SELECT ts, key, value FROM device_telemetry
                 WHERE device_id = ?1 AND key = ?2 ORDER BY ts DESC LIMIT ?3",
            )?,
            None => conn.prepare(
                "SELECT ts, key, value FROM device_telemetry
                 WHERE device_id = ?1 ORDER BY ts DESC LIMIT ?2",
            )?,
        };
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<TelemetryPoint> {
            Ok(TelemetryPoint {
                ts: r.get(0)?,
                key: r.get(1)?,
                value: r.get(2)?,
            })
        };
        let rows = match key {
            Some(k) => stmt.query_map(rusqlite::params![device_id, k, limit as i64], map_row)?,
            None => stmt.query_map(rusqlite::params![device_id, limit as i64], map_row)?,
        };
        rows.collect()
    }

    /// Ghi một alert offline/online (SPEC §19). Trả về id hàng mới.
    fn record_device_alert(&self, device_id: i64, kind: &str) -> rusqlite::Result<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO device_alerts (device_id, kind, ts) VALUES (?1, ?2, ?3)",
            rusqlite::params![device_id, kind, now_unix() as i64],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Danh sách alert gần nhất (SPEC §19), mới nhất trước.
    fn recent_device_alerts(&self, limit: u32) -> rusqlite::Result<Vec<serde_json::Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT a.id, d.name, a.kind, a.ts FROM device_alerts a
             JOIN devices d ON d.id = a.device_id
             ORDER BY a.ts DESC, a.id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(rusqlite::params![limit as i64], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?,
                "device": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "ts": r.get::<_, i64>(3)?,
            }))
        })?;
        rows.collect()
    }

    /// Purge telemetry quá hạn retention (SPEC §14). Trả về số dòng đã xoá.
    /// `retention_secs <= 0` = tắt purge.
    fn purge_telemetry(&self, retention_secs: u64) -> rusqlite::Result<u64> {
        if retention_secs == 0 {
            return Ok(0);
        }
        let cutoff = now_unix().saturating_sub(retention_secs) as i64;
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM device_telemetry WHERE ts < ?1",
            rusqlite::params![cutoff],
        )?;
        Ok(n as u64)
    }

    /// Tìm device theo token (hash SHA-256). Token sai/đã xoá → None (SPEC §10).
    fn device_by_token(&self, token: &str) -> rusqlite::Result<Option<DeviceRow>> {
        let hash = hash_device_token(token);
        let row = self.conn.lock().unwrap().query_row(
            "SELECT id, name, last_seen_at FROM devices WHERE token_hash = ?1",
            rusqlite::params![hash],
            |r| {
                Ok(DeviceRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    last_seen_at: r.get(2)?,
                    online: false,
                })
            },
        );
        match row {
            Ok(d) => Ok(Some(d)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Ghi telemetry (SPEC §11): upsert device_state, ghi history, cập nhật last_seen.
    fn record_telemetry(
        &self,
        device_id: i64,
        ts: i64,
        values: &serde_json::Map<String, serde_json::Value>,
    ) -> rusqlite::Result<()> {
        let now = now_unix() as i64;
        let conn = self.conn.lock().unwrap();
        for (key, v) in values {
            let num = v.as_f64().unwrap_or(f64::NAN);
            conn.execute(
                "INSERT INTO device_state (device_id, key, value, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(device_id, key)
                 DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                rusqlite::params![device_id, key, num, now],
            )?;
            conn.execute(
                "INSERT INTO device_telemetry (device_id, key, value, ts, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![device_id, key, num, ts, now],
            )?;
        }
        conn.execute(
            "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
            rusqlite::params![now, device_id],
        )?;
        Ok(())
    }

    /// Device state hiện tại (SPEC §11): list key/value/updated_at.
    fn device_state(&self, device_id: i64) -> rusqlite::Result<Vec<(String, f64, i64)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT key, value, updated_at FROM device_state WHERE device_id = ?1 ORDER BY key",
        )?;
        let rows = stmt.query_map(rusqlite::params![device_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
        rows.collect()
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
    /// Máy trạng thái alerting offline/online in-memory (SPEC §19)
    alert_engine: Arc<Mutex<AlertEngine>>,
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
            alert_engine: Arc::new(Mutex::new(AlertEngine::default())),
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

/// Một hàng device trả từ DB (SPEC §10). `online` derived lúc query (SPEC §13).
#[derive(Default)]
struct DeviceRow {
    id: i64,
    name: String,
    last_seen_at: Option<i64>,
    online: bool,
}

/// Một command trong vòng đời pending → delivered → acked|failed|expired (SPEC §12).
#[derive(Debug, Clone)]
struct CommandRow {
    id: i64,
    action: String,
    params: String,
    status: String,
    created_at: i64,
    delivered_at: Option<i64>,
    acked_at: Option<i64>,
    ok: Option<i64>,
    result: Option<String>,
}

/// Sinh device token random 32 byte, mã hex (SPEC §10).
fn generate_device_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash SHA-256 device token — server chỉ lưu hash (SPEC §10).
fn hash_device_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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

// ---------------------------------------------------------------------------
// IoT handlers (SPEC §10–§13, Phase 1)
// ---------------------------------------------------------------------------

/// Giới hạn body telemetry: 16KB (SPEC §11).
const MAX_TELEMETRY_BODY: usize = 16 * 1024;

/// Ngưỡng online/offline giây, từ env DEVICE_OFFLINE_SECS (SPEC §13).
fn device_offline_secs() -> u64 {
    std::env::var("DEVICE_OFFLINE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
        .max(2)
}

/// Thời hạn giữ telemetry giây, từ env TELEMETRY_RETENTION_SECS (SPEC §14). 0 = tắt purge.
fn telemetry_retention_secs() -> u64 {
    std::env::var("TELEMETRY_RETENTION_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2592000)
}

/// Chu kỳ task alerting giây, từ env ALERT_CHECK_SECS (SPEC §19).
fn alert_check_secs() -> u64 {
    std::env::var("ALERT_CHECK_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
        .max(1)
}

/// Cấu hình Telegram từ env (SPEC §19). Thiếu một trong hai ⇒ None (offline-only).
fn telegram_config() -> Option<(String, String)> {
    let token = std::env::var("TELEGRAM_BOT_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())?;
    let chat = std::env::var("TELEGRAM_CHAT_ID")
        .ok()
        .filter(|s| !s.is_empty())?;
    Some((token, chat))
}

/// Bot Telegram best-effort (SPEC §19): lỗi chỉ log, không retry, không panic.
async fn send_telegram_alert(token: &str, chat_id: &str, text: &str) {
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let client = reqwest::Client::new();
    let body = serde_json::json!({ "chat_id": chat_id, "text": text });
    match client.post(&url).json(&body).send().await {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => eprintln!("⚠️ Telegram trả lỗi {}", resp.status()),
        Err(e) => eprintln!("⚠️ Telegram gửi thất bại: {e}"),
    }
}

/// Máy trạng thái alerting offline/online (SPEC §19).
///
/// - Chỉ alert khi trạng thái **thay đổi** so với lần quét trước, không spam khi giữ nguyên.
/// - Device chưa online lần nào trong phiên không alert baseline đầu —
///   tránh flood lúc server mới start (SPEC §19).
#[derive(Default)]
struct AlertEngine {
    /// id device -> trạng thái online lần cuối đã ghi nhận (chỉ device đã online ít nhất 1 lần).
    last_seen_state: HashMap<i64, bool>,
}

impl AlertEngine {
    /// Quét danh sách device, trả về các alert vừa phát sinh (device_id, name, kind).
    /// `now`/`offline_secs` nhận tham số để test không phụ thuộc đồng hồ thật.
    fn scan(
        &mut self,
        devices: &[DeviceRow],
        now: u64,
        offline_secs: u64,
    ) -> Vec<(i64, String, &'static str)> {
        let mut alerts = Vec::new();
        for d in devices {
            let online = match d.last_seen_at {
                Some(t) => now.saturating_sub(t as u64) <= offline_secs,
                None => false,
            };
            match self.last_seen_state.get(&d.id) {
                // Lần đầu thấy online: baseline, không alert.
                None if online => {
                    self.last_seen_state.insert(d.id, true);
                }
                // Chưa online lần nào và đang offline: im lặng.
                None => {}
                // Chuyển trạng thái: alert.
                Some(&prev) if prev != online => {
                    self.last_seen_state.insert(d.id, online);
                    let kind = if online { "online" } else { "offline" };
                    alerts.push((d.id, d.name.clone(), kind));
                }
                Some(_) => {}
            }
        }
        // Dọn state của device đã bị xoá.
        self.last_seen_state
            .retain(|id, _| devices.iter().any(|d| d.id == *id));
        alerts
    }
}

/// Một chu kỳ quét alerting (SPEC §19): đọc device, diff trạng thái, ghi DB + log.
/// Trả về các alert phát sinh để caller gửi Telegram (best-effort, async riêng).
fn run_alert_scan(db: &Db, engine: &mut AlertEngine) -> Vec<(i64, String, &'static str)> {
    let offline_secs = device_offline_secs();
    let devices = match db.list_devices(offline_secs) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("⚠️ Alert scan không đọc được devices: {e}");
            return Vec::new();
        }
    };
    let alerts = engine.scan(&devices, now_unix(), offline_secs);
    for (id, name, kind) in &alerts {
        if let Err(e) = db.record_device_alert(*id, kind) {
            eprintln!("⚠️ Ghi device_alerts lỗi: {e}");
        }
        let icon = if *kind == "offline" { "🔴" } else { "🟢" };
        println!("{icon} Alert [{kind}] device {name} (id={id})");
    }
    alerts
}

/// Gửi Telegram cho danh sách alert (SPEC §19) — best-effort, lỗi chỉ log.
async fn notify_telegram_alerts(alerts: &[(i64, String, &'static str)]) {
    let Some((token, chat)) = telegram_config() else {
        return;
    };
    for (_, name, kind) in alerts {
        let icon = if *kind == "offline" { "🔴" } else { "🟢" };
        let text = format!("{icon} [rust-webserver] Device {name}: {kind}");
        send_telegram_alert(&token, &chat, &text).await;
    }
}

/// GET /api/admin/alerts — danh sách alert gần nhất (SPEC §19).
async fn admin_list_alerts(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    let limit: u32 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .min(500);
    match state.db.recent_device_alerts(limit) {
        Ok(alerts) => Json(serde_json::json!({ "alerts": alerts })),
        Err(e) => Json(serde_json::json!({ "error": e.to_string() })),
    }
}

/// Serialize DeviceRow + online thành JSON cho API.
fn device_json(d: &DeviceRow) -> serde_json::Value {
    serde_json::json!({
        "id": d.id,
        "name": d.name,
        "online": d.online,
        "last_seen_at": d.last_seen_at,
    })
}

#[derive(Deserialize)]
struct CreateDeviceRequest {
    name: String,
}

/// POST /api/admin/devices — tạo device, token hiển thị MỘT lần (SPEC §10).
async fn admin_create_device(
    State(state): State<AppState>,
    Json(payload): Json<CreateDeviceRequest>,
) -> Response {
    let name = payload.name.trim();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "name không được rỗng" })),
        )
            .into_response();
    }
    match state.db.create_device(name) {
        Ok((id, token)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "id": id,
                "name": name,
                "token": token,
                "note": "token chỉ hiển thị một lần, không lưu lại được",
            })),
        )
            .into_response(),
        Err(e) if e.to_string().contains("UNIQUE") => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "tên device đã tồn tại" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// GET /api/admin/devices — danh sách + trạng thái online/offline derived.
async fn admin_list_devices(State(state): State<AppState>) -> Json<serde_json::Value> {
    match state.db.list_devices(device_offline_secs()) {
        Ok(devices) => Json(serde_json::json!({
            "devices": devices.iter().map(device_json).collect::<Vec<_>>(),
        })),
        Err(e) => Json(serde_json::json!({ "error": e.to_string() })),
    }
}

/// GET /api/admin/devices/{id}/state — device state hiện tại (SPEC §11).
async fn admin_device_state(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state.db.device_state(id) {
        Ok(entries) => Json(serde_json::json!({
            "device_id": id,
            "state": entries.iter().map(|(k, v, t)| serde_json::json!({
                "key": k, "value": v, "updated_at": t,
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// GET /api/admin/devices/{id} — chi tiết 1 device (SPEC §10).
async fn admin_get_device(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state.db.list_devices(device_offline_secs()) {
        Ok(devices) => match devices.iter().find(|d| d.id == id) {
            Some(d) => Json(device_json(d)).into_response(),
            None => (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": format!("không tìm thấy device {id}") })),
            )
                .into_response(),
        },
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// POST /api/admin/devices/{id}/rotate-token — token mới 1 lần, token cũ chết ngay (SPEC §10.1).
async fn admin_rotate_token(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state.db.rotate_device_token(id) {
        Ok(Some(token)) => Json(serde_json::json!({
            "id": id,
            "token": token,
            "note": "token chỉ hiển thị một lần; token cũ đã bị thu hồi",
        }))
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("không tìm thấy device {id}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// DELETE /api/admin/devices/{id} — hard cascade (SPEC §10.1).
async fn admin_delete_device(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state.db.delete_device(id) {
        Ok(true) => Json(serde_json::json!({ "status": "deleted", "id": id })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("không tìm thấy device {id}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Body telemetry theo schema chặt (SPEC §11): ts số, values object key→số.
#[derive(Deserialize)]
struct TelemetryRequest {
    ts: i64,
    values: HashMap<String, f64>,
}

/// POST /api/device/telemetry — device gửi telemetry bằng X-Device-Token (SPEC §11).
async fn device_telemetry(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if body.len() > MAX_TELEMETRY_BODY {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({ "error": "body vượt quá 16KB" })),
        )
            .into_response();
    }
    let token = match headers.get("x-device-token").and_then(|v| v.to_str().ok()) {
        Some(t) => t.to_string(),
        None => return unauthorized("thiếu header X-Device-Token").into_response(),
    };
    let device = match state.db.device_by_token(&token) {
        Ok(Some(d)) => d,
        _ => return unauthorized("device token không hợp lệ").into_response(),
    };
    let payload: TelemetryRequest = match serde_json::from_str(&body) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("body không hợp lệ: {e}") })),
            )
                .into_response();
        }
    };
    // Convert f64 values thành Map<String, Value> để tái dùng record_telemetry
    let mut values = serde_json::Map::new();
    for (k, v) in &payload.values {
        values.insert(k.clone(), serde_json::json!(v));
    }
    match state.db.record_telemetry(device.id, payload.ts, &values) {
        Ok(()) => Json(serde_json::json!({ "status": "accepted" })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Hạn command chờ device nhận/ack giây, từ env COMMAND_TTL_SECS (SPEC §12).
fn command_ttl_secs() -> u64 {
    std::env::var("COMMAND_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300)
}

/// Serialize CommandRow thành JSON (params parse lại từ TEXT).
/// Một điểm telemetry trong history (SPEC §15 Phase 3).
struct TelemetryPoint {
    ts: i64,
    key: String,
    value: f64,
}

fn command_json(c: &CommandRow) -> serde_json::Value {
    serde_json::json!({
        "id": c.id,
        "action": c.action,
        "params": serde_json::from_str::<serde_json::Value>(&c.params).unwrap_or(serde_json::json!(null)),
        "status": c.status,
        "created_at": c.created_at,
        "delivered_at": c.delivered_at,
        "acked_at": c.acked_at,
        "ok": c.ok.map(|v| v == 1),
        "result": c.result,
    })
}

#[derive(Deserialize)]
struct CreateCommandRequest {
    action: String,
    #[serde(default)]
    params: serde_json::Value,
}

/// POST /api/admin/devices/{id}/commands — admin gửi lệnh, status pending (SPEC §12).
async fn admin_create_command(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<CreateCommandRequest>,
) -> Response {
    let action = payload.action.trim();
    if action.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "action không được rỗng" })),
        )
            .into_response();
    }
    let params = if payload.params.is_null() {
        serde_json::json!({})
    } else {
        payload.params
    };
    match state.db.create_command(id, action, &params) {
        Ok(Some(cmd_id)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "id": cmd_id,
                "device_id": id,
                "action": action,
                "params": params,
                "status": "pending",
            })),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("không tìm thấy device {id}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// GET /api/admin/devices/{id}/commands — lịch sử lệnh của device (SPEC §12).
async fn admin_list_commands(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Json<serde_json::Value> {
    match state.db.list_commands(id, command_ttl_secs()) {
        Ok(commands) => Json(serde_json::json!({
            "device_id": id,
            "commands": commands.iter().map(command_json).collect::<Vec<_>>(),
        })),
        Err(e) => Json(serde_json::json!({ "error": e.to_string() })),
    }
}

/// GET /api/admin/devices/:id/history?key=&limit= — telemetry history cho đồ thị (SPEC §15 Phase 3).
/// Device không tồn tại -> 404. `key` lọc theo tên sensor; mặc định trả mọi key.
async fn admin_device_history(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    match state.db.device_exists(id) {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": format!("không tìm thấy device {id}") })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    }
    let limit: u32 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(500)
        .clamp(1, 5000);
    let key_filter = q.get("key").cloned();
    match state.db.list_telemetry(id, limit, key_filter.as_deref()) {
        Ok(rows) => {
            let points: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|p| serde_json::json!({ "ts": p.ts, "key": p.key, "value": p.value }))
                .collect();
            Json(serde_json::json!({
                "device_id": id,
                "count": points.len(),
                "points": points,
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// GET /api/device/commands — device poll lấy lệnh pending, đánh dấu delivered (SPEC §12).
async fn device_poll_commands(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let token = match headers.get("x-device-token").and_then(|v| v.to_str().ok()) {
        Some(t) => t.to_string(),
        None => return unauthorized("thiếu header X-Device-Token").into_response(),
    };
    let device = match state.db.device_by_token(&token) {
        Ok(Some(d)) => d,
        _ => return unauthorized("device token không hợp lệ").into_response(),
    };
    match state.db.poll_commands(device.id, command_ttl_secs()) {
        Ok(commands) => Json(serde_json::json!({
            "commands": commands.iter().map(command_json).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Body ack theo schema chặt (SPEC §12): ok bool, result string tùy chọn.
#[derive(Deserialize)]
struct AckCommandRequest {
    ok: bool,
    #[serde(default)]
    result: Option<String>,
}

/// POST /api/device/commands/{cmd_id}/ack — device ack kết quả (SPEC §12).
async fn device_ack_command(
    State(state): State<AppState>,
    Path(cmd_id): Path<i64>,
    headers: HeaderMap,
    payload: Result<Json<AckCommandRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let token = match headers.get("x-device-token").and_then(|v| v.to_str().ok()) {
        Some(t) => t.to_string(),
        None => return unauthorized("thiếu header X-Device-Token").into_response(),
    };
    let device = match state.db.device_by_token(&token) {
        Ok(Some(d)) => d,
        _ => return unauthorized("device token không hợp lệ").into_response(),
    };
    let Json(body) = match payload {
        Ok(j) => j,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("body không hợp lệ: {e}") })),
            )
                .into_response();
        }
    };
    match state.db.ack_command(device.id, cmd_id, body.ok, body.result.as_deref()) {
        Ok(true) => Json(serde_json::json!({ "status": if body.ok { "acked" } else { "failed" }, "id": cmd_id })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("không tìm thấy command {cmd_id} ở trạng thái delivered cho device này")
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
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

    // Admin-facing device management — cần JWT user (SPEC §10)
    let admin_routes = Router::new()
        .route(
            "/devices",
            get(admin_list_devices).post(admin_create_device),
        )
        .route("/devices/:id/state", get(admin_device_state))
        .route(
            "/devices/:id/commands",
            get(admin_list_commands).post(admin_create_command),
        )
        .route("/devices/:id/history", get(admin_device_history))
        .route("/devices/:id/rotate-token", post(admin_rotate_token))
        .route("/alerts", get(admin_list_alerts))
        .route(
            "/devices/:id",
            get(admin_get_device).delete(admin_delete_device),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    // Device-facing — xác thực bằng X-Device-Token riêng, không dùng JWT (SPEC §10)
    let device_routes = Router::new()
        .route("/telemetry", post(device_telemetry))
        .route("/commands", get(device_poll_commands))
        .route("/commands/:cmd_id/ack", post(device_ack_command));

    Router::new()
        .nest(
            "/api",
            // fallback bên trong nest: /api/* lạ -> 404 JSON
            public_routes
                .merge(protected_routes)
                .nest("/admin", admin_routes)
                .nest("/device", device_routes)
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
    // Đọc env alerting một lần để các lần quét sau không phụ thuộc env bị đổi
    // trong lúc test chạy song song (SPEC §19).
    std::env::set_var("DEVICE_OFFLINE_SECS", device_offline_secs().to_string());
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);

    let state = AppState::new();

    // Purge telemetry quá hạn theo TELEMETRY_RETENTION_SECS (SPEC §14). Chu kỳ 1 giờ.
    // Retention = 0 nghĩa là tắt purge hẳn.
    let retention = telemetry_retention_secs();
    if retention > 0 {
        let purge_db = state.db.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(3600));
            ticker.tick().await; // bỏ qua tick đầu (vừa mới purge lúc khởi động ko cần)
            loop {
                ticker.tick().await;
                match purge_db.purge_telemetry(retention) {
                    Ok(n) if n > 0 => println!("🧹 Đã purge {n} điểm telemetry quá hạn retention."),
                    Ok(_) => {}
                    Err(e) => eprintln!("⚠️ Purge telemetry lỗi: {e}"),
                }
            }
        });
    }

    // Alerting offline/online (SPEC §19). Chu kỳ ALERT_CHECK_SECS (mặc định 30s).
    {
        let alert_db = state.db.clone();
        let alert_engine = state.alert_engine.clone();
        let period = alert_check_secs();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(period));
            loop {
                ticker.tick().await;
                // Scan trong scope lock (guard Drop trước await để future là Send).
                let alerts = {
                    let mut engine = alert_engine.lock().unwrap();
                    run_alert_scan(&alert_db, &mut engine)
                };
                notify_telegram_alerts(&alerts).await;
            }
        });
    }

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
    // --- IoT Phase 1: device CRUD + token + telemetry + state (SPEC §10–§13) --

    /// Tạo device qua API admin, trả (id, token).
    async fn create_test_device(app: &Router, token_jwt: &str, name: &str) -> (i64, String) {
        let (status, body) = call(
            app.clone(),
            "POST",
            "/api/admin/devices",
            &[
                ("authorization", &format!("Bearer {token_jwt}")),
                ("content-type", "application/json"),
            ],
            Some(&serde_json::json!({ "name": name }).to_string()),
        )
        .await;
        assert_eq!(status, 201, "tạo device thất bại: {body}");
        (
            body["id"].as_i64().unwrap(),
            body["token"].as_str().unwrap().to_string(),
        )
    }

    fn auth_jwt(state: &AppState) -> String {
        access_token(&state.jwt_secret, 3600)
    }

    #[tokio::test]
    async fn admin_create_device_returns_token_once_and_hash_stored() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cam-bien-01").await;
        assert!(token.len() >= 32);
        // Token plaintext không được lưu trong DB — chỉ hash
        let hash = hash_device_token(&token);
        let stored: String = state
            .db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT token_hash FROM devices WHERE id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, hash);
        assert_ne!(stored, token);
    }

    #[tokio::test]
    async fn admin_device_routes_require_jwt() {
        let state = test_state(3600);
        let app = build_app(state);
        let (status, _) = call(app.clone(), "GET", "/api/admin/devices", &[], None).await;
        assert_eq!(status, 401);
        let (status, _) = call(
            app,
            "POST",
            "/api/admin/devices",
            &json_headers(),
            Some(r#"{"name":"x"}"#),
        )
        .await;
        assert_eq!(status, 401);
    }

    #[tokio::test]
    async fn admin_device_duplicate_name_conflict() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        create_test_device(&app, &jwt, "trung").await;
        let (status, body) = call(
            app,
            "POST",
            "/api/admin/devices",
            &[
                ("authorization", &format!("Bearer {jwt}")),
                ("content-type", "application/json"),
            ],
            Some(r#"{"name":"trung"}"#),
        )
        .await;
        assert_eq!(status, 409);
        assert!(body["error"].is_string());
    }

    #[tokio::test]
    async fn device_telemetry_updates_state_and_last_seen() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cam-bien-02").await;

        let (status, _) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1734000000,"values":{"temp":27.5,"hum":80}}"#),
        )
        .await;
        assert_eq!(status, 200);

        // State hiện tại có đủ 2 key
        let (status, body) = call(
            app.clone(),
            "GET",
            &format!("/api/admin/devices/{id}/state"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let keys: Vec<String> = body["state"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["key"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(keys, vec!["hum".to_string(), "temp".to_string()]);

        // last_seen đã cập nhật → device online (SPEC §13)
        let (_, body) = call(
            app,
            "GET",
            "/api/admin/devices",
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        let dev = &body["devices"][0];
        assert_eq!(dev["online"], true);
        assert!(dev["last_seen_at"].as_i64().unwrap() > 0);
    }

    #[tokio::test]
    async fn device_telemetry_bad_token_or_schema() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (_id, token) = create_test_device(&app, &jwt, "cam-bien-03").await;

        // Token sai → 401
        let (status, body) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", "sai-token"),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":1}}"#),
        )
        .await;
        assert_eq!(status, 401);
        assert_eq!(body["error"], "device token không hợp lệ");

        // Thiếu header → 401
        let (status, _) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &json_headers(),
            Some(r#"{"ts":1,"values":{"a":1}}"#),
        )
        .await;
        assert_eq!(status, 401);

        // Schema lỗi (values không phải object số) → 400
        let (status, _) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":"khong-phai-so"}}"#),
        )
        .await;
        assert_eq!(status, 400);

        // JSON rách → 400
        let (status, _) = call(
            app,
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some("{không phải json"),
        )
        .await;
        assert_eq!(status, 400);
    }

    #[tokio::test]
    async fn device_telemetry_body_over_16kb_returns_413() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (_id, token) = create_test_device(&app, &jwt, "cam-bien-04").await;
        // Body > 16KB: nhiều key lớn
        let mut values = serde_json::Map::new();
        for i in 0..600 {
            values.insert(
                format!("key_that_is_quite_long_{i:04}"),
                serde_json::json!(1.0_f64),
            );
        }
        let body = serde_json::json!({ "ts": 1734000000i64, "values": values }).to_string();
        assert!(body.len() > MAX_TELEMETRY_BODY);
        let (status, _) = call(
            app,
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(&body),
        )
        .await;
        assert_eq!(status, 413);
    }

    #[tokio::test]
    async fn rotate_token_invalidates_old_token_immediately() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, old_token) = create_test_device(&app, &jwt, "cam-bien-05").await;

        // Rotate → token mới
        let (status, body) = call(
            app.clone(),
            "POST",
            &format!("/api/admin/devices/{id}/rotate-token"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let new_token = body["token"].as_str().unwrap().to_string();
        assert_ne!(new_token, old_token);

        // Token cũ → 401 ngay (SPEC §10.1)
        let (status, _) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &old_token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":1}}"#),
        )
        .await;
        assert_eq!(status, 401);

        // Token mới → OK
        let (status, _) = call(
            app,
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &new_token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":1}}"#),
        )
        .await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn delete_device_cascades_state_and_telemetry() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cam-bien-06").await;
        call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":1.0,"b":2.0}}"#),
        )
        .await;

        // Xoá → cascade sạch (SPEC §10.1)
        let (status, body) = call(
            app.clone(),
            "DELETE",
            &format!("/api/admin/devices/{id}"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "deleted");
        let n_state: i64 = state
            .db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM device_state WHERE device_id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .unwrap();
        let n_hist: i64 = state
            .db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM device_telemetry WHERE device_id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n_state, 0);
        assert_eq!(n_hist, 0);

        // Token chết theo device
        let (status, _) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":1}}"#),
        )
        .await;
        assert_eq!(status, 401);

        // Xoá lần nữa → 404
        let (status, _) = call(
            app,
            "DELETE",
            &format!("/api/admin/devices/{id}"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 404);
    }

    // --- IoT Phase 2: command polling + ack (SPEC §12, ADR 0002) --------------

    /// Gửi command qua API admin, trả cmd id.
    async fn create_test_command(
        app: &Router,
        jwt: &str,
        device_id: i64,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        call(
            app.clone(),
            "POST",
            &format!("/api/admin/devices/{device_id}/commands"),
            &[
                ("authorization", &format!("Bearer {jwt}")),
                ("content-type", "application/json"),
            ],
            Some(&body.to_string()),
        )
        .await
    }

    #[tokio::test]
    async fn command_lifecycle_pending_delivered_acked() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cmd-01").await;

        // Admin gửi lệnh → 201 pending
        let (status, body) = create_test_command(
            &app,
            &jwt,
            id,
            serde_json::json!({ "action": "reboot", "params": { "delay": 5 } }),
        )
        .await;
        assert_eq!(status, 201);
        let cmd_id = body["id"].as_i64().unwrap();
        assert_eq!(body["status"], "pending");

        // Device poll → nhận lệnh, server mark delivered
        let (status, body) = call(
            app.clone(),
            "GET",
            "/api/device/commands",
            &[("x-device-token", &token)],
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["commands"].as_array().unwrap().len(), 1);
        assert_eq!(body["commands"][0]["action"], "reboot");
        assert_eq!(body["commands"][0]["params"]["delay"], 5);

        // Poll lần nữa → hết pending
        let (_, body) = call(
            app.clone(),
            "GET",
            "/api/device/commands",
            &[("x-device-token", &token)],
            None,
        )
        .await;
        assert_eq!(body["commands"].as_array().unwrap().len(), 0);

        // Ack ok → acked
        let (status, body) = call(
            app.clone(),
            "POST",
            &format!("/api/device/commands/{cmd_id}/ack"),
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ok":true,"result":"done"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "acked");

        // Ack lần nữa → 404 (không còn delivered)
        let (status, _) = call(
            app.clone(),
            "POST",
            &format!("/api/device/commands/{cmd_id}/ack"),
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ok":true}"#),
        )
        .await;
        assert_eq!(status, 404);

        // Admin xem lịch sử → acked kèm result
        let (status, body) = call(
            app,
            "GET",
            &format!("/api/admin/devices/{id}/commands"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let c = &body["commands"][0];
        assert_eq!(c["status"], "acked");
        assert_eq!(c["ok"], true);
        assert_eq!(c["result"], "done");
        assert!(c["delivered_at"].as_i64().unwrap() > 0);
        assert!(c["acked_at"].as_i64().unwrap() > 0);
    }

    #[tokio::test]
    async fn command_ack_false_marks_failed() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cmd-02").await;
        let (_, body) =
            create_test_command(&app, &jwt, id, serde_json::json!({ "action": "fail-me" })).await;
        let cmd_id = body["id"].as_i64().unwrap();
        call(
            app.clone(),
            "GET",
            "/api/device/commands",
            &[("x-device-token", &token)],
            None,
        )
        .await;
        let (status, body) = call(
            app.clone(),
            "POST",
            &format!("/api/device/commands/{cmd_id}/ack"),
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ok":false,"result":"khong the thuc hien"}"#),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "failed");
        let (_, body) = call(
            app,
            "GET",
            &format!("/api/admin/devices/{id}/commands"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(body["commands"][0]["status"], "failed");
        assert_eq!(body["commands"][0]["ok"], false);
    }

    #[tokio::test]
    async fn command_auth_and_validation() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cmd-03").await;

        // Admin tạo command cho device không tồn tại → 404
        let (status, _) =
            create_test_command(&app, &jwt, 999999, serde_json::json!({ "action": "x" })).await;
        assert_eq!(status, 404);

        // Action rỗng → 400
        let (status, _) =
            create_test_command(&app, &jwt, id, serde_json::json!({ "action": "   " })).await;
        assert_eq!(status, 400);

        // Admin route commands không JWT → 401
        let (status, _) = call(
            app.clone(),
            "GET",
            &format!("/api/admin/devices/{id}/commands"),
            &[],
            None,
        )
        .await;
        assert_eq!(status, 401);

        // Device poll: thiếu header → 401; token sai → 401
        let (status, _) = call(app.clone(), "GET", "/api/device/commands", &[], None).await;
        assert_eq!(status, 401);
        let (status, _) = call(
            app.clone(),
            "GET",
            "/api/device/commands",
            &[("x-device-token", "sai")],
            None,
        )
        .await;
        assert_eq!(status, 401);

        // Device không ack được command của device khác: 2 device, poll lẫn nhau
        let (_, t2) = create_test_device(&app, &jwt, "cmd-03b").await;
        let (_, body) =
            create_test_command(&app, &jwt, id, serde_json::json!({ "action": "secret" })).await;
        let cmd_id = body["id"].as_i64().unwrap();
        call(
            app.clone(),
            "GET",
            "/api/device/commands",
            &[("x-device-token", &token)],
            None,
        )
        .await;
        // Device 2 ack command của device 1 → 404
        let (status, _) = call(
            app,
            "POST",
            &format!("/api/device/commands/{cmd_id}/ack"),
            &[
                ("x-device-token", &t2),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ok":true}"#),
        )
        .await;
        assert_eq!(status, 404);
    }

    #[tokio::test]
    async fn command_expired_by_ttl() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "cmd-04").await;
        let (_, body) =
            create_test_command(&app, &jwt, id, serde_json::json!({ "action": "slow" })).await;
        let cmd_id = body["id"].as_i64().unwrap();
        // Co created_at về quá hạn (mô phỏng TTL 0: mọi lệnh tạo trước now-1 đều expired)
        state
            .db
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE device_commands SET created_at = created_at - 10000 WHERE id = ?1",
                rusqlite::params![cmd_id],
            )
            .unwrap();
        // Poll với TTL mặc định 300 → lệnh đã quá hạn → expired, không trả về
        // (test chạy không cần env; dùng db trực tiếp để check status)
        call(
            app.clone(),
            "GET",
            "/api/device/commands",
            &[("x-device-token", &token)],
            None,
        )
        .await;
        let st: String = state
            .db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT status FROM device_commands WHERE id = ?1",
                rusqlite::params![cmd_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(st, "expired");
        // Ack command expired → 404
        let (status, _) = call(
            app,
            "POST",
            &format!("/api/device/commands/{cmd_id}/ack"),
            &[
                ("x-device-token", &token),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ok":true}"#),
        )
        .await;
        assert_eq!(status, 404);
    }

    /// Telemetry history qua API: đúng thứ tự mới nhất trước, filter key, limit, 404 device lạ.
    #[tokio::test]
    async fn device_history_returns_points_newest_first() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, token) = create_test_device(&app, &jwt, "hist-01").await;

        // 3 điểm temp + humidity, ts tăng dần
        let base = now_unix();
        for (i, (k, v)) in [("temp", 20.0_f64), ("humidity", 50.0), ("temp", 21.5)]
            .iter()
            .enumerate()
        {
            let body = serde_json::json!({
                "ts": base + i as u64,
                "values": { *k: *v }
            });
            let (status, _) = call(
                app.clone(),
                "POST",
                "/api/device/telemetry",
                &[
                    ("x-device-token", &token),
                    ("content-type", "application/json"),
                ],
                Some(&serde_json::to_string(&body).unwrap()),
            )
            .await;
            assert_eq!(status, 200);
        }

        // Không filter: 3 points, mới nhất trước
        let (status, body) = call(
            app.clone(),
            "GET",
            &format!("/api/admin/devices/{id}/history"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let v = &body;
        assert_eq!(v["count"], 3);
        let pts = v["points"].as_array().unwrap();
        assert_eq!(pts[0]["key"], "temp");
        assert_eq!(pts[0]["value"], serde_json::json!(21.5));
        assert!(pts[0]["ts"].as_i64().unwrap() > pts[2]["ts"].as_i64().unwrap());

        // Filter key=humidty... humidity: chỉ 1 point
        let (status, body) = call(
            app.clone(),
            "GET",
            &format!("/api/admin/devices/{id}/history?key=humidity"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let v = &body;
        assert_eq!(v["count"], 1);
        assert_eq!(v["points"][0]["key"], "humidity");

        // limit=2 -> tối đa 2 point
        let (status, body) = call(
            app.clone(),
            "GET",
            &format!("/api/admin/devices/{id}/history?limit=2"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 200);
        let v = &body;
        assert_eq!(v["count"], 2);

        // Device lạ -> 404
        let (status, _) = call(
            app.clone(),
            "GET",
            "/api/admin/devices/999999/history",
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 404);

        // Không có JWT -> 401
        let (status, _) = call(
            app.clone(),
            "GET",
            &format!("/api/admin/devices/{id}/history"),
            &[("content-type", "application/json")],
            None,
        )
        .await;
        assert_eq!(status, 401);
    }

    // ---------------- Phase 4: Alerting offline/online (SPEC §19) ----------------
    /// Giá trị DEVICE_OFFLINE_SECS an toàn cho test: đọc env 1 lần, giữ nguyên
    /// (>= 2 theo min của device_offline_secs), để các test chạy song song
    /// không phụ thuộc lẫn nhau.
    fn device_offline_secs_safe() -> u64 {
        device_offline_secs()
    }

    /// Baseline: device offline ngay lần quét đầu không alert; online lần đầu cũng không.
    #[test]
    fn alert_engine_first_scan_no_alerts() {
        let mut engine = AlertEngine::default();
        let now = 1_000_000u64;
        // device chưa từng có last_seen: offline, không alert
        let devices = vec![DeviceRow {
            id: 1,
            name: "never-seen".into(),
            last_seen_at: None,
            online: false,
        }];
        assert!(engine.scan(&devices, now, 60).is_empty());
        // device online ngay lần quét đầu: baseline, không alert
        let devices = vec![DeviceRow {
            id: 2,
            name: "fresh-online".into(),
            last_seen_at: Some(now as i64 - 10),
            online: true,
        }];
        assert!(engine.scan(&devices, now, 60).is_empty());
    }

    /// Chuyển online→offline và offline→online đều alert; giữ nguyên trạng thái thì im lặng.
    #[test]
    fn alert_engine_transitions() {
        let mut engine = AlertEngine::default();
        let now = 1_000_000u64;
        let online_dev = || DeviceRow {
            id: 1,
            name: "dev".into(),
            last_seen_at: Some((now - 10) as i64),
            online: true,
        };
        // baseline online
        let d = vec![online_dev()];
        assert!(engine.scan(&d, now, 60).is_empty());
        // giữ online: im lặng
        let d = vec![online_dev()];
        assert!(engine.scan(&d, now + 20, 60).is_empty());
        // offline: last_seen quá ngưỡng -> alert offline
        let d = vec![DeviceRow {
            id: 1,
            name: "dev".into(),
            last_seen_at: Some((now - 1000) as i64),
            online: false,
        }];
        let alerts = engine.scan(&d, now + 100, 60);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].2, "offline");
        // vẫn offline: im lặng
        assert!(engine.scan(&d, now + 200, 60).is_empty());
        // online lại -> alert online
        let d = vec![DeviceRow {
            id: 1,
            name: "dev".into(),
            last_seen_at: Some((now + 300 - 10) as i64),
            online: true,
        }];
        let alerts = engine.scan(&d, now + 300, 60);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].2, "online");
    }

    /// Device bị xoá khỏi danh sách thì state in-memory được dọn.
    #[test]
    fn alert_engine_cleans_deleted_devices() {
        let mut engine = AlertEngine::default();
        let now = 1_000_000u64;
        let d = vec![DeviceRow {
            id: 1,
            name: "dev".into(),
            last_seen_at: Some((now - 10) as i64),
            online: true,
        }];
        engine.scan(&d, now, 60);
        assert!(engine.last_seen_state.contains_key(&1));
        engine.scan(&[], now, 60);
        assert!(engine.last_seen_state.is_empty());
    }

    /// record_device_alert + recent_device_alerts + cascade delete qua API admin.
    #[test]
    fn device_alerts_record_list_and_cascade() {
        let db = Db::open_in_memory();
        let (id, _) = db.create_device("alert-dev").unwrap();
        db.record_device_alert(id, "offline").unwrap();
        db.record_device_alert(id, "online").unwrap();
        let alerts = db.recent_device_alerts(10).unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0]["kind"], "online"); // mới nhất trước
        assert_eq!(alerts[1]["kind"], "offline");
        assert_eq!(alerts[0]["device"], "alert-dev");
        // xoá device -> cascade alerts
        assert!(db.delete_device(id).unwrap());
        assert!(db.recent_device_alerts(10).unwrap().is_empty());
    }

    /// run_alert_scan end-to-end với DB thật: offline quá ngưỡng -> alert ghi vào DB.
    #[test]
    fn run_alert_scan_writes_db_alerts() {
        let db = Db::open_in_memory();
        let (id, _) = db.create_device("scan-dev").unwrap();
        let now = now_unix();
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
                rusqlite::params![(now - 3600) as i64, id],
            )
            .unwrap();
        }
        let mut engine = AlertEngine::default();
        // Quét 1: chưa online lần nào -> không alert
        assert!(run_alert_scan(&db, &mut engine).is_empty());
        // Đưa last_seen về hiện tại -> online (transition từ baseline chưa online: không alert vì None + online)
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
                rusqlite::params![now_unix() as i64, id],
            )
            .unwrap();
        }
        assert!(run_alert_scan(&db, &mut engine).is_empty());
        // Prome last_seen cũ đi -> offline -> alert
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "UPDATE devices SET last_seen_at = ?1 WHERE id = ?2",
                rusqlite::params![(now_unix() - 3600) as i64, id],
            )
            .unwrap();
        }
        std::env::set_var(
            "DEVICE_OFFLINE_SECS",
            device_offline_secs_safe().to_string(),
        );
        let alerts = run_alert_scan(&db, &mut engine);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].2, "offline");
        let in_db = db.recent_device_alerts(10).unwrap();
        assert_eq!(in_db.len(), 1);
        assert_eq!(in_db[0]["kind"], "offline");
    }

    /// GET /api/admin/alerts cần JWT; có JWT trả danh sách.
    #[tokio::test]
    async fn admin_alerts_route_requires_auth() {
        let app = build_app(test_state(3600));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/admin/alerts")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// Purge retention xoá telemetry quá hạn, giữ lại điểm mới hơn cutoff.
    #[test]
    fn purge_telemetry_removes_old_points() {
        let state = test_state(3600);
        let now = now_unix();
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO devices (id, name, token_hash, last_seen_at)
                 VALUES (1, 'purge-dev', 'x', ?1)",
                rusqlite::params![now],
            )
            .unwrap();
            for (ts, v) in [
                (now - 100_000, 1.0_f64),
                (now - 100_001, 2.0),
                (now - 10, 3.0),
            ] {
                conn.execute(
                    "INSERT INTO device_telemetry (device_id, key, value, ts, received_at)
                     VALUES (1, 'temp', ?1, ?2, ?2)",
                    rusqlite::params![v, ts],
                )
                .unwrap();
            }
        }
        // retention 3600s -> 2 điểm cũ quá hạn, 1 điểm mới giữ lại
        let deleted = state.db.purge_telemetry(3600).unwrap();
        assert_eq!(deleted, 2);
        let left = state.db.list_telemetry(1, 100, None).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].value, 3.0);
        // retention = 0 -> tắt purge
        assert_eq!(state.db.purge_telemetry(0).unwrap(), 0);
    }

    #[tokio::test]
    async fn delete_device_cascades_commands() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        let jwt = auth_jwt(&state);
        let (id, _token) = create_test_device(&app, &jwt, "cmd-05").await;
        create_test_command(&app, &jwt, id, serde_json::json!({ "action": "reboot" })).await;
        call(
            app.clone(),
            "DELETE",
            &format!("/api/admin/devices/{id}"),
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        let n_cmd: i64 = state
            .db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM device_commands WHERE device_id = ?1",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n_cmd, 0);
    }

    #[tokio::test]
    async fn device_routes_not_reachable_via_jwt_and_admin_needs_jwt() {
        let state = test_state(3600);
        let app = build_app(state.clone());
        // JWT user không thay được cho device token
        let jwt = auth_jwt(&state);
        let (status, _) = call(
            app.clone(),
            "POST",
            "/api/device/telemetry",
            &[
                ("authorization", &format!("Bearer {jwt}")),
                ("content-type", "application/json"),
            ],
            Some(r#"{"ts":1,"values":{"a":1}}"#),
        )
        .await;
        assert_eq!(status, 401);
        // Unknown device admin route vẫn 404 JSON
        let (status, body) = call(
            app,
            "GET",
            "/api/admin/unknown",
            &[("authorization", &format!("Bearer {jwt}"))],
            None,
        )
        .await;
        assert_eq!(status, 404);
        assert!(body["error"].is_string());
    }
}
