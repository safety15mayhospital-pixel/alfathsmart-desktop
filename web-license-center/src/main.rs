use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::VecDeque,
    env,
    fs,
    net::SocketAddr,
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
use tower_http::{
    services::ServeDir,
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};

const PRODUCT_ID: &str = "MIZAN-ERP-24";
const SESSION_COOKIE: &str = "alfath_session";
const SESSION_SECONDS: i64 = 8 * 60 * 60;
const MAX_LICENSE_DAYS: u32 = 3650;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
struct AppState {
    signing_key: Arc<SigningKey>,
    public_key_b64: Arc<String>,
    admin_password_hash: Arc<String>,
    session_secret: Arc<Vec<u8>>,
    public_url: Arc<String>,
    db: Arc<Mutex<Connection>>,
    failed_logins: Arc<Mutex<VecDeque<Instant>>>,
}

#[derive(Deserialize)]
struct LoginRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueLicenseRequest {
    customer_name: String,
    hwid: String,
    days: u32,
    tier: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuedLicense {
    token: String,
    license_id: String,
    expires_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LicenseRow {
    license_id: String,
    customer_name: String,
    hwid: String,
    tier: String,
    issued_at: i64,
    expires_at: Option<i64>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Serialize)]
struct LicensePayload {
    schema: u32,
    product: String,
    license_id: String,
    hwid: String,
    issued_at: i64,
    expires_at: Option<i64>,
    tier: String,
}

fn read_setting(name: &str, file_name: &str) -> Result<String, String> {
    if let Ok(path) = env::var(file_name) {
        let value = fs::read_to_string(&path)
            .map_err(|e| format!("Cannot read secret file configured by {file_name}: {e}"))?;
        if !value.trim().is_empty() {
            return Ok(value.trim().to_string());
        }
    }
    env::var(name)
        .map(|value| value.trim().to_string())
        .map_err(|_| format!("Required secret is missing: set {file_name} or {name}"))
}

fn load_state() -> Result<AppState, String> {
    let mut seed_b64 = read_setting("LICENSE_SIGNING_SEED_BASE64", "LICENSE_SIGNING_SEED_FILE")?;
    let expected_public_b64 = read_setting("LICENSE_PUBLIC_KEY_BASE64", "LICENSE_PUBLIC_KEY_FILE")?;
    let admin_hash = read_setting("LICENSE_CENTER_ADMIN_PASSWORD_HASH", "LICENSE_CENTER_ADMIN_PASSWORD_HASH_FILE")?;
    let session_b64 = read_setting("LICENSE_CENTER_SESSION_KEY_BASE64", "LICENSE_CENTER_SESSION_KEY_FILE")?;
    let public_url = env::var("LICENSE_CENTER_PUBLIC_URL")
        .map_err(|_| "Set LICENSE_CENTER_PUBLIC_URL to the exact HTTPS origin, without a trailing slash.".to_string())?
        .trim()
        .trim_end_matches('/')
        .to_string();

    let origin_host = public_url.strip_prefix("https://").unwrap_or("");
    if origin_host.is_empty()
        || origin_host.contains('/')
        || origin_host.contains('?')
        || origin_host.contains('#')
        || origin_host.contains('@')
        || origin_host.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("LICENSE_CENTER_PUBLIC_URL must be an HTTPS origin only, without a path or credentials.".into());
    }

    let mut seed_vec = B64.decode(&seed_b64).map_err(|_| "LICENSE_SIGNING_SEED_BASE64 is not valid Base64.".to_string())?;
    seed_b64.zeroize();
    let mut seed: [u8; 32] = seed_vec.as_slice().try_into()
        .map_err(|_| "The Ed25519 license signing seed must decode to exactly 32 bytes.".to_string())?;
    seed_vec.zeroize();
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);

    let derived_public_bytes = signing_key.verifying_key().to_bytes();
    let expected_public = B64.decode(expected_public_b64).map_err(|_| "LICENSE_PUBLIC_KEY_BASE64 is not valid Base64.".to_string())?;
    if expected_public.len() != 32 || expected_public.as_slice().ct_eq(derived_public_bytes.as_slice()).unwrap_u8() != 1 {
        return Err("The configured license signing seed does not match LICENSE_PUBLIC_KEY_BASE64. Refusing to start.".into());
    }
    let derived_public = B64.encode(derived_public_bytes);

    let session_secret = B64.decode(session_b64).map_err(|_| "The session key is not valid Base64.".to_string())?;
    if session_secret.len() < 32 {
        return Err("The session key must contain at least 32 random bytes.".into());
    }
    PasswordHash::new(&admin_hash).map_err(|_| "The admin password hash is not a valid Argon2 PHC string.".to_string())?;

    let db_path = env::var("LICENSE_CENTER_DB_PATH").unwrap_or_else(|_| "/data/licenses.sqlite3".into());
    if let Some(parent) = Path::new(&db_path).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Cannot create database directory: {e}"))?;
    }
    let db = Connection::open(&db_path).map_err(|e| format!("Cannot open license database: {e}"))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS issued_licenses (
             license_id TEXT PRIMARY KEY,
             customer_name TEXT NOT NULL,
             hwid TEXT NOT NULL,
             tier TEXT NOT NULL,
             issued_at INTEGER NOT NULL,
             expires_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_issued_licenses_hwid ON issued_licenses(hwid);
         CREATE INDEX IF NOT EXISTS idx_issued_licenses_issued_at ON issued_licenses(issued_at DESC);"
    ).map_err(|e| format!("Cannot initialize license database: {e}"))?;

    Ok(AppState {
        signing_key: Arc::new(signing_key),
        public_key_b64: Arc::new(derived_public),
        admin_password_hash: Arc::new(admin_hash),
        session_secret: Arc::new(session_secret),
        public_url: Arc::new(public_url),
        db: Arc::new(Mutex::new(db)),
        failed_logins: Arc::new(Mutex::new(VecDeque::new())),
    })
}

fn unix_now() -> Result<i64, String> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "The server clock is earlier than the Unix epoch.".into())
}

fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: message.into() })).into_response()
}

fn request_origin_is_valid(headers: &HeaderMap, expected: &str) -> bool {
    headers.get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(|origin| origin == expected)
        .unwrap_or(false)
}

fn has_ajax_header(headers: &HeaderMap) -> bool {
    headers.get("x-requested-with")
        .and_then(|value| value.to_str().ok()) == Some("XMLHttpRequest")
}

fn make_session_cookie(state: &AppState) -> Result<String, String> {
    let expires = unix_now()? + SESSION_SECONDS;
    let mut nonce_bytes = [0u8; 16];
    OsRng.try_fill_bytes(&mut nonce_bytes).map_err(|_| "Could not generate a secure session nonce.".to_string())?;
    let nonce = hex::encode(nonce_bytes);
    let payload = format!("{expires}.{nonce}");
    let mut mac = HmacSha256::new_from_slice(&state.session_secret)
        .map_err(|_| "Invalid session signing key.".to_string())?;
    mac.update(payload.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{SESSION_COOKIE}={payload}.{signature}; Path=/; Max-Age={SESSION_SECONDS}; HttpOnly; Secure; SameSite=Strict"))
}

fn valid_session(headers: &HeaderMap, state: &AppState) -> bool {
    let Some(cookie_header) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(raw) = cookie_header.split(';').map(str::trim)
        .find_map(|part| part.strip_prefix(&format!("{SESSION_COOKIE}="))) else {
        return false;
    };
    let mut parts = raw.split('.');
    let (Some(expires_text), Some(nonce), Some(signature_text), None) =
        (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let Ok(expires) = expires_text.parse::<i64>() else { return false; };
    if expires < unix_now().unwrap_or(i64::MAX) || expires > unix_now().unwrap_or(i64::MAX) + SESSION_SECONDS + 60 {
        return false;
    }
    if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(signature) = URL_SAFE_NO_PAD.decode(signature_text) else { return false; };
    let payload = format!("{expires_text}.{nonce}");
    let Ok(mut mac) = HmacSha256::new_from_slice(&state.session_secret) else { return false; };
    mac.update(payload.as_bytes());
    mac.verify_slice(&signature).is_ok()
}

fn login_allowed(state: &AppState) -> bool {
    let Ok(mut failures) = state.failed_logins.lock() else { return false; };
    let cutoff = Instant::now() - Duration::from_secs(15 * 60);
    while failures.front().map(|time| *time < cutoff).unwrap_or(false) {
        failures.pop_front();
    }
    failures.len() < 5
}

fn record_login_failure(state: &AppState) {
    if let Ok(mut failures) = state.failed_logins.lock() {
        failures.push_back(Instant::now());
    }
}

fn verify_admin_password(password: &str, encoded_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(encoded_hash) else { return false; };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok()
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({"ok": true})))
}

async fn login(State(state): State<AppState>, headers: HeaderMap, Json(mut input): Json<LoginRequest>) -> Response {
    if !request_origin_is_valid(&headers, &state.public_url) || !has_ajax_header(&headers) {
        return api_error(StatusCode::FORBIDDEN, "Invalid request origin.");
    }
    if !login_allowed(&state) {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "Too many failed sign-in attempts. Try again in 15 minutes.");
    }
    let password_valid = verify_admin_password(&input.password, &state.admin_password_hash);
    input.password.zeroize();
    if !password_valid {
        record_login_failure(&state);
        return api_error(StatusCode::UNAUTHORIZED, "كلمة المرور غير صحيحة.");
    }
    if let Ok(mut failures) = state.failed_logins.lock() {
        failures.clear();
    }
    let cookie = match make_session_cookie(&state) {
        Ok(value) => value,
        Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let mut response = Json(serde_json::json!({"ok": true})).into_response();
    match HeaderValue::from_str(&cookie) {
        Ok(value) => { response.headers_mut().insert(header::SET_COOKIE, value); }
        Err(_) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "Could not create secure session cookie."),
    }
    response
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !valid_session(&headers, &state) {
        return api_error(StatusCode::UNAUTHORIZED, "انتهت الجلسة. سجّل الدخول مرة أخرى.");
    }
    if !request_origin_is_valid(&headers, &state.public_url) || !has_ajax_header(&headers) {
        return api_error(StatusCode::FORBIDDEN, "Invalid request origin.");
    }
    let mut response = Json(serde_json::json!({"ok": true})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("alfath_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"),
    );
    response
}

async fn status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !valid_session(&headers, &state) {
        return api_error(StatusCode::UNAUTHORIZED, "يلزم تسجيل الدخول.");
    }
    Json(serde_json::json!({
        "ok": true,
        "product": PRODUCT_ID,
        "publicKey": state.public_key_b64.as_str(),
        "database": "ready"
    })).into_response()
}

fn valid_hwid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 38
        && bytes.starts_with(b"EG-HW-")
        && bytes[6..].iter().all(u8::is_ascii_hexdigit)
}

fn create_customer_token(key: &SigningKey, payload: &LicensePayload) -> Result<String, String> {
    let bytes = serde_json::to_vec(payload).map_err(|e| format!("Cannot serialize license payload: {e}"))?;
    let signature = key.sign(&bytes);
    Ok(format!("{}.{}", B64.encode(bytes), B64.encode(signature.to_bytes())))
}

async fn issue_license(State(state): State<AppState>, headers: HeaderMap, Json(input): Json<IssueLicenseRequest>) -> Response {
    if !valid_session(&headers, &state) {
        return api_error(StatusCode::UNAUTHORIZED, "يلزم تسجيل الدخول.");
    }
    if !request_origin_is_valid(&headers, &state.public_url) || !has_ajax_header(&headers) {
        return api_error(StatusCode::FORBIDDEN, "Invalid request origin.");
    }

    let customer_name = input.customer_name.trim();
    let hwid = input.hwid.trim().to_ascii_uppercase();
    let tier = input.tier.trim().to_ascii_lowercase();
    if customer_name.is_empty() || customer_name.len() > 200 || customer_name.chars().any(char::is_control) {
        return api_error(StatusCode::BAD_REQUEST, "اكتب اسم العميل بحد أقصى 200 حرف.");
    }
    if !valid_hwid(&hwid) {
        return api_error(StatusCode::BAD_REQUEST, "بصمة العميل غير صحيحة. استخدم البصمة المنسوخة من برنامج العميل.");
    }
    if input.days > MAX_LICENSE_DAYS {
        return api_error(StatusCode::BAD_REQUEST, "مدة الترخيص تتجاوز الحد المسموح (3650 يومًا).");
    }
    if !matches!(tier.as_str(), "starter" | "business" | "enterprise" | "custom") {
        return api_error(StatusCode::BAD_REQUEST, "باقة الترخيص غير معروفة.");
    }

    let issued_at = match unix_now() {
        Ok(value) => value,
        Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, error),
    };
    let expires_at = if input.days == 0 {
        None
    } else {
        match issued_at.checked_add((input.days as i64) * 86_400) {
            Some(value) => Some(value),
            None => return api_error(StatusCode::BAD_REQUEST, "تاريخ انتهاء الترخيص خارج النطاق."),
        }
    };

    let mut nonce = [0u8; 6];
    if OsRng.try_fill_bytes(&mut nonce).is_err() {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "تعذر إنشاء رقم ترخيص آمن.");
    }
    let license_id = format!("MZN-{issued_at}-{}", hex::encode_upper(nonce));
    let payload = LicensePayload {
        schema: 1,
        product: PRODUCT_ID.into(),
        license_id: license_id.clone(),
        hwid: hwid.clone(),
        issued_at,
        expires_at,
        tier: tier.clone(),
    };
    let token = match create_customer_token(&state.signing_key, &payload) {
        Ok(value) => value,
        Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, error),
    };

    let db = match state.db.lock() {
        Ok(value) => value,
        Err(_) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "قاعدة بيانات التراخيص غير متاحة."),
    };
    if let Err(error) = db.execute(
        "INSERT INTO issued_licenses (license_id, customer_name, hwid, tier, issued_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![license_id, customer_name, hwid, tier, issued_at, expires_at],
    ) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("تعذر حفظ سجل الترخيص: {error}"));
    }
    Json(IssuedLicense { token, license_id, expires_at }).into_response()
}

async fn list_licenses(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !valid_session(&headers, &state) {
        return api_error(StatusCode::UNAUTHORIZED, "يلزم تسجيل الدخول.");
    }
    let db = match state.db.lock() {
        Ok(value) => value,
        Err(_) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, "قاعدة بيانات التراخيص غير متاحة."),
    };
    let mut statement = match db.prepare(
        "SELECT license_id, customer_name, hwid, tier, issued_at, expires_at FROM issued_licenses ORDER BY issued_at DESC LIMIT 500"
    ) {
        Ok(value) => value,
        Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("تعذر قراءة سجل التراخيص: {error}")),
    };
    let rows = match statement.query_map([], |row| {
        Ok(LicenseRow {
            license_id: row.get(0)?,
            customer_name: row.get(1)?,
            hwid: row.get(2)?,
            tier: row.get(3)?,
            issued_at: row.get(4)?,
            expires_at: row.get(5)?,
        })
    }) {
        Ok(value) => value,
        Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("تعذر قراءة سجل التراخيص: {error}")),
    };
    let mut licenses = Vec::new();
    for row in rows {
        match row {
            Ok(value) => licenses.push(value),
            Err(error) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("سجل التراخيص غير قابل للقراءة: {error}")),
        }
    }
    Json(serde_json::json!({"licenses": licenses})).into_response()
}

fn run_setup_command(command: &str) -> Result<(), String> {
    match command {
        "generate-key" => {
            let mut seed = [0u8; 32];
            OsRng.try_fill_bytes(&mut seed).map_err(|_| "Could not generate cryptographic randomness.".to_string())?;
            let signing_key = SigningKey::from_bytes(&seed);
            println!("LICENSE_SIGNING_SEED_BASE64={}", B64.encode(seed));
            println!("LICENSE_PUBLIC_KEY_BASE64={}", B64.encode(signing_key.verifying_key().to_bytes()));
            seed.fill(0);
            eprintln!("احفظ البذرة الخاصة في مدير أسرار الخادم فقط. لا ترسلها ولا تضعها في المستودع.");
            Ok(())
        }
        "hash-password" => {
            let mut password = rpassword::prompt_password("كلمة مرور دخول مركز التفعيل: ")
                .map_err(|e| format!("تعذر قراءة كلمة المرور: {e}"))?;
            if password.len() < 14 {
                return Err("يجب أن تكون كلمة المرور 14 حرفًا على الأقل.".into());
            }
            let salt = SaltString::generate(&mut OsRng);
            let hash = Argon2::default().hash_password(password.as_bytes(), &salt)
                .map_err(|e| format!("تعذر تشفير كلمة المرور: {e}"))?;
            println!("{hash}");
            password.zeroize();
            Ok(())
        }
        _ => Err("Unknown command. Use generate-key, hash-password, or serve.".into()),
    }
}

#[tokio::main]
async fn main() {
    let command = env::args().nth(1).unwrap_or_else(|| "serve".into());
    if command != "serve" {
        if let Err(error) = run_setup_command(&command) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }

    let state = match load_state() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("License Center startup refused: {error}");
            std::process::exit(1);
        }
    };

    let app = Router::new()
        .route("/healthz", get(health))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/status", get(status))
        .route("/api/licenses", get(list_licenses).post(issue_license))
        .fallback_service(ServeDir::new("web").append_index_html_on_directories(true))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let address: SocketAddr = env::var("BIND_ADDRESS")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .unwrap_or_else(|_| {
            eprintln!("BIND_ADDRESS is invalid.");
            std::process::exit(1);
        });

    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Cannot bind web server: {error}");
            std::process::exit(1);
        }
    };
    eprintln!("Private AlFathSmart License Center listening on {address}");
    if let Err(error) = axum::serve(listener, app).await {
        eprintln!("Web server stopped: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_only_customer_hardware_ids() {
        assert!(valid_hwid("EG-HW-0123456789ABCDEF0123456789ABCDEF"));
        assert!(!valid_hwid("EG-HW-0123456789ABCDEF"));
        assert!(!valid_hwid("EG-HW-0123456789ABCDEF0123456789ABCDEFG"));
    }

    #[test]
    fn license_token_matches_customer_payload_and_two_part_format() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let payload = LicensePayload {
            schema: 1,
            product: PRODUCT_ID.into(),
            license_id: "MZN-1700000000-AABBCCDDEEFF".into(),
            hwid: "EG-HW-0123456789ABCDEF0123456789ABCDEF".into(),
            issued_at: 1_700_000_000,
            expires_at: Some(1_700_086_400),
            tier: "business".into(),
        };
        let token = create_customer_token(&key, &payload).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 2);
        let bytes = B64.decode(parts[0]).unwrap();
        let signature = B64.decode(parts[1]).unwrap();
        let signature_array: [u8; 64] = signature.as_slice().try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&signature_array);
        key.verifying_key().verify_strict(&bytes, &signature).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["product"], PRODUCT_ID);
        assert_eq!(json["hwid"], "EG-HW-0123456789ABCDEF0123456789ABCDEF");
        assert_eq!(json["tier"], "business");
        assert_eq!(json["schema"], 1);
        assert!(json.get("customer_name").is_none());
    }

    #[test]
    fn session_cookie_is_signed_and_rejects_modified_values() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let db = Connection::open_in_memory().unwrap();
        let state = AppState {
            signing_key: Arc::new(signing_key),
            public_key_b64: Arc::new(String::new()),
            admin_password_hash: Arc::new(String::new()),
            session_secret: Arc::new(vec![42u8; 32]),
            public_url: Arc::new("https://licenses.example.com".into()),
            db: Arc::new(Mutex::new(db)),
            failed_logins: Arc::new(Mutex::new(VecDeque::new())),
        };

        let cookie = make_session_cookie(&state).unwrap();
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("SameSite=Strict"));

        let cookie_pair = cookie.split(';').next().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(cookie_pair).unwrap());
        assert!(valid_session(&headers, &state));

        let mut parts = cookie_pair.splitn(2, '=');
        let name = parts.next().unwrap();
        let value = parts.next().unwrap();
        let mut tampered = value.to_string();
        tampered.push('x');
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{name}={tampered}")).unwrap(),
        );
        assert!(!valid_session(&headers, &state));
    }

    #[test]
    fn session_signature_rejects_tampering() {
        let secret = vec![42u8; 32];
        let payload = "1760000000.0123456789abcdef0123456789abcdef";
        let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
        mac.update(payload.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let mut verify = HmacSha256::new_from_slice(&secret).unwrap();
        verify.update(payload.as_bytes());
        assert!(verify.verify_slice(&URL_SAFE_NO_PAD.decode(&signature).unwrap()).is_ok());
        let mut tampered = HmacSha256::new_from_slice(&secret).unwrap();
        tampered.update(format!("{payload}x").as_bytes());
        assert!(tampered.verify_slice(&URL_SAFE_NO_PAD.decode(&signature).unwrap()).is_err());
    }
}
