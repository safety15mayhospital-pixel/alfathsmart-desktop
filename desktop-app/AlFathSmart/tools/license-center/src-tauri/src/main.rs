#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use tauri::{AppHandle, Manager};

const PRODUCT_ID: &str = "MIZAN-ERP-24";
const KEY_FILE: &str = "vendor-signing-key.dpapi";
const HISTORY_FILE: &str = "licenses-issued.jsonl";
const DPAPI_ENTROPY: &[u8] = b"ALFATHSMART|vendor-signing-key|Ed25519|v1";
const MAX_CUSTOMER_NAME: usize = 200;
const MAX_LICENSE_DAYS: u32 = 3650;

#[derive(Debug, Serialize, Deserialize)]
struct StoredKey {
    schema: u32,
    public_key_b64: String,
    seed_b64: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CenterStatus {
    ready: bool,
    public_key: String,
    storage_note: String,
    history: Vec<HistoryRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryRow {
    license_id: String,
    customer_name: String,
    hwid: String,
    tier: String,
    expires_at: Option<i64>,
}

#[derive(Debug, Serialize)]
struct LicensePayload {
    schema: u32,
    product: String,
    license_id: String,
    hwid: String,
    issued_at: i64,
    expires_at: Option<i64>,
    tier: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuedLicense {
    token: String,
    license_id: String,
    expires_at: Option<i64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedEnvelope {
    payload_b64: String,
    signature_b64: String,
    algorithm: String,
    product: String,
}

#[derive(Debug, Serialize)]
struct UpdateManifestPayload {
    schema: u32,
    kind: String,
    product: String,
    channel: String,
    version: String,
    min_supported_version: Option<String>,
    mandatory: bool,
    issued_at: i64,
    notes: String,
    target_hwids: Vec<String>,
    download_url: String,
    sha256: String,
}

#[derive(Debug, Serialize)]
struct RevocationListPayload {
    schema: u32,
    kind: String,
    product: String,
    issued_at: i64,
    revoked_license_ids: Vec<String>,
    reason: String,
}

fn now_unix() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .map_err(|_| "ساعة Windows غير صحيحة.".to_string())
}

fn app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir()
        .map_err(|error| format!("تعذر تحديد مجلد بيانات مركز التفعيل: {error}"))?;
    fs::create_dir_all(&dir)
        .map_err(|error| format!("تعذر إنشاء مجلد بيانات مركز التفعيل: {error}"))?;
    Ok(dir)
}

#[cfg(windows)]
fn protect_secret(plain: &[u8]) -> Result<Vec<u8>, String> {
    use windows_dpapi::{encrypt_data, Scope};
    encrypt_data(plain, Scope::User, Some(DPAPI_ENTROPY))
        .map_err(|error| format!("فشل تشفير مفتاح الشركة باستخدام Windows DPAPI: {error}"))
}

#[cfg(not(windows))]
fn protect_secret(_plain: &[u8]) -> Result<Vec<u8>, String> {
    Err("إصدار مفاتيح الشركة متاح على Windows فقط.".into())
}

#[cfg(windows)]
fn unprotect_secret(cipher: &[u8]) -> Result<Vec<u8>, String> {
    use windows_dpapi::{decrypt_data, Scope};
    decrypt_data(cipher, Scope::User, Some(DPAPI_ENTROPY))
        .map_err(|_| "تعذر فك حماية مفتاح الشركة؛ استخدم حساب Windows الأصلي والجهاز الأصلي.".to_string())
}

#[cfg(not(windows))]
fn unprotect_secret(_cipher: &[u8]) -> Result<Vec<u8>, String> {
    Err("قراءة مفاتيح الشركة متاحة على Windows فقط.".into())
}

fn key_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app_data_dir(app)?.join(KEY_FILE))
}

fn load_signing_key(app: &AppHandle) -> Result<Option<SigningKey>, String> {
    let path = key_path(app)?;
    if !path.exists() {
        return Ok(None);
    }

    let protected = fs::read(&path)
        .map_err(|error| format!("تعذر قراءة ملف مفتاح الشركة المحمي: {error}"))?;
    if protected.is_empty() {
        return Err("ملف مفتاح الشركة موجود لكنه فارغ؛ تم منع إنشاء مفتاح بديل.".into());
    }
    let plain = unprotect_secret(&protected)?;
    let stored: StoredKey = serde_json::from_slice(&plain)
        .map_err(|_| "ملف مفتاح الشركة المحمي تالف؛ تم منع استبداله تلقائيًا.".to_string())?;
    if stored.schema != 1 {
        return Err("إصدار ملف مفتاح الشركة غير مدعوم؛ لا تنشئ زوج مفاتيح جديدًا.".into());
    }

    let seed_vec = B64.decode(&stored.seed_b64)
        .map_err(|_| "بذرة مفتاح الشركة المخزنة تالفة.".to_string())?;
    let seed: [u8; 32] = seed_vec.as_slice().try_into()
        .map_err(|_| "طول بذرة مفتاح الشركة غير صحيح.".to_string())?;
    let signing_key = SigningKey::from_bytes(&seed);
    let derived_public = B64.encode(signing_key.verifying_key().to_bytes());
    if derived_public != stored.public_key_b64 {
        return Err("المفتاح العام لا يطابق المفتاح الخاص المحمي؛ تم إيقاف الإصدار لحماية التراخيص السابقة.".into());
    }
    Ok(Some(signing_key))
}

fn load_history(dir: &PathBuf) -> Result<Vec<HistoryRow>, String> {
    let path = dir.join(HISTORY_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = fs::File::open(&path)
        .map_err(|error| format!("تعذر فتح سجل التراخيص: {error}"))?;
    let mut rows = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|error| format!("تعذر قراءة سجل التراخيص عند السطر {}: {error}", index + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let row: HistoryRow = serde_json::from_str(&line)
            .map_err(|_| format!("سجل التراخيص تالف عند السطر {}؛ لم يتم تجاهل السجل.", index + 1))?;
        rows.push(row);
    }
    rows.reverse();
    Ok(rows)
}

fn validate_hwid(hwid: &str) -> bool {
    hwid.len() == 38
        && hwid.starts_with("EG-HW-")
        && hwid[6..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_version(value: &str) -> bool {
    let core = value.split('-').next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn sign_envelope<T: Serialize>(key: &SigningKey, payload: &T) -> Result<SignedEnvelope, String> {
    let payload_bytes = serde_json::to_vec(payload)
        .map_err(|error| format!("تعذر تجهيز بيانات التوقيع: {error}"))?;
    let signature = key.sign(&payload_bytes);
    Ok(SignedEnvelope {
        payload_b64: B64.encode(payload_bytes),
        signature_b64: B64.encode(signature.to_bytes()),
        algorithm: "Ed25519".into(),
        product: PRODUCT_ID.into(),
    })
}

#[tauri::command]
fn get_center_status(app: AppHandle) -> Result<CenterStatus, String> {
    let dir = app_data_dir(&app)?;
    let history = load_history(&dir)?;
    let key_path = dir.join(KEY_FILE);
    let key = load_signing_key(&app)?;

    let (ready, public_key, storage_note) = match key {
        Some(signing_key) => (
            true,
            B64.encode(signing_key.verifying_key().to_bytes()),
            "مفتاح الشركة موجود ومطابق؛ المفتاح الخاص محمي بـ Windows DPAPI.".to_string(),
        ),
        None if !history.is_empty() => (
            false,
            String::new(),
            "حالة تخزين المفاتيح غير مكتملة: يوجد سجل تراخيص سابق ولا يوجد مفتاح الشركة. لا تنشئ مفتاحًا جديدًا؛ استعد النسخة الأصلية.".to_string(),
        ),
        None if key_path.exists() => (
            false,
            String::new(),
            "حالة تخزين المفاتيح غير مكتملة؛ لا تنشئ مفتاحًا بديلًا.".to_string(),
        ),
        None => (
            false,
            String::new(),
            "لم يتم إنشاء زوج مفاتيح الشركة على هذا الجهاز بعد.".to_string(),
        ),
    };

    Ok(CenterStatus { ready, public_key, storage_note, history })
}

#[tauri::command]
fn generate_vendor_keys(app: AppHandle) -> Result<String, String> {
    let dir = app_data_dir(&app)?;
    let path = dir.join(KEY_FILE);
    if path.exists() {
        return Err("ملف مفتاح الشركة موجود بالفعل. لن يتم استبداله أو تدويره تلقائيًا.".into());
    }
    let history_path = dir.join(HISTORY_FILE);
    if history_path.exists() && fs::metadata(&history_path).map(|m| m.len() > 0).unwrap_or(true) {
        return Err("يوجد سجل تراخيص سابق بدون ملف المفتاح؛ إنشاء مفتاح جديد سيبطل التراخيص السابقة. استعد المفتاح الأصلي أولًا.".into());
    }

    let mut seed = [0u8; 32];
    OsRng.try_fill_bytes(&mut seed)
        .map_err(|_| "تعذر توليد عشوائية آمنة لمفتاح الشركة.".to_string())?;
    let signing_key = SigningKey::from_bytes(&seed);
    let public_key_b64 = B64.encode(signing_key.verifying_key().to_bytes());
    let stored = StoredKey {
        schema: 1,
        public_key_b64: public_key_b64.clone(),
        seed_b64: B64.encode(seed),
    };
    seed.fill(0);

    let plain = serde_json::to_vec(&stored)
        .map_err(|error| format!("تعذر تجهيز تخزين مفتاح الشركة: {error}"))?;
    let protected = protect_secret(&plain)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(&path)
        .map_err(|error| format!("تعذر إنشاء ملف المفتاح دون استبدال ملف موجود: {error}"))?;
    file.write_all(&protected)
        .map_err(|error| format!("تعذر حفظ ملف المفتاح المحمي: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("تعذر تثبيت ملف المفتاح المحمي على القرص: {error}"))?;

    // Reload and verify the persisted key before reporting success.
    let persisted = load_signing_key(&app)?
        .ok_or_else(|| "لم يتم العثور على المفتاح بعد الحفظ.".to_string())?;
    if B64.encode(persisted.verifying_key().to_bytes()) != public_key_b64 {
        return Err("فشل التحقق من المفتاح المحفوظ؛ لا تستخدم هذا الزوج قبل الفحص.".into());
    }
    Ok(public_key_b64)
}

#[tauri::command(rename_all = "camelCase")]
fn issue_customer_license(
    app: AppHandle,
    customer_name: String,
    hwid: String,
    days: u32,
    tier: String,
) -> Result<IssuedLicense, String> {
    let customer_name = customer_name.trim();
    let hwid = hwid.trim().to_ascii_uppercase();
    let tier = tier.trim().to_ascii_lowercase();

    if customer_name.is_empty() || customer_name.len() > MAX_CUSTOMER_NAME {
        return Err("اكتب اسم العميل بحد أقصى 200 حرف.".into());
    }
    if !validate_hwid(&hwid) {
        return Err("بصمة العميل غير صحيحة. انسخ EG-HW- المكوّن من 32 خانة من جهاز العميل نفسه.".into());
    }
    if days > MAX_LICENSE_DAYS {
        return Err("مدة الترخيص تتجاوز الحد المسموح (3650 يومًا).".into());
    }
    if !matches!(tier.as_str(), "starter" | "business" | "enterprise" | "custom") {
        return Err("باقة الترخيص غير معروفة.".into());
    }

    let signing_key = load_signing_key(&app)?
        .ok_or_else(|| "أنشئ مفاتيح الشركة أولًا من تبويب مفاتيح الشركة.".to_string())?;
    let now = now_unix()?;
    let expires_at = if days == 0 {
        None
    } else {
        Some(now.checked_add((days as i64) * 86_400)
            .ok_or_else(|| "تاريخ انتهاء الترخيص خارج النطاق.".to_string())?)
    };

    let mut nonce = [0u8; 6];
    OsRng.try_fill_bytes(&mut nonce)
        .map_err(|_| "تعذر توليد رقم ترخيص عشوائي آمن.".to_string())?;
    let license_id = format!("MZN-{now}-{}", hex::encode_upper(nonce));
    let payload = LicensePayload {
        schema: 1,
        product: PRODUCT_ID.into(),
        license_id: license_id.clone(),
        hwid: hwid.clone(),
        issued_at: now,
        expires_at,
        tier: tier.clone(),
    };
    let token = sign_envelope_token(&signing_key, &payload)?;

    let row = HistoryRow {
        license_id: license_id.clone(),
        customer_name: customer_name.to_string(),
        hwid,
        tier,
        expires_at,
    };
    let history_path = app_data_dir(&app)?.join(HISTORY_FILE);
    let mut history = OpenOptions::new().create(true).append(true).open(&history_path)
        .map_err(|error| format!("تعذر فتح سجل التراخيص للإضافة: {error}"))?;
    let line = serde_json::to_vec(&row)
        .map_err(|error| format!("تعذر تجهيز سجل الترخيص: {error}"))?;
    history.write_all(&line)
        .and_then(|_| history.write_all(b"\n"))
        .and_then(|_| history.sync_all())
        .map_err(|error| format!("تعذر حفظ سجل الترخيص قبل تسليم المفتاح: {error}"))?;

    Ok(IssuedLicense { token, license_id, expires_at })
}

fn sign_envelope_token<T: Serialize>(key: &SigningKey, payload: &T) -> Result<String, String> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|error| format!("تعذر تجهيز بيانات الترخيص: {error}"))?;
    let signature = key.sign(&bytes);
    Ok(format!("{}.{}", B64.encode(bytes), B64.encode(signature.to_bytes())))
}

#[tauri::command(rename_all = "camelCase")]
fn sign_update_manifest(
    app: AppHandle,
    version: String,
    channel: String,
    min_supported_version: String,
    mandatory: bool,
    download_url: String,
    sha256: String,
    notes: String,
    target_hwids: Vec<String>,
) -> Result<SignedEnvelope, String> {
    let version = version.trim();
    let channel = channel.trim();
    let download_url = download_url.trim();
    let sha256 = sha256.trim().to_ascii_lowercase();
    if !valid_version(version) {
        return Err("رقم الإصدار يجب أن يكون بصيغة major.minor.patch.".into());
    }
    if !matches!(channel, "general" | "targeted" | "beta") {
        return Err("قناة التحديث غير معروفة.".into());
    }
    if !download_url.starts_with("https://") || download_url.chars().any(char::is_whitespace) {
        return Err("رابط الحزمة يجب أن يكون HTTPS صالحًا.".into());
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("بصمة SHA-256 يجب أن تحتوي 64 خانة Hex.".into());
    }
    if notes.trim().is_empty() || notes.len() > 4000 {
        return Err("اكتب ملاحظات إصدار من 1 إلى 4000 حرف.".into());
    }
    if channel == "targeted" && target_hwids.is_empty() {
        return Err("التحديث المخصص يتطلب بصمة جهاز واحدة على الأقل.".into());
    }
    let targets: Vec<String> = target_hwids.into_iter().map(|value| value.trim().to_ascii_uppercase()).collect();
    if targets.iter().any(|value| !validate_hwid(value)) {
        return Err("إحدى بصمات الأجهزة المستهدفة غير صحيحة.".into());
    }
    let minimum = min_supported_version.trim();
    if !minimum.is_empty() && !valid_version(minimum) {
        return Err("أقل إصدار مدعوم يجب أن يكون بصيغة major.minor.patch.".into());
    }

    let key = load_signing_key(&app)?
        .ok_or_else(|| "مفتاح الشركة غير موجود؛ أنشئه أولًا.".to_string())?;
    let payload = UpdateManifestPayload {
        schema: 1,
        kind: "update_manifest".into(),
        product: PRODUCT_ID.into(),
        channel: channel.into(),
        version: version.into(),
        min_supported_version: if minimum.is_empty() { None } else { Some(minimum.into()) },
        mandatory,
        issued_at: now_unix()?,
        notes: notes.trim().into(),
        target_hwids: targets,
        download_url: download_url.into(),
        sha256,
    };
    sign_envelope(&key, &payload)
}

#[tauri::command(rename_all = "camelCase")]
fn sign_revocation_list(
    app: AppHandle,
    revoked_license_ids: Vec<String>,
    reason: String,
) -> Result<SignedEnvelope, String> {
    let ids: Vec<String> = revoked_license_ids.into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    if ids.iter().any(|value| !value.starts_with("MZN-") || value.chars().any(char::is_whitespace)) {
        return Err("توجد أرقام تراخيص غير صحيحة في قائمة الإلغاء.".into());
    }
    if reason.trim().is_empty() || reason.len() > 500 {
        return Err("اكتب سبب الإلغاء بحد أقصى 500 حرف.".into());
    }
    let key = load_signing_key(&app)?
        .ok_or_else(|| "مفتاح الشركة غير موجود؛ أنشئه أولًا.".to_string())?;
    let payload = RevocationListPayload {
        schema: 1,
        kind: "revocation_list".into(),
        product: PRODUCT_ID.into(),
        issued_at: now_unix()?,
        revoked_license_ids: ids,
        reason: reason.trim().into(),
    };
    sign_envelope(&key, &payload)
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_center_status,
            generate_vendor_keys,
            issue_customer_license,
            sign_update_manifest,
            sign_revocation_list
        ])
        .run(tauri::generate_context!())
        .expect("تعذر تشغيل مركز تفعيل الفتح سمارت");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_customer_device_hardware_ids() {
        assert!(validate_hwid("EG-HW-0123456789ABCDEF0123456789ABCDEF"));
        assert!(!validate_hwid("EG-HW-0123456789ABCDEF"));
        assert!(!validate_hwid("EG-HW-0123456789ABCDEF0123456789ABCDEFG"));
    }

    #[test]
    fn client_license_payload_uses_the_customer_hwid_and_client_schema() {
        let payload = LicensePayload {
            schema: 1,
            product: PRODUCT_ID.into(),
            license_id: "MZN-1700000000-AABBCCDDEEFF".into(),
            hwid: "EG-HW-0123456789ABCDEF0123456789ABCDEF".into(),
            issued_at: 1_700_000_000,
            expires_at: None,
            tier: "business".into(),
        };
        let value = serde_json::to_value(payload).unwrap();
        assert_eq!(value["product"], PRODUCT_ID);
        assert_eq!(value["hwid"], "EG-HW-0123456789ABCDEF0123456789ABCDEF");
        assert!(value.get("customer_name").is_none());
        assert!(value["expires_at"].is_null());
    }

    #[test]
    fn signed_envelope_uses_the_camel_case_client_wrapper() {
        let value = serde_json::to_value(SignedEnvelope {
            payload_b64: "cGF5bG9hZA==".into(),
            signature_b64: "c2lnbmF0dXJl".into(),
            algorithm: "Ed25519".into(),
            product: PRODUCT_ID.into(),
        }).unwrap();
        assert!(value.get("payloadB64").is_some());
        assert!(value.get("signatureB64").is_some());
        assert!(value.get("payload_b64").is_none());
    }

    #[test]
    fn signed_update_and_revocation_payloads_use_the_clients_snake_case_schema() {
        let update = UpdateManifestPayload {
            schema: 1,
            kind: "update_manifest".into(),
            product: PRODUCT_ID.into(),
            channel: "general".into(),
            version: "2.7.2".into(),
            min_supported_version: None,
            mandatory: false,
            issued_at: 1_700_000_000,
            notes: "test".into(),
            target_hwids: Vec::new(),
            download_url: "https://example.invalid/AlFathSmart-Setup.exe".into(),
            sha256: "a".repeat(64),
        };
        let update_json = serde_json::to_value(update).unwrap();
        assert!(update_json.get("min_supported_version").is_some());
        assert!(update_json.get("target_hwids").is_some());
        assert!(update_json.get("minSupportedVersion").is_none());

        let revocations = RevocationListPayload {
            schema: 1,
            kind: "revocation_list".into(),
            product: PRODUCT_ID.into(),
            issued_at: 1_700_000_000,
            revoked_license_ids: vec!["MZN-1700000000-AABBCCDDEEFF".into()],
            reason: "test".into(),
        };
        let revocations_json = serde_json::to_value(revocations).unwrap();
        assert!(revocations_json.get("issued_at").is_some());
        assert!(revocations_json.get("revoked_license_ids").is_some());
        assert!(revocations_json.get("revokedLicenseIds").is_none());
    }

    #[test]
    fn customer_license_token_contains_a_verifiable_ed25519_signature() {
        use ed25519_dalek::Verifier;

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let payload = LicensePayload {
            schema: 1,
            product: PRODUCT_ID.into(),
            license_id: "MZN-1700000000-AABBCCDDEEFF".into(),
            hwid: "EG-HW-0123456789ABCDEF0123456789ABCDEF".into(),
            issued_at: 1_700_000_000,
            expires_at: Some(1_700_086_400),
            tier: "business".into(),
        };

        let token = sign_envelope_token(&signing_key, &payload).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 2, "customer token must contain payload.signature");

        let payload_bytes = B64.decode(parts[0]).unwrap();
        let signature_bytes = B64.decode(parts[1]).unwrap();
        let signature_array: [u8; 64] = signature_bytes.as_slice().try_into().unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&signature_array);
        signing_key.verifying_key().verify(&payload_bytes, &signature).unwrap();

        let decoded: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(decoded["product"], PRODUCT_ID);
        assert_eq!(decoded["hwid"], "EG-HW-0123456789ABCDEF0123456789ABCDEF");
        assert_eq!(decoded["tier"], "business");
    }

    #[test]
    fn update_version_parser_requires_three_numeric_components() {
        assert!(valid_version("2.7.2"));
        assert!(valid_version("2.7.2-rc.1"));
        assert!(!valid_version("2.7"));
        assert!(!valid_version("latest"));
    }
}
