interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  LICENSE_SIGNING_SEED_BASE64: string;
  LICENSE_PUBLIC_KEY_BASE64: string;
  ADMIN_PASSWORD_HASH: string;
  SESSION_KEY_BASE64: string;
}

const PRODUCT_ID = "MIZAN-ERP-24";
const COOKIE = "alfath_session";
const SESSION_SECONDS = 28800;
const enc = new TextEncoder();
const PKCS8_PREFIX = hex("302e020100300506032b657004220420");
const SPKI_PREFIX = hex("302a300506032b6570032100");

function hex(s: string): Uint8Array {
  const a = new Uint8Array(s.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return a;
}
function b64(s: string): Uint8Array {
  const x = atob(s), a = new Uint8Array(x.length);
  for (let i = 0; i < x.length; i++) a[i] = x.charCodeAt(i);
  return a;
}
function toB64(a: ArrayBuffer | Uint8Array): string {
  const v = a instanceof Uint8Array ? a : new Uint8Array(a);
  let s = "";
  for (let i = 0; i < v.length; i++) s += String.fromCharCode(v[i]);
  return btoa(s);
}
function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a); out.set(b, a.length); return out;
}
function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i];
  return x === 0;
}
function b64urlDecode(s: string): Uint8Array {
  const n = s.replace(/-/g, "+").replace(/_/g, "/");
  return b64(n + "=".repeat((4 - n.length % 4) % 4));
}
async function sessionKey(env: Env): Promise<CryptoKey> {
  const raw = b64(env.SESSION_KEY_BASE64);
  if (raw.length < 32) throw new Error("Session key must be at least 32 bytes.");
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function mac(key: CryptoKey, value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}
async function signingKey(env: Env): Promise<CryptoKey> {
  const seed = b64(env.LICENSE_SIGNING_SEED_BASE64);
  const pub = b64(env.LICENSE_PUBLIC_KEY_BASE64);
  if (seed.length !== 32 || pub.length !== 32) throw new Error("Ed25519 key material must be 32 bytes.");
  const priv = await crypto.subtle.importKey("pkcs8", concat(PKCS8_PREFIX, seed), { name: "Ed25519" }, false, ["sign"]);
  const verify = await crypto.subtle.importKey("spki", concat(SPKI_PREFIX, pub), { name: "Ed25519" }, false, ["verify"]);
  const challenge = enc.encode("AlFathSmart license signing key check v1");
  const sig = await crypto.subtle.sign("Ed25519", priv, challenge);
  if (!await crypto.subtle.verify("Ed25519", verify, sig, challenge)) throw new Error("License signing key does not match the customer public key.");
  return priv;
}
async function verifyPassword(password: string, encoded: string): Promise<boolean> {
  const p = encoded.split("$");
  if (p.length !== 4 || p[0] !== "pbkdf2-sha256") return false;
  const rounds = Number(p[1]);
  if (!Number.isInteger(rounds) || rounds < 200000 || rounds > 1000000) return false;
  try {
    const salt = b64(p[2]), expected = b64(p[3]);
    if (salt.length < 16 || expected.length !== 32) return false;
    const material = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: rounds, hash: "SHA-256" }, material, 256);
    return equal(new Uint8Array(bits), expected);
  } catch { return false; }
}
async function makeCookie(env: Env): Promise<string> {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const nonce = toB64(crypto.getRandomValues(new Uint8Array(24))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  const body = String(expires) + "." + nonce;
  const sig = toB64(await mac(await sessionKey(env), body)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  return COOKIE + "=" + body + "." + sig + "; Path=/; Max-Age=" + SESSION_SECONDS + "; HttpOnly; Secure; SameSite=Strict";
}
async function validSession(req: Request, env: Env): Promise<boolean> {
  const prefix = COOKIE + "=";
  const raw = (req.headers.get("Cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith(prefix))?.slice(prefix.length);
  if (!raw) return false;
  const p = raw.split(".");
  if (p.length !== 3 || !/^[A-Za-z0-9_-]{32}$/.test(p[1])) return false;
  const expiry = Number(p[0]), now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expiry) || expiry < now || expiry > now + SESSION_SECONDS + 60) return false;
  try {
    return await crypto.subtle.verify("HMAC", await sessionKey(env), b64urlDecode(p[2]), enc.encode(p[0] + "." + p[1]));
  } catch { return false; }
}
function sameOrigin(req: Request): boolean {
  return req.headers.get("Origin") === new URL(req.url).origin
    && req.headers.get("X-Requested-With") === "XMLHttpRequest";
}
function headers(extra?: HeadersInit): Headers {
  const h = new Headers(extra);
  h.set("Cache-Control", "no-store");
  h.set("X-Content-Type-Options", "nosniff");
  h.set("X-Frame-Options", "DENY");
  h.set("Referrer-Policy", "no-referrer");
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  h.set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");
  return h;
}
function reply(data: unknown, status = 200, extra?: HeadersInit): Response {
  const h = headers(extra); h.set("Content-Type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(data), { status, headers: h });
}
function fail(status: number, message: string): Response { return reply({ error: message }, status); }
async function body<T>(req: Request): Promise<T> {
  const text = await req.text();
  if (enc.encode(text).length > 16384) throw new Error("Request too large.");
  return JSON.parse(text) as T;
}
async function login(req: Request, env: Env): Promise<Response> {
  if (!sameOrigin(req)) return fail(403, "Invalid request origin.");
  let input: { password?: string };
  try { input = await body(req); } catch { return fail(400, "بيانات الدخول غير صالحة."); }
  if (typeof input.password !== "string" || input.password.length > 1024) return fail(400, "كلمة المرور غير صالحة.");
  const key = await sessionKey(env);
  const address = req.headers.get("CF-Connecting-IP") || "unknown";
  const fingerprint = toB64(await mac(key, "login:" + address));
  const cutoff = Math.floor(Date.now() / 1000) - 900;
  await env.DB.prepare("DELETE FROM login_failures WHERE attempted_at < ?1").bind(cutoff).run();
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM login_failures WHERE ip_fingerprint=?1 AND attempted_at>=?2").bind(fingerprint, cutoff).first<{n:number}>();
  if ((count?.n || 0) >= 5) return fail(429, "محاولات دخول كثيرة. حاول بعد 15 دقيقة.");
  if (!await verifyPassword(input.password, env.ADMIN_PASSWORD_HASH)) {
    await env.DB.prepare("INSERT INTO login_failures(ip_fingerprint,attempted_at) VALUES(?1,?2)").bind(fingerprint, Math.floor(Date.now()/1000)).run();
    return fail(401, "كلمة المرور غير صحيحة.");
  }
  await env.DB.prepare("DELETE FROM login_failures WHERE ip_fingerprint=?1").bind(fingerprint).run();
  return reply({ ok: true }, 200, { "Set-Cookie": await makeCookie(env) });
}
async function issue(req: Request, env: Env): Promise<Response> {
  if (!await validSession(req, env)) return fail(401, "يلزم تسجيل الدخول.");
  if (!sameOrigin(req)) return fail(403, "Invalid request origin.");
  let input: { customerName?: string; hwid?: string; days?: number; tier?: string };
  try { input = await body(req); } catch { return fail(400, "بيانات الترخيص غير صالحة."); }
  const name = typeof input.customerName === "string" ? input.customerName.trim() : "";
  const hwid = typeof input.hwid === "string" ? input.hwid.trim().toUpperCase() : "";
  const tier = typeof input.tier === "string" ? input.tier.trim().toLowerCase() : "";
  const days = input.days;
  if (!name || enc.encode(name).length > 200 || /[\x00-\x1f\x7f]/.test(name)) return fail(400, "اكتب اسم العميل بحد أقصى 200 بايت.");
  if (!/^EG-HW-[0-9A-F]{32}$/.test(hwid)) return fail(400, "بصمة العميل غير صحيحة.");
  if (!Number.isInteger(days) || (days as number) < 0 || (days as number) > 3650) return fail(400, "المدة يجب أن تكون بين صفر و3650 يومًا.");
  if (!["starter","business","enterprise","custom"].includes(tier)) return fail(400, "باقة الترخيص غير معروفة.");
  const issued = Math.floor(Date.now()/1000);
  const expiry = days === 0 ? null : issued + (days as number)*86400;
  const rnd = crypto.getRandomValues(new Uint8Array(6));
  const suffix = Array.from(rnd, x => x.toString(16).padStart(2,"0")).join("").toUpperCase();
  const id = "MZN-" + issued + "-" + suffix;
  const payload = { schema:1, product:PRODUCT_ID, license_id:id, hwid, issued_at:issued, expires_at:expiry, tier };
  let token: string;
  try {
    const bytes = enc.encode(JSON.stringify(payload));
    const signature = await crypto.subtle.sign("Ed25519", await signingKey(env), bytes);
    token = toB64(bytes) + "." + toB64(signature);
  } catch (e) {
    console.error("Signing key unavailable or incompatible:", e instanceof Error ? e.message : "unknown");
    return fail(503, "خدمة التوقيع غير جاهزة. راجع مفتاح الترخيص.");
  }
  try {
    await env.DB.prepare("INSERT INTO issued_licenses(license_id,customer_name,hwid,tier,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6)")
      .bind(id,name,hwid,tier,issued,expiry).run();
  } catch { return fail(500, "تعذر حفظ سجل الترخيص. لم يتم تسليم الرمز."); }
  return reply({ token, licenseId:id, expiresAt:expiry });
}
async function list(req: Request, env: Env): Promise<Response> {
  if (!await validSession(req, env)) return fail(401, "يلزم تسجيل الدخول.");
  try {
    const result = await env.DB.prepare("SELECT license_id,customer_name,hwid,tier,issued_at,expires_at FROM issued_licenses ORDER BY issued_at DESC LIMIT 500").all<any>();
    return reply({ licenses: result.results.map((r:any) => ({
      licenseId:r.license_id, customerName:r.customer_name, hwid:r.hwid, tier:r.tier, issuedAt:r.issued_at, expiresAt:r.expires_at
    })) });
  } catch { return fail(500, "تعذر قراءة سجل التراخيص."); }
}
async function api(req: Request, env: Env): Promise<Response | null> {
  const url = new URL(req.url);
  if (url.pathname === "/healthz" && req.method === "GET") return reply({ok:true});
  if (url.pathname === "/api/login" && req.method === "POST") return login(req,env);
  if (url.pathname === "/api/logout" && req.method === "POST") {
    if (!sameOrigin(req)) return fail(403,"Invalid request origin.");
    if (!await validSession(req,env)) return fail(401,"انتهت الجلسة. سجّل الدخول مرة أخرى.");
    return reply({ok:true},200,{"Set-Cookie":COOKIE+"=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"});
  }
  if (url.pathname === "/api/status" && req.method === "GET") {
    if (!await validSession(req,env)) return fail(401,"يلزم تسجيل الدخول.");
    return reply({ok:true,product:PRODUCT_ID,database:"ready"});
  }
  if (url.pathname === "/api/licenses" && req.method === "GET") return list(req,env);
  if (url.pathname === "/api/licenses" && req.method === "POST") return issue(req,env);
  if (url.pathname.startsWith("/api/")) return fail(404,"المسار غير موجود.");
  return null;
}
export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    try {
      const result = await api(req,env);
      if (result) return result;
      const asset = await env.ASSETS.fetch(req);
      return new Response(asset.body,{status:asset.status,statusText:asset.statusText,headers:headers(asset.headers)});
    } catch (e) {
      console.error("Request failed:", e instanceof Error ? e.message : "unknown");
      return fail(500,"حدث خطأ داخلي. راجع سجلات الخدمة.");
    }
  }
};
