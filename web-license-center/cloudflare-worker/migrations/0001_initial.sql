CREATE TABLE IF NOT EXISTS issued_licenses (license_id TEXT PRIMARY KEY, customer_name TEXT NOT NULL, hwid TEXT NOT NULL, tier TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_issued_licenses_hwid ON issued_licenses(hwid);
CREATE INDEX IF NOT EXISTS idx_issued_licenses_issued_at ON issued_licenses(issued_at DESC);
CREATE TABLE IF NOT EXISTS login_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, ip_fingerprint TEXT NOT NULL, attempted_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_login_failures_ip_time ON login_failures(ip_fingerprint, attempted_at);
