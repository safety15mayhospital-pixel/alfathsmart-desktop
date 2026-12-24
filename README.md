# AlFathSmart Desktop — Private Source Repository

This repository is reserved for the private source code and Windows build pipeline of AlFathSmart.

- Visibility: **Private**
- Do not change this repository to Public.
- Never commit company signing private keys, customer databases, license files, passwords, or API tokens.
- The customer installer must be built from the customer-only source package. Keep the License Center and company signing material separate.

## Windows build

The GitHub Actions workflow in `.github/workflows/alfathsmart-windows-build.yml` builds the customer NSIS installer on a Windows runner after the source archive is added at `desktop-app/AlFathSmart-source-v2.7.2.zip`.

A build without the company's real Ed25519 public key is a test build only and cannot activate customer licenses. The private signing key must never be uploaded to GitHub.

## Current pipeline scope (verified)

The current workflow supports:
- `workflow_dispatch` manual runs.
- Pushes to `main` when the workflow file, the customer source archive, `desktop-app/AlFathSmart/**`, or a reviewed patch under `desktop-app/patches/**` changes.
- A customer installer artifact named `AlFathSmart-Setup.exe` and `SHA256SUMS.txt`, retained for 30 days.

The current workflow does **not** create a GitHub Release from version tags and does **not** build or upload a License Center installer. Do not assume either deliverable exists until a separate, reviewed workflow is implemented.

If `ALFATH_PUBLIC_KEY_BASE64` is absent, the log marks the output as **TEST BUILD ONLY**; customer licenses will not activate. If `ALFATH_UPDATE_MANIFEST_URL` is absent, automatic updates are not configured. Do not publish the test artifact to customers.

## Application feature status (source review)

The following describes the pinned customer source archive plus the reviewed build-time patches applied by the workflow; it is not a claim that every feature has passed end-to-end Windows testing.

| Area | Current implementation |
|---|---|
| Local persistence | Tauri/Rust stores the application snapshot in SQLCipher. Windows database-key protection uses DPAPI. |
| Encrypted backup | SQLCipher password-protected backup and restore commands are present. |
| Mobile report export | Creates a separate JSON report beside the encrypted database backup. The JSON report is **not encrypted**; the UI warns users to keep it in private, access-controlled storage. |
| LAN | Device mode, server IP, and port are saved as settings. The workflow applies `desktop-app/patches/lan-protocol-hardening.patch` before tests/build: versioned length-prefixed HMAC input, bounded identifiers/payloads, JSON syntax validation, and RFC 4231/collision/rejection tests. There is still no active LAN listener, TLS transport, persistent replay store, device enrollment, or database sync integration. LAN is **not implemented for production use**. |
| Licensing | The Windows client verifies vendor-signed Ed25519 license tokens. A real vendor public key is required; never upload the signing private key. |
| Updates | The client verifies signed update manifests and package hashes. Automatic updates require a real HTTPS manifest endpoint. |
| License Center | The source package contains a License Center UI/configuration folder, but the current Windows build workflow does not build a License Center executable. |

### Required before customer rollout

1. Configure and validate the real vendor Ed25519 public key and HTTPS update manifest URL.
2. Build and test the License Center as a separate internal application before promising an installer for it.
3. Implement LAN transport end to end: authenticated TLS, device enrollment/secret rotation, durable idempotency/replay protection, payload schema validation, and transactional database application. The new `ALFATH-LAN-SYNC-V1` MAC encoding is intentionally incompatible with the earlier delimiter-based experimental helper; no LAN listener is active, so do not enable or deploy LAN until both endpoints and migration behavior are implemented and tested.
4. Test installation, first run, database creation, backup/restore, update rollback, and license activation on a clean Windows machine.
5. Treat exported mobile JSON reports as sensitive business data; do not upload them to public or shared storage.

