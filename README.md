# AlFathSmart Desktop — Private Source Repository

This repository is reserved for the private source code and Windows build pipeline of AlFathSmart.

- Visibility: **Private**
- Do not change this repository to Public.
- Never commit company signing private keys, customer databases, license files, passwords, or API tokens.
- The customer installer must be built from the customer-only source package. Keep the License Center and company signing material separate.

## Windows build

The GitHub Actions workflow in `.github/workflows/alfathsmart-windows-build.yml` builds the customer NSIS installer on a Windows runner after the source archive is added at `desktop-app/AlFathSmart-source-v2.7.2.zip`.

A build without the company's real Ed25519 public key is a test build only and cannot activate customer licenses. The current production workflow also expects `ALFATH_UPDATE_PRIVATE_KEY_BASE64` to match `ALFATH_PUBLIC_KEY_BASE64`; this is a separate update-signing dependency and must be reviewed before a production tag is published.

## Current pipeline scope (verified)

The current workflow supports:
- `workflow_dispatch` manual runs.
- Pushes to `main` when the workflow file, the customer source archive, `desktop-app/AlFathSmart/**`, or a reviewed patch under `desktop-app/patches/**` changes.
- Version tags matching `v*` (for example, `v2.7.2`) trigger a version-stamped Windows build.
- Every successful build uploads `AlFathSmart-Setup.exe` and `SHA256SUMS.txt` as a workflow artifact retained for 30 days.
- A version-tag build publishes those two files as a Release in the public website repository when the public key and release token are configured.

The customer installer workflow and the internal License Center workflow are separate. This branch adds the dedicated `.github/workflows/alfathsmart-license-center-build.yml`; the Center installer must not be confused with the customer installer.

If `ALFATH_PUBLIC_KEY_BASE64` is absent, the output is not suitable for customer license activation and public release is skipped. If `ALFATH_UPDATE_MANIFEST_URL` is absent, automatic updates are not configured; manual/test builds can still complete, but a customer rollout must not promise automatic updates.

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
| License Center | This branch adds the missing Tauri/Rust commands behind the existing License Center UI and a separate Windows workflow to test and build its internal installer. End-to-end activation still requires a Windows build and device test. |

### Required before customer rollout

1. Configure and validate the real vendor Ed25519 public key and HTTPS update manifest URL.
2. Run the separate License Center Windows workflow and complete an end-to-end test: copy a real customer HWID, issue a token, and activate it on that same machine.
3. Implement LAN transport end to end: authenticated TLS, device enrollment/secret rotation, durable idempotency/replay protection, payload schema validation, and transactional database application. The new `ALFATH-LAN-SYNC-V1` MAC encoding is intentionally incompatible with the earlier delimiter-based experimental helper; no LAN listener is active, so do not enable or deploy LAN until both endpoints and migration behavior are implemented and tested.
4. Test installation, first run, database creation, backup/restore, update rollback, and license activation on a clean Windows machine.
5. Treat exported mobile JSON reports as sensitive business data; do not upload them to public or shared storage.



## Publish a customer installer to the public website

The private build workflow publishes the customer installer to the public website repository's Releases page when a version tag is pushed, provided the public key and release token are configured. A successful build alone does not establish that installation, activation, or updates passed end-to-end testing.

Before creating a release, configure these repository settings in **Settings → Secrets and variables → Actions**:

- **Variable** `ALFATH_PUBLIC_KEY_BASE64`: the company's Ed25519 public key, Base64-encoded (32 decoded bytes). It must match the vendor signing key used by the License Center and embedded in the customer build.
- **Secret used by the current update workflow** `ALFATH_UPDATE_PRIVATE_KEY_BASE64`: the release job currently expects a matching Ed25519 private seed. The observed mismatch remains unresolved; do not create a production tag until this release-signing design is reviewed and corrected. Do not paste a private seed into chat or commit it to source control.
- **Secret** `ALFATH_PUBLIC_RELEASE_TOKEN`: a fine-grained GitHub token with **Contents: Read and write** access only to `safety15mayhospital-pixel/al-fateh-smart-systems`. This is used only to publish release assets to the public website repository.
- Optional **Variable** `ALFATH_UPDATE_MANIFEST_URL`: the HTTPS URL of the signed update manifest. Leave unset until the real update endpoint is deployed.

To publish version 2.7.2 after configuring the real vendor public key and release token:

```powershell
git tag v2.7.2
git push origin v2.7.2
```

The Windows runner runs Rust tests, builds the NSIS EXE, calculates SHA-256, and publishes `AlFathSmart-Setup.exe` plus `SHA256SUMS.txt` to the public website repository as release `alfathsmart-v2.7.2`. The website download button points to the latest public release asset.

If the public key is absent, the workflow skips public release publishing. If the release token is absent, it also skips publishing. If the manifest URL is absent, the build can still succeed but automatic updates remain unconfigured. Do not distribute an unverified build to customers. A successful GitHub build is not a substitute for a clean Windows offline installation/activation test.

## Customer-device license issuance

The internal License Center is built separately by `.github/workflows/alfathsmart-license-center-build.yml`. See [the License Center guide](desktop-app/AlFathSmart/tools/license-center/README.md) for the customer HWID → vendor-signed token workflow.

The customer app reads and copies its own device fingerprint. The trusted company License Center issues an Ed25519-signed token bound to that HWID. The customer app verifies the signature and exact HWID locally. The License Center stores its signing seed encrypted with Windows DPAPI under the company's Windows account; it is never shipped to the customer installer or committed to source control. The separate update-release workflow still has the unresolved signing-secret dependency described above.

The internal License Center installer is published only as a private Actions artifact, retained for 30 days; it is not published to the public website Releases.
