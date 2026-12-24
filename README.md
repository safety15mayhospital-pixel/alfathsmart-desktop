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
- Pushes to `main` when the workflow file, the customer source archive, or `desktop-app/AlFathSmart/**` changes.
- A customer installer artifact named `AlFathSmart-Setup.exe` and `SHA256SUMS.txt`, retained for 30 days.

The current workflow does **not** create a GitHub Release from version tags and does **not** build or upload a License Center installer. Do not assume either deliverable exists until a separate, reviewed workflow is implemented.

If `ALFATH_PUBLIC_KEY_BASE64` is absent, the log marks the output as **TEST BUILD ONLY**; customer licenses will not activate. If `ALFATH_UPDATE_MANIFEST_URL` is absent, automatic updates are not configured. Do not publish the test artifact to customers.

