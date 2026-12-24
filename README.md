# AlFathSmart Desktop — Private Source Repository

This repository is reserved for the private source code and Windows build pipeline of AlFathSmart.

- Visibility: **Private**
- Do not change this repository to Public.
- Never commit company signing private keys, customer databases, license files, passwords, or API tokens.
- The customer installer must be built from the customer-only source package. Keep the License Center and company signing material separate.

## Windows build

The GitHub Actions workflow in `.github/workflows/alfathsmart-windows-build.yml` builds the customer NSIS installer on a Windows runner after the source archive is added at `desktop-app/AlFathSmart-source-v2.7.2.zip`.

A build without the company's real Ed25519 public key is a test build only and cannot activate customer licenses. The private signing key must never be uploaded to GitHub.
