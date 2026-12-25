# AlFathSmart Private Web License Center

This is the browser-based replacement for distributing the 286 MB Windows License Center installer. It is designed for one owner to reach the portal securely over the public internet. Customers do not access this portal; they only receive the signed license token.

## Architecture

- Arabic, responsive browser UI in `web/`.
- Rust/Axum API signs the same customer token format used by AlFathSmart: `Base64(payload).Base64(Ed25519 signature)`.
- The private signing seed stays on the server and is mounted as a Docker secret. It is never sent to the browser, stored in SQLite, or committed to Git.
- A SQLite database on a persistent Docker volume stores license history (not the private signing key or the complete license token).
- Caddy terminates HTTPS automatically. The application refuses to start unless its configured HTTPS origin, signing key pair, admin password hash, and session key are valid.
- One owner password is used. Passwords are stored as Argon2 hashes; the session is an eight-hour, HttpOnly, Secure, SameSite=Strict cookie. Login attempts are rate-limited in memory.

## Important key compatibility rule

The web service refuses to start if the configured private seed does not derive the configured public key.

**Before issuing customer licenses, the public key must also match the vendor public key embedded in the exact AlFathSmart customer build.** Do not replace an existing production key or generate a new pair when licenses were already issued. If the previous Windows License Center has already created a real vendor key, migrate that exact key through a controlled secure process; do not create a replacement pair. This web service does not change the customer application or its license-token schema.

The update-manifest signing key is a separate system. Do not reuse its secret for customer-license signing.

## Deploy on a private VPS with HTTPS

You need a Linux VPS with Docker Engine and the Docker Compose plugin, a domain/subdomain whose DNS A/AAAA record points to that VPS, and inbound TCP ports 80 and 443 open. The portal is reachable on the internet but requires your private password to sign in. Do not expose the application port 8080 directly.

1. Copy this directory to the VPS. Create the private secret directory and protect it:

   ```sh
   cd web-license-center
   mkdir -p secrets
   chmod 700 secrets
   cp .env.example .env
   chmod 600 .env
   ```

2. Edit `.env` and set `LICENSE_CENTER_DOMAIN` to your real hostname and `ACME_EMAIL` to an email address used for TLS certificate notices.

3. Build the image, then generate a key pair **only if this is a genuinely new vendor key and no licenses have ever been issued under another key**:

   ```sh
   docker build -t alfathsmart-license-center:local .
   docker run --rm --entrypoint /usr/local/bin/license-center-web alfathsmart-license-center:local generate-key
   ```

   The command prints the private seed once. Run it on the trusted server, copy the seed directly into `secrets/license_signing_seed`, and put the matching public key into `secrets/license_public_key`. Never paste the private seed into GitHub, this chat, a ticket, or a browser.

   If an existing vendor key is already in use, do not run `generate-key`; use the exact existing seed and its matching public key through an approved secure migration.

4. Create the owner password hash and the independent session-signing secret:

   ```sh
   docker run --rm -it --entrypoint /usr/local/bin/license-center-web alfathsmart-license-center:local hash-password > secrets/admin_password_hash
   openssl rand -base64 48 > secrets/session_key
   chmod 600 secrets/*
   chown 10001:10001 secrets/*
   ```

5. Verify that `secrets/license_public_key` exactly matches the public key embedded in the customer AlFathSmart build. Do not start the service with a mismatched key.

6. Start the portal:

   ```sh
   docker compose up -d --build
   docker compose logs -f license-center caddy
   ```

   Open `https://YOUR_HOSTNAME`. Caddy obtains and renews the HTTPS certificate automatically. The private application API is reachable only inside the Docker network.

## Backups and operations

- Back up the Docker volume `license_data` and all four files under `secrets/` using encrypted, access-controlled storage.
- Keep at least one offline recovery copy of the existing signing seed. Loss of the seed means already-issued licenses cannot be recreated with the same identity.
- Restrict VPS administration with SSH keys, operating-system updates, and a firewall that exposes only the SSH port you use plus TCP 80/443.
- The session key and admin hash are independent of the license-signing seed. Rotate them separately under a planned maintenance procedure.
- Do not publish this portal or its API as a customer-facing service.

## Local validation

From this directory, run:

```sh
cargo fmt --all
cargo test
cargo build --release
```

The Linux CI workflow runs Rust tests, the optimized release build, Docker Compose configuration validation, and a deployment-container build on pushes to the feature branch.
