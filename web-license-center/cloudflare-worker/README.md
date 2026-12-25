# Cloudflare deployment for AlFathSmart License Center

This Worker edition replaces the Docker/VPS hosting requirement. It uses Cloudflare Workers for the API and static website, and D1 for license history. The existing Rust/Docker implementation remains intact as a fallback.

## Security and compatibility

- The customer token remains Base64(payload).Base64(Ed25519 signature).
- It preserves the current client payload fields: schema, product, license_id, hwid, issued_at, expires_at, tier.
- Product ID remains MIZAN-ERP-24.
- The Worker loads the signing seed from a Cloudflare secret, checks it against the public key embedded in the customer client, and refuses to issue licenses if they do not match.
- Never generate a replacement signing key if customer licenses have already been issued. Migrate the exact existing seed through a secure process.
- The private key and administrator password hash are server-side secrets. They are never sent to the browser or committed to Git.
- D1 stores metadata and license history, not full signed license tokens.

## One-time Cloudflare account setup

A Cloudflare account and an authenticated owner action are required. ChatGPT cannot create or accept service terms for an account that has not been connected.

1. Create or sign in to your Cloudflare account and enable Workers.
2. On a trusted computer, install Node.js 22 or later.
3. From this directory, run:

~~~sh
npm install
npx wrangler login
~~~

4. The D1 database has already been created in the owner's Cloudflare Default account as `alfathsmart-license-center` with ID `9c2c4bf3-1fc2-4b0f-8ec2-fdc9bde2c105`; this ID is configured in `wrangler.toml`. If deploying to a different Cloudflare account, create a separate D1 database and replace the ID with that account's generated UUID.
5. Apply the database schema:

~~~sh
npx wrangler d1 migrations apply alfathsmart-license-center --remote
~~~

## Configure secrets

Generate an administrator password hash and a separate session key:

~~~sh
node scripts/hash-password.mjs
openssl rand -base64 48
~~~

Use the resulting values as Worker secrets:

~~~sh
npx wrangler secret put ADMIN_PASSWORD_HASH
npx wrangler secret put SESSION_KEY_BASE64
~~~

For license signing, use the exact existing vendor signing seed from the approved secure source and its matching public key:

~~~sh
npx wrangler secret put LICENSE_SIGNING_SEED_BASE64
npx wrangler secret put LICENSE_PUBLIC_KEY_BASE64
~~~

Do not paste either key into GitHub issues, chat, source files, or browser code. Never generate a new key as a shortcut for migrating an existing production key.

## Deploy

~~~sh
npx wrangler deploy
~~~

The site will be available on its Cloudflare Workers subdomain with HTTPS. Customers must not be given access to this owner portal.

## GitHub Actions deployment (optional)

The repository workflow can deploy after the D1 database and four Worker secrets above exist. Add these two repository Actions secrets:

- CLOUDFLARE_API_TOKEN: a narrowly scoped token with permission to deploy Workers and manage the named D1 database.
- CLOUDFLARE_ACCOUNT_ID: your Cloudflare account identifier.

Then run the workflow manually from feature/cloudflare-free-license-center.

## Important limitations

- The free plan has usage limits. Confirm current Cloudflare limits in your account before production use; unlimited free hosting is not guaranteed.
- This branch has not passed a live Cloudflare deploy or a customer-client activation test.
- The Cloudflare Worker and previous Rust/Docker server are alternate hosting targets. Do not use different signing keys with each.
- Keep an encrypted offline backup of the exact existing signing seed. Losing that seed prevents future issuance under the same signing identity.
