# License Control Admin

A Node.js/Express license registry with an admin dashboard, first-device fingerprint binding, expiry checks, key generation, HWID reset, ban/unban, extension, deletion and verification telemetry.

## Run in Termux / Linux

```sh
pkg update -y
pkg install nodejs-lts -y
cd license-admin
npm install
cp .env.example .env
nano .env
npm start
```

Set `ADMIN_SECRET` in `.env` to a unique random value of at least 24 characters. Do not reuse the sample value. Open `http://127.0.0.1:3000` and enter that secret in the dashboard. For a VPS, use HTTPS through a reverse proxy and firewall the admin port.

## Extension setup

1. Deploy this server on HTTPS.
2. Copy `extension_verify_hook.js` into your extension's appropriate module.
3. Set `API_URL` to your server's `/api/v1/verify` endpoint.
4. Call `verifyExtensionLicense(key, fingerprintHash)` from your extension's existing license flow.
5. Configure `EXTENSION_ORIGIN` to your published `chrome-extension://<id>` origin if you want browser-origin filtering. Keep the server secret exclusively on the server.

## Notes

- Expiry begins at key generation, matching the supplied specification. `0` days means lifetime.
- The first successful verification binds the key to the submitted fingerprint.
- The JSON database is stored in `licenses.json`; back it up regularly. For multiple server instances or high concurrency, migrate to SQLite/PostgreSQL.
- This is a license-management service for software you own or are authorized to administer. It does not bypass a third-party license system.
