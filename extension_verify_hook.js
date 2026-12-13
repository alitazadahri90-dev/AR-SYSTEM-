// Replace the extension's existing license request with this client-side call.
// Keep the fingerprint generation in your own extension; never ship ADMIN_SECRET here.
async function verifyExtensionLicense(licenseKey, fingerprintHash) {
  const API_URL = "https://YOUR_DOMAIN/api/v1/verify";
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      license_key: licenseKey,
      fingerprint: fingerprintHash,
      version: chrome.runtime.getManifest().version
    })
  });
  const data = await response.json();
  if (!response.ok || !data.valid) {
    throw new Error(data.message || data.code || "License verification failed");
  }
  await chrome.storage.local.set({
    license_valid: true,
    license_plan: data.plan,
    license_expires: data.expiresAt,
    license_sig: data.signature
  });
  return data;
}
