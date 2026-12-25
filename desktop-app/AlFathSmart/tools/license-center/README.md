# AlFathSmart License Center

## Customer-device activation flow

1. Install and open AlFathSmart on the customer's Windows PC.
2. In Settings → Protection & Licenses, use **نسخ بصمة الجهاز لإرسالها لمركز التفعيل**.
3. The app reads its own hardware fingerprint through the native Rust command `get_hardware_id`. Send that value to the company through the agreed support channel.
4. On the company's trusted Windows PC, open the internal License Center. Select **إصدار ترخيص عميل**, enter the customer/company name, paste the customer's HWID, select the tier and duration, then issue the license.
5. Send the resulting signed token to the customer. The customer pastes it into AlFathSmart and selects **تحقق وتفعيل**.
6. The client verifies the Ed25519 signature using the vendor public key embedded in `licensing.rs` and checks that the signed HWID exactly matches the current machine.

## Security boundaries

- The customer PC generates/reads only its device fingerprint. It never generates or receives the vendor private signing key.
- The License Center's Ed25519 private seed is stored locally encrypted with Windows DPAPI under the Windows user account that runs the Center. Keep this PC and its Windows profile protected.
- The private key is not included in the customer installer and must never be committed to source control or copied to a customer PC.
- The existing production update workflow still expects `ALFATH_UPDATE_PRIVATE_KEY_BASE64` to match `ALFATH_PUBLIC_KEY_BASE64`. That is a separate signing-path design issue; do not publish a production tag until update-signing keys are separated or their secure handling is explicitly reviewed. This change does not resolve the previously observed update-signing mismatch.
- Do not press **إنشاء مفاتيح الشركة لأول مرة** on a replacement PC when an existing license history exists. Restore the original protected key on its original Windows device/user context; generating a different pair will make previously issued tokens fail verification.
- Customer licenses are bound to the HWID supplied to the License Center. A different machine needs its own HWID and a newly issued license under the vendor's transfer policy.
- The License Center is an internal tool. Do not publish its installer as a customer download.

## Build

The separate workflow `.github/workflows/alfathsmart-license-center-build.yml` tests and builds the License Center Windows installer. Its artifact is retained for 30 days. This workflow does not publish the internal installer as a public release.
