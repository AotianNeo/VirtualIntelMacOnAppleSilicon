# CI Builds, Test-Signing Certificates & Apple Notarization Guide

[`.github/workflows/build-release.yml`](../.github/workflows/build-release.yml) builds the complete release bundle automatically on `v*` tags or manual `workflow_dispatch`:

- **`VirtualAeroGlass.zip`**: Self-contained macOS Apple silicon `Virtual Aero Glass.app` (with `QEMU`, `HybridHypervisor`, `virglrenderer`, `DXMT`, `libepoxy`, `ANGLE`, and bundled `VirtualAeroGlassTools.iso`).
- **`VirtualAeroGlassTools.iso`**: Standalone Windows 7 Guest Tools ISO containing the signed `viogpu3d` WDDM 1.1 driver package, `vag-agent.exe`, `InstallTools.bat`, and extracted public certificate `cert/WDKTestCert.cer`.
- **`SHA256SUMS`**: Combined SHA-256 checksums for both artifacts.

---

## 1. Zero-Secret Defaults vs. Signed / Notarized Releases

Every secret in the workflow is **optional**. Fork maintainers and PR runs work out of the box without configuring any secrets:

| Capability | Secrets Configured | Without Secrets (Automatic Fallback) |
|---|---|---|
| **Windows 7 Driver Catalog (`viogpu3d.cat`)** | Signed with your persistent `.pfx` (`WIN7_TEST_CERT_PFX_B64`) | Signed with an ephemeral self-signed `CN=Virtual Aero Glass Test Signing` certificate generated on the runner |
| **macOS `Virtual Aero Glass.app`** | Signed with `Developer ID Application` + Hardened Runtime, notarized with Apple `notarytool`, and stapled | Ad-hoc signed (`--signing-identity -`) with valid `Hypervisor.framework` + `allow-jit` entitlements (users run `xattr -cr` once after download) |

---

## 2. Windows 7 Test-Signing Certificate Management

### Why a Persistent `.pfx` Matters
Because Microsoft WHQL signing requires an organization EV certificate + Partner Center submission, Windows 7 x64 loads test-signed kernel drivers (`viogpu3d.sys`) when:
1. `bcdedit /set testsigning on` is enabled, **and**
2. The signing certificate's public key is installed into `LocalMachine\Root` and `LocalMachine\TrustedPublisher`.

[`build-win7-guest-tools-iso.py`](../Source/scripts/build-win7-guest-tools-iso.py) automatically extracts the public certificate from `viogpu3d.cat` into `cert\WDKTestCert.cer` inside `VirtualAeroGlassTools.iso`, and [`InstallTools.bat`](../Source/tools/WinGuestTools/InstallTools.bat) trusts it automatically during setup.

However, if CI generates a **brand-new ephemeral certificate on every build**, users upgrading an existing VM must re-run `InstallTools.bat` (or manually trust the new cert) to avoid Windows PnP publisher prompts or Code 52. Storing **one dedicated persistent self-signed `.pfx`** in GitHub Secrets keeps every CI release signed by the same trusted publisher.

> [!IMPORTANT]
> Never reuse a production or personal identity certificate for Windows test-signing. Generate a dedicated self-signed certificate solely for `Virtual Aero Glass` test-signing, and never commit `.pfx` files to the repository.
> Windows 7 SP1 kernel catalog verification requires **SHA-1** catalog signatures (`/fd sha1`), which [`build-win7-drivers.ps1`](../Source/scripts/build-win7-drivers.ps1) and [`pack-driver.ps1`](../Source/probes/win7-d3d/tools/pack-driver.ps1) use automatically.

### Step 2.1 — Generate a Persistent Test-Signing `.pfx`

**Option A: On Windows (PowerShell)**
```powershell
$cert = New-SelfSignedCertificate `
  -Type CodeSigningCert `
  -Subject "CN=Virtual Aero Glass Test Signing" `
  -FriendlyName "Virtual Aero Glass Win7 Test Signing" `
  -KeyAlgorithm RSA `
  -KeyLength 2048 `
  -HashAlgorithm SHA256 `
  -NotAfter (Get-Date).AddYears(10) `
  -CertStoreLocation Cert:\CurrentUser\My

$password = Read-Host -Prompt "Enter a strong PFX export password" -AsSecureString
Export-PfxCertificate -Cert $cert -FilePath .\vag-win7-test.pfx -Password $password

# Encode to single-line base64 for GitHub Secrets
[Convert]::ToBase64String([IO.File]::ReadAllBytes(".\vag-win7-test.pfx")) | Set-Clipboard
```

**Option B: On macOS / Linux (`openssl`)**
```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout vag-win7-test.key -out vag-win7-test.crt \
  -days 3650 -subj "/CN=Virtual Aero Glass Test Signing" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=codeSigning"

openssl pkcs12 -export \
  -out vag-win7-test.pfx \
  -inkey vag-win7-test.key \
  -in vag-win7-test.crt \
  -name "Virtual Aero Glass Win7 Test Signing"

# Copy base64 to clipboard (macOS)
base64 -i vag-win7-test.pfx | tr -d '\n' | pbcopy
```

### Step 2.2 — Add Windows Secrets to GitHub
In your GitHub repository → **Settings → Secrets and variables → Actions → New repository secret**:

| Secret Name | Value |
|---|---|
| `WIN7_TEST_CERT_PFX_B64` | Base64-encoded contents of `vag-win7-test.pfx` (no line breaks required) |
| `WIN7_TEST_CERT_PASSWORD` | The password used when exporting `vag-win7-test.pfx` |

Delete the local `vag-win7-test.key` / `vag-win7-test.pfx` files once stored in your password manager and GitHub Secrets (or keep a secure offline backup so future releases stay consistent).

---

## 3. macOS Developer ID Signing & Apple Notarization

To let macOS users download and launch `Virtual Aero Glass.app` without Gatekeeper warnings (`xattr -cr` no longer needed), configure Apple **Developer ID Application** signing and **App Store Connect API** notarization.

### Step 3.1 — Create & Export a `Developer ID Application` Certificate
1. You need a paid **Apple Developer Program** account.
2. In Apple Developer Portal (**Certificates, Identifiers & Profiles → Certificates → +**), create a **Developer ID Application** certificate (G2 Sub-CA).
   - *Do not* choose `Apple Development` or `Mac App Distribution` — Gatekeeper only accepts `Developer ID Application` outside the Mac App Store.
3. Download the `.cer`, double-click to install it into your Mac's **login** keychain (matching the private key from your CSR).
4. Verify the exact signing identity string in Terminal:
   ```bash
   security find-identity -v -p codesigning
   ```
   Copy the full string inside quotes, for example:
   `Developer ID Application: Your Name (TEAMID1234)`
5. Open **Keychain Access**, select **My Certificates**, expand the `Developer ID Application` entry (confirm both certificate and private key are selected), right-click → **Export 2 items…** → save as `vag-devid.p12` with a strong password.
6. Base64-encode the `.p12` to your clipboard:
   ```bash
   base64 -i vag-devid.p12 | tr -d '\n' | pbcopy
   ```

### Step 3.2 — Create an App Store Connect API Key (`.p8`) for Notarization
1. Sign in to [App Store Connect](https://appstoreconnect.apple.com) → **Users and Access → Integrations → App Store Connect API → Team Keys → +**.
2. Name the key (e.g., `GitHub-CI-Notary`) and grant the **Developer** (or **Admin**) role.
3. Download the `AuthKey_XXXXXXXXXX.p8` file (**Apple only lets you download it once**).
4. Note the **Key ID** (10-character ID) and **Issuer ID** (UUID shown at the top of the Integrations page).
5. Base64-encode the `.p8` file to your clipboard:
   ```bash
   base64 -i AuthKey_XXXXXXXXXX.p8 | tr -d '\n' | pbcopy
   ```

### Step 3.3 — Add macOS Secrets to GitHub
Add the following secrets under **Settings → Secrets and variables → Actions**:

| Secret Name | Value |
|---|---|
| `MACOS_SIGNING_CERT_P12_B64` | Base64-encoded `vag-devid.p12` |
| `MACOS_SIGNING_CERT_PASSWORD` | Password used when exporting `vag-devid.p12` |
| `MACOS_SIGNING_IDENTITY` | Exact identity string, e.g. `Developer ID Application: Your Name (TEAMID1234)` |
| `APPLE_NOTARY_KEY_P8_B64` | Base64-encoded `AuthKey_XXXXXXXXXX.p8` |
| `APPLE_NOTARY_KEY_ID` | App Store Connect API Key ID (e.g. `ABCD1234EF`) |
| `APPLE_NOTARY_ISSUER_ID` | App Store Connect Issuer ID (UUID) |

### Step 3.4 — How CI Performs Signing, Notarization & Stapling
1. **Isolated ephemeral keychain**: CI creates `$RUNNER_TEMP/vag-signing.keychain-db`, imports the `.p12`, sets `security set-key-partition-list -S apple-tool:,apple:,codesign:`, and deletes both the keychain and `.p12` in an `if: always()` cleanup step.
2. **Inside-out Hardened Runtime signing** ([`package-vag-runtime.py`](../Source/scripts/package-vag-runtime.py)):
   - Signs every relocated `.dylib` in `Contents/Resources/Runtime/lib/` with `--options runtime --timestamp`.
   - Signs `virgl_render_server` and `qemu-img` with `--options runtime --timestamp`.
   - Signs `qemu-system-x86_64` with [`Source/support/QEMU.entitlements`](../Source/support/QEMU.entitlements) (`com.apple.security.hypervisor` + `com.apple.security.cs.allow-jit`, required because QEMU's TCG allocates executable JIT pages with `MAP_JIT`).
   - Signs any nested helpers under `Contents/Helpers/` (when present) and finally signs `Virtual Aero Glass.app`.
3. **Notarize → Staple → Re-zip**:
   - Submits `VirtualAeroGlass.zip` to `xcrun notarytool submit --wait`.
   - Staples the notarization ticket onto `Virtual Aero Glass.app` (`xcrun stapler staple`), validates with `xcrun stapler validate` and `spctl --assess --type execute --verbose`, and **re-zips the stapled `.app`** into `VirtualAeroGlass.zip` so offline Gatekeeper verification works even without internet access.

### Local Verification After Downloading a Release
```bash
codesign --verify --deep --strict --verbose=2 "/Applications/Virtual Aero Glass.app"
xcrun stapler validate "/Applications/Virtual Aero Glass.app"
spctl --assess --type execute --verbose "/Applications/Virtual Aero Glass.app"
```
