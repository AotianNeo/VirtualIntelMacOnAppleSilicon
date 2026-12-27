# Shared Windows 7 driver certificate validation & generation helpers.
# Compatible with both Windows PowerShell 5.1 (.NET Framework) and PowerShell 7+ (pwsh).

function Get-Win7CertDnRawKey {
  param([Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X500DistinguishedName]$Dn)
  return [Convert]::ToBase64String($Dn.RawData)
}

function Test-Win7CertIsSelfIssued {
  param([Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  return (Get-Win7CertDnRawKey $Certificate.IssuerName) -eq (Get-Win7CertDnRawKey $Certificate.SubjectName)
}

function Get-Win7CertBasicConstraints {
  param([Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  foreach ($ext in $Certificate.Extensions) {
    if ($ext.Oid -and $ext.Oid.Value -eq '2.5.29.19') {
      if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
        return $ext
      }
      return (New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension -ArgumentList $ext, $ext.Critical)
    }
  }
  return $null
}

function Get-Win7CertKeyUsage {
  param([Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  foreach ($ext in $Certificate.Extensions) {
    if ($ext.Oid -and $ext.Oid.Value -eq '2.5.29.15') {
      if ($ext -is [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]) {
        return $ext
      }
      return (New-Object System.Security.Cryptography.X509Certificates.X509KeyUsageExtension -ArgumentList $ext, $ext.Critical)
    }
  }
  return $null
}

function Get-Win7CertEnhancedKeyUsages {
  param([Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
  $oids = New-Object 'System.Collections.Generic.List[string]'
  foreach ($ext in $Certificate.Extensions) {
    if ($ext.Oid -and $ext.Oid.Value -eq '2.5.29.37') {
      $ekuExt = if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
        $ext
      } else {
        New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension -ArgumentList $ext, $ext.Critical
      }
      foreach ($oid in $ekuExt.EnhancedKeyUsages) {
        if ($oid -and $oid.Value) { [void]$oids.Add($oid.Value) }
      }
    }
  }
  return $oids.ToArray()
}

function Test-Win7DriverSigningCertificate {
  param(
    [Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
    [System.Security.Cryptography.X509Certificates.X509Certificate2[]]$AdditionalCertificates = @(),
    [switch]$RequirePrivateKey
  )

  $errors = New-Object 'System.Collections.Generic.List[string]'
  $warnings = New-Object 'System.Collections.Generic.List[string]'
  $nowUtc = (Get-Date).ToUniversalTime()
  $label = "{0} (SHA-1 {1})" -f $Certificate.Subject, $Certificate.Thumbprint

  if ($RequirePrivateKey -and -not $Certificate.HasPrivateKey) {
    [void]$errors.Add("Certificate $label does not have an associated private key.")
  }

  $notBeforeUtc = $Certificate.NotBefore.ToUniversalTime()
  $notAfterUtc = $Certificate.NotAfter.ToUniversalTime()
  if ($nowUtc -lt $notBeforeUtc) {
    [void]$errors.Add("Certificate $label is not valid until $($notBeforeUtc.ToString('u')).")
  }
  if ($nowUtc -gt $notAfterUtc) {
    [void]$errors.Add("Certificate $label expired on $($notAfterUtc.ToString('u')).")
  }

  $bc = Get-Win7CertBasicConstraints -Certificate $Certificate
  $ku = Get-Win7CertKeyUsage -Certificate $Certificate
  $ekuOids = @(Get-Win7CertEnhancedKeyUsages -Certificate $Certificate)

  $hasKeyCertSign = $false
  $hasDigitalSig = $false
  if ($ku) {
    $hasKeyCertSign = (($ku.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign) -ne 0)
    $hasDigitalSig = (($ku.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) -ne 0)
  }

  if ($bc -and $bc.CertificateAuthority) {
    if ($ku -and -not $hasKeyCertSign) {
      [void]$errors.Add(
        "Invalid driver signing certificate ${label}: Basic Constraints has CA:TRUE while Key Usage ($($ku.KeyUsages)) omits keyCertSign. " +
        "Windows 7 SP1 SetupAPI/Authenticode rejects this with 0x80096019 (TRUST_E_BASIC_CONSTRAINTS). " +
        "Regenerate with Basic Constraints CA:FALSE (see docs/CI-SIGNING.md or Source/scripts/generate-win7-test-cert.py)."
      )
    } else {
      [void]$errors.Add(
        "Invalid driver signing certificate ${label}: end-entity code-signing certificate must not have Basic Constraints CA:TRUE " +
        "(causes 0x80096019 TRUST_E_BASIC_CONSTRAINTS under Windows Authenticode)."
      )
    }
  }

  if ($ku) {
    if ($hasKeyCertSign) {
      [void]$errors.Add("Invalid driver signing certificate ${label}: end-entity code-signing certificate must not assert Key Usage keyCertSign.")
    }
    if ($ku.Critical -and -not $hasDigitalSig) {
      [void]$errors.Add("Invalid driver signing certificate ${label}: critical Key Usage ($($ku.KeyUsages)) must include DigitalSignature.")
    }
  }

  if ($ekuOids -notcontains '1.3.6.1.5.5.7.3.3') {
    $foundEku = if ($ekuOids.Count -gt 0) { $ekuOids -join ', ' } else { 'none' }
    [void]$errors.Add("Invalid driver signing certificate ${label}: Extended Key Usage ($foundEku) must include Code Signing (1.3.6.1.5.5.7.3.3).")
  }

  if ($Certificate.SignatureAlgorithm -and $Certificate.SignatureAlgorithm.Value -ne '1.2.840.113549.1.1.5') {
    [void]$warnings.Add(
      "Certificate $label uses signature algorithm $($Certificate.SignatureAlgorithm.FriendlyName) ($($Certificate.SignatureAlgorithm.Value)); " +
      "stock Windows 7 SP1 without KB4474419/KB3033929 requires sha1WithRSAEncryption for kernel-mode code integrity."
    )
  }

  $mode = 'self-signed'
  $chainCertBase64 = New-Object 'System.Collections.Generic.List[string]'
  $chainCertHashes = New-Object 'System.Collections.Generic.HashSet[string]'
  if (-not (Test-Win7CertIsSelfIssued -Certificate $Certificate)) {
    $mode = 'chain'
    $allPool = New-Object 'System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]'
    [void]$allPool.Add($Certificate)
    foreach ($extra in $AdditionalCertificates) {
      if ($extra) { [void]$allPool.Add($extra) }
    }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$seen.Add($Certificate.Thumbprint)
    $current = $Certificate
    $intermediates = New-Object 'System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]'
    $root = $null

    while ($true) {
      $issuerKey = Get-Win7CertDnRawKey $current.IssuerName
      $parent = $null
      foreach ($cand in $allPool) {
        if (-not $seen.Contains($cand.Thumbprint) -and (Get-Win7CertDnRawKey $cand.SubjectName) -eq $issuerKey) {
          $parent = $cand
          break
        }
      }
      if (-not $parent) {
        [void]$errors.Add(
          "Incomplete certificate chain for ${label}: missing issuing CA '$($current.Issuer)' in signing bundle/catalog. " +
          "Embed the full Root CA chain in the PFX or use a self-signed end-entity test certificate."
        )
        break
      }
      [void]$seen.Add($parent.Thumbprint)
      if (Test-Win7CertIsSelfIssued -Certificate $parent) {
        $root = $parent
        break
      }
      [void]$intermediates.Add($parent)
      $current = $parent
    }

    $caList = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $intermediates.Count; $i++) {
      [void]$caList.Add(@{ Cert = $intermediates[$i]; Below = $i; Role = 'Intermediate CA' })
    }
    if ($root) {
      [void]$caList.Add(@{ Cert = $root; Below = $intermediates.Count; Role = 'Root CA' })
    }

    foreach ($entry in $caList) {
      $ca = $entry.Cert
      if ($chainCertHashes.Add($ca.Thumbprint)) {
        [void]$chainCertBase64.Add([Convert]::ToBase64String($ca.RawData))
      }
      $caLabel = "$($entry.Role) $($ca.Subject) (SHA-1 $($ca.Thumbprint))"
      if ($nowUtc -lt $ca.NotBefore.ToUniversalTime()) {
        [void]$errors.Add("$caLabel is not valid until $($ca.NotBefore.ToUniversalTime().ToString('u')).")
      }
      if ($nowUtc -gt $ca.NotAfter.ToUniversalTime()) {
        [void]$errors.Add("$caLabel expired on $($ca.NotAfter.ToUniversalTime().ToString('u')).")
      }
      $caBc = Get-Win7CertBasicConstraints -Certificate $ca
      if (-not $caBc -or -not $caBc.CertificateAuthority) {
        [void]$errors.Add("Invalid ${caLabel}: CA certificate must have Basic Constraints CA:TRUE.")
      } elseif ($caBc.HasPathLengthConstraint -and $entry.Below -gt $caBc.PathLengthConstraint) {
        [void]$errors.Add("Invalid ${caLabel}: Basic Constraints pathLenConstraint=$($caBc.PathLengthConstraint) exceeded.")
      }
      $caKu = Get-Win7CertKeyUsage -Certificate $ca
      if ($caKu -and (($caKu.KeyUsages -band [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign) -eq 0)) {
        [void]$errors.Add("Invalid ${caLabel}: Basic Constraints CA:TRUE paired with Key Usage ($($caKu.KeyUsages)) missing keyCertSign.")
      }
      $caEku = @(Get-Win7CertEnhancedKeyUsages -Certificate $ca)
      if ($caEku.Count -gt 0 -and ($caEku -notcontains '1.3.6.1.5.5.7.3.3') -and ($caEku -notcontains '2.5.29.37.0')) {
        [void]$errors.Add("Invalid ${caLabel}: CA Extended Key Usage ($($caEku -join ', ')) excludes Code Signing.")
      }
      if ($ca.SignatureAlgorithm -and $ca.SignatureAlgorithm.Value -ne '1.2.840.113549.1.1.5') {
        [void]$warnings.Add("$caLabel uses signature algorithm $($ca.SignatureAlgorithm.FriendlyName); stock Windows 7 SP1 without KB4474419 requires sha1WithRSAEncryption.")
      }
    }
  }

  return @{
    Valid = ($errors.Count -eq 0)
    Mode = $mode
    ChainCertBase64 = $chainCertBase64.ToArray()
    Errors = $errors.ToArray()
    Warnings = $warnings.ToArray()
  }
}

function Assert-Win7DriverSigningCertificate {
  param(
    [Parameter(Mandatory=$true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
    [System.Security.Cryptography.X509Certificates.X509Certificate2[]]$AdditionalCertificates = @(),
    [switch]$RequirePrivateKey,
    [string]$Context = 'driver signing certificate'
  )
  $res = Test-Win7DriverSigningCertificate `
    -Certificate $Certificate `
    -AdditionalCertificates $AdditionalCertificates `
    -RequirePrivateKey:$RequirePrivateKey
  foreach ($w in $res.Warnings) {
    Write-Warning $w
  }
  if (-not $res.Valid) {
    $msg = "Validation failed for ${Context}:`n  - " + ($res.Errors -join "`n  - ")
    throw $msg
  }
  return $res
}

function Assert-Win7DriverPfxFile {
  param(
    [Parameter(Mandatory=$true)][string]$PfxPath,
    [string]$PfxPassword = ''
  )
  if (-not (Test-Path -LiteralPath $PfxPath)) {
    throw "PFX file not found: $PfxPath"
  }
  $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
  try {
    $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
    if ([Enum]::GetNames([System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]) -contains 'EphemeralKeySet') {
      $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
    }
    try {
      $col.Import($PfxPath, $PfxPassword, $flags)
    } catch {
      if ($flags -ne [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet) {
        $col.Clear()
        $col.Import($PfxPath, $PfxPassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet)
      } else {
        throw
      }
    }
    if ($col.Count -eq 0) {
      throw "PFX file contains no certificates: $PfxPath"
    }
    $allCerts = @($col)
    $withKey = @($allCerts | Where-Object { $_.HasPrivateKey })
    if ($withKey.Count -eq 0) {
      throw "PFX file contains no certificate with a private key: $PfxPath"
    }
    $leaf = $withKey[0]
    if ($withKey.Count -gt 1) {
      $issuerKeys = @{}
      foreach ($c in $allCerts) {
        if (-not (Test-Win7CertIsSelfIssued -Certificate $c)) {
          $issuerKeys[(Get-Win7CertDnRawKey $c.IssuerName)] = $true
        }
      }
      $nonIssuers = @($withKey | Where-Object { -not $issuerKeys.ContainsKey((Get-Win7CertDnRawKey $_.SubjectName)) })
      if ($nonIssuers.Count -ge 1) { $leaf = $nonIssuers[0] }
    }
    $res = Assert-Win7DriverSigningCertificate `
      -Certificate $leaf `
      -AdditionalCertificates $allCerts `
      -RequirePrivateKey `
      -Context "PFX '$PfxPath'"
    return @{
      Thumbprint = $leaf.Thumbprint
      Subject = $leaf.Subject
      Mode = $res.Mode
      ChainCertBase64 = $res.ChainCertBase64
    }
  } finally {
    foreach ($c in $col) {
      if ($c) {
        try { $c.Reset() } catch {}
        if ($c -is [System.IDisposable]) {
          try { $c.Dispose() } catch {}
        }
      }
    }
  }
}

function New-Win7TestSigningCertificate {
  param(
    [string]$Subject = 'CN=Virtual Aero Glass Test Signing',
    [string]$FriendlyName = 'Virtual Aero Glass Win7 Test Signing',
    [string]$CertStoreLocation = 'Cert:\CurrentUser\My'
  )
  $commonArgs = @{
    Type = 'CodeSigningCert'
    Subject = $Subject
    FriendlyName = $FriendlyName
    KeyAlgorithm = 'RSA'
    KeyLength = 2048
    KeyUsage = 'DigitalSignature'
    HashAlgorithm = 'SHA1'
    NotAfter = (Get-Date).AddYears(10)
    CertStoreLocation = $CertStoreLocation
  }

  $cert = $null
  try {
    $cert = New-SelfSignedCertificate @commonArgs -TextExtension @('2.5.29.19={critical}{text}CA=false')
  } catch {
    # Some Windows builds require empty {text} syntax for End Entity Basic Constraints.
    $cert = New-SelfSignedCertificate @commonArgs -TextExtension @('2.5.29.19={critical}{text}')
  }

  try {
    [void](Assert-Win7DriverSigningCertificate -Certificate $cert -RequirePrivateKey -Context "newly generated certificate '$Subject'")
  } catch {
    Remove-Item -LiteralPath (Join-Path $CertStoreLocation $cert.Thumbprint) -Force -ErrorAction SilentlyContinue
    throw
  }
  return $cert
}

function Get-Win7StoreChainPool {
  $pool = New-Object 'System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]'
  foreach ($storePath in @('Cert:\CurrentUser\My', 'Cert:\CurrentUser\CA', 'Cert:\CurrentUser\Root', 'Cert:\LocalMachine\CA', 'Cert:\LocalMachine\Root')) {
    try {
      foreach ($c in (Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue)) {
        if ($c -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
          [void]$pool.Add($c)
        }
      }
    } catch {}
  }
  return $pool.ToArray()
}

function Add-Win7CatalogChainCertificates {
  param(
    [Parameter(Mandatory=$true)][string]$CatPath,
    [string[]]$ChainCertBase64 = @()
  )
  $filtered = @($ChainCertBase64 | Where-Object { $_ -and $_.Length -gt 0 })
  if ($filtered.Count -eq 0) {
    return 0
  }
  if (-not (Test-Path -LiteralPath $CatPath)) {
    throw "Catalog file not found: $CatPath"
  }
  if (-not ('VagWin7CatalogCmsHelper' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

public static class VagWin7CatalogCmsHelper {
    private const uint X509_ASN_ENCODING = 0x00000001;
    private const uint PKCS_7_ASN_ENCODING = 0x00010000;
    private const uint CMSG_CTRL_ADD_CERT = 10;
    private const uint CMSG_CERT_COUNT_PARAM = 11;
    private const uint CMSG_CERT_PARAM = 12;
    private const uint CMSG_ENCODED_MESSAGE = 29;

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPTOAPI_BLOB {
        public uint cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CryptMsgOpenToDecode(
        uint dwMsgEncodingType,
        uint dwFlags,
        uint dwMsgType,
        IntPtr hCryptProv,
        IntPtr pRecipientInfo,
        IntPtr pStreamInfo);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptMsgUpdate(
        IntPtr hCryptMsg,
        byte[] pbData,
        uint cbData,
        bool fFinal);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptMsgGetParam(
        IntPtr hCryptMsg,
        uint dwParamType,
        uint dwIndex,
        byte[] pvData,
        ref uint pcbData);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptMsgControl(
        IntPtr hCryptMsg,
        uint dwFlags,
        uint dwCtrlType,
        ref CRYPTOAPI_BLOB pvCtrlPara);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptMsgClose(IntPtr hCryptMsg);

    private static string Sha256Hex(byte[] data) {
        using (SHA256 sha = SHA256.Create()) {
            byte[] h = sha.ComputeHash(data);
            return BitConverter.ToString(h).Replace("-", "");
        }
    }

    public static int EmbedCertificates(string catPath, string[] base64DerCerts) {
        if (base64DerCerts == null || base64DerCerts.Length == 0) {
            return 0;
        }
        byte[] catBytes = File.ReadAllBytes(catPath);
        IntPtr hMsg = CryptMsgOpenToDecode(
            PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
            0, 0, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (hMsg == IntPtr.Zero) {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgOpenToDecode failed");
        }
        try {
            if (!CryptMsgUpdate(hMsg, catBytes, (uint)catBytes.Length, true)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgUpdate failed");
            }
            HashSet<string> existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            byte[] countBuf = new byte[4];
            uint countLen = 4;
            if (!CryptMsgGetParam(hMsg, CMSG_CERT_COUNT_PARAM, 0, countBuf, ref countLen)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgGetParam(CMSG_CERT_COUNT_PARAM) failed");
            }
            uint certCount = BitConverter.ToUInt32(countBuf, 0);
            for (uint i = 0; i < certCount; i++) {
                uint cb = 0;
                if (!CryptMsgGetParam(hMsg, CMSG_CERT_PARAM, i, null, ref cb)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgGetParam(CMSG_CERT_PARAM size) failed");
                }
                if (cb > 0) {
                    byte[] certBuf = new byte[cb];
                    if (!CryptMsgGetParam(hMsg, CMSG_CERT_PARAM, i, certBuf, ref cb)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgGetParam(CMSG_CERT_PARAM) failed");
                    }
                    existing.Add(Sha256Hex(certBuf));
                }
            }

            int added = 0;
            for (int i = 0; i < base64DerCerts.Length; i++) {
                if (string.IsNullOrEmpty(base64DerCerts[i])) {
                    continue;
                }
                byte[] der = Convert.FromBase64String(base64DerCerts[i]);
                string hash = Sha256Hex(der);
                if (existing.Contains(hash)) {
                    continue;
                }
                GCHandle pinned = GCHandle.Alloc(der, GCHandleType.Pinned);
                try {
                    CRYPTOAPI_BLOB blob = new CRYPTOAPI_BLOB();
                    blob.cbData = (uint)der.Length;
                    blob.pbData = pinned.AddrOfPinnedObject();
                    if (!CryptMsgControl(hMsg, 0, CMSG_CTRL_ADD_CERT, ref blob)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgControl(CMSG_CTRL_ADD_CERT) failed");
                    }
                } finally {
                    pinned.Free();
                }
                existing.Add(hash);
                added++;
            }

            if (added == 0) {
                return 0;
            }

            uint encodedLen = 0;
            if (!CryptMsgGetParam(hMsg, CMSG_ENCODED_MESSAGE, 0, null, ref encodedLen) || encodedLen == 0) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgGetParam(CMSG_ENCODED_MESSAGE size) failed");
            }
            byte[] encoded = new byte[encodedLen];
            if (!CryptMsgGetParam(hMsg, CMSG_ENCODED_MESSAGE, 0, encoded, ref encodedLen)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptMsgGetParam(CMSG_ENCODED_MESSAGE) failed");
            }
            if (encodedLen < (uint)encoded.Length) {
                byte[] trimmed = new byte[encodedLen];
                Buffer.BlockCopy(encoded, 0, trimmed, 0, (int)encodedLen);
                encoded = trimmed;
            }

            string tmpPath = catPath + ".cms." + Guid.NewGuid().ToString("N") + ".tmp";
            try {
                File.WriteAllBytes(tmpPath, encoded);
                File.Copy(tmpPath, catPath, true);
            } finally {
                try {
                    if (File.Exists(tmpPath)) {
                        File.Delete(tmpPath);
                    }
                } catch { }
            }
            return added;
        } finally {
            CryptMsgClose(hMsg);
        }
    }
}
'@
  }
  return [VagWin7CatalogCmsHelper]::EmbedCertificates($CatPath, [string[]]$filtered)
}

function Assert-Win7CatalogSignature {
  param(
    [Parameter(Mandatory=$true)][string]$CatPath,
    [ValidateSet('sha1', 'sha256')][string]$ExpectedDigestAlg = 'sha1'
  )
  if (-not (Test-Path -LiteralPath $CatPath)) {
    throw "Catalog file not found: $CatPath"
  }
  $sig = Get-AuthenticodeSignature -LiteralPath $CatPath
  if (-not $sig -or -not $sig.SignerCertificate) {
    throw "Catalog signature missing or unreadable for $CatPath"
  }
  if ($sig.Status -eq 'HashMismatch' -or $sig.Status -eq 'NotSigned') {
    throw "Catalog signature verification failed for ${CatPath}: Status=$($sig.Status) ($($sig.StatusMessage))"
  }

  $allCerts = @()
  $leafCert = $sig.SignerCertificate
  $embeddedCol = $null

  try {
    Add-Type -AssemblyName 'System.Security.Cryptography.Pkcs' -ErrorAction SilentlyContinue
  } catch {}
  try {
    Add-Type -AssemblyName 'System.Security' -ErrorAction SilentlyContinue
  } catch {}

  try {
    if (('System.Security.Cryptography.Pkcs.SignedCms' -as [type])) {
      $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
      $cms.Decode([System.IO.File]::ReadAllBytes($CatPath))
      if ($cms.SignerInfos.Count -eq 0) {
        throw "Catalog PKCS#7 contains no SignerInfo: $CatPath"
      }
      if ($cms.SignerInfos[0].Certificate) {
        $leafCert = $cms.SignerInfos[0].Certificate
      }
      $allCerts = @($cms.Certificates)
      $digestOid = $cms.SignerInfos[0].DigestAlgorithm.Value
      $expectedOid = if ($ExpectedDigestAlg -eq 'sha256') { '2.16.840.1.101.3.4.2.1' } else { '1.3.14.3.2.26' }
      if ($digestOid -and $digestOid -ne $expectedOid) {
        Write-Warning "Catalog '$CatPath' SignerInfo digest OID is $digestOid (expected $ExpectedDigestAlg $expectedOid)."
      }
    } else {
      $embeddedCol = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
      $embeddedCol.Import($CatPath)
      $allCerts = @($embeddedCol)
    }

    $res = Assert-Win7DriverSigningCertificate `
      -Certificate $leafCert `
      -AdditionalCertificates $allCerts `
      -Context "signed catalog '$CatPath'"

    return @{
      Signature = $sig
      Mode = $res.Mode
      Thumbprint = $leafCert.Thumbprint
      Subject = $leafCert.Subject
    }
  } finally {
    if ($embeddedCol) {
      foreach ($c in $embeddedCol) {
        if ($c) {
          try { $c.Reset() } catch {}
          if ($c -is [System.IDisposable]) {
            try { $c.Dispose() } catch {}
          }
        }
      }
    }
  }
}
