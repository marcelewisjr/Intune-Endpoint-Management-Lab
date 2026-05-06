# File: scripts/Set-EndpointCompliance.ps1
<#
.SYNOPSIS
    Enforces baseline security compliance on Windows endpoints.
.DESCRIPTION
    Checks and remediates Firewall status, BitLocker encryption, and Windows
    Defender signature currency. Exports a dated compliance report.
    Aligned to NIST 800-53 SI-3 (Malware Protection), SC-28 (Data at Rest),
    and SC-7 (Boundary Protection) controls.
.NOTES
    Requires: Local admin rights, BitLocker feature enabled
    Tested on: Windows 10/11
#>

# Requires -RunAsAdministrator
$Results   = @()
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$ReportPath = ".\reports\EndpointCompliance_$Timestamp.csv"

# ── 1. Firewall Check & Remediation ──────────────────────────────────────────
# NIST 800-53 SC-7: Boundary Protection — ensure host firewall is active on all profiles
$FirewallProfiles = Get-NetFirewallProfile
foreach ($Profile in $FirewallProfiles) {
    if ($Profile.Enabled -ne $true) {
        Write-Host "ACTION: Enabling $($Profile.Name) firewall profile..." -ForegroundColor Yellow
        Set-NetFirewallProfile -Name $Profile.Name -Enabled True
        $FirewallStatus = "Remediated"
    } else {
        $FirewallStatus = "Compliant"
    }

    $Results += [PSCustomObject]@{
        Timestamp   = Get-Date
        Check       = "Firewall - $($Profile.Name)"
        Status      = $FirewallStatus
        NISTControl = "SC-7"
    }
}

# ── 2. BitLocker Encryption Check ────────────────────────────────────────────
# NIST 800-53 SC-28: Protection of Information at Rest
try {
    $BitLocker = Get-BitLockerVolume -MountPoint "C:"
    if ($BitLocker.ProtectionStatus -eq "Off") {
        Write-Warning "ALERT: C: drive is NOT encrypted. BitLocker protection is off."
        $BitLockerStatus = "Non-Compliant"
    } else {
        Write-Host "BitLocker: C: drive encryption is active." -ForegroundColor Green
        $BitLockerStatus = "Compliant"
    }
} catch {
    $BitLockerStatus = "Unable to check - BitLocker feature may not be enabled"
}

$Results += [PSCustomObject]@{
    Timestamp   = Get-Date
    Check       = "BitLocker - C:"
    Status      = $BitLockerStatus
    NISTControl = "SC-28"
}

# ── 3. Windows Defender Status & Signature Currency ──────────────────────────
# NIST 800-53 SI-3: Malware Protection — verify AV is active and signatures are current
try {
    $Defender    = Get-MpComputerStatus
    $SignatureAge = (Get-Date) - $Defender.AntivirusSignatureLastUpdated

    if (-not $Defender.AntivirusEnabled) {
        Write-Warning "ALERT: Windows Defender is disabled."
        $DefenderStatus = "Non-Compliant - Disabled"
    } elseif ($SignatureAge.Days -gt 1) {
        Write-Warning "ALERT: Defender signatures are $($SignatureAge.Days) day(s) old. Updating..."
        Update-MpSignature
        $DefenderStatus = "Remediated - Signatures Updated"
    } else {
        Write-Host "Defender: Active. Signatures current ($($SignatureAge.Hours)h old)." -ForegroundColor Green
        $DefenderStatus = "Compliant"
    }
} catch {
    $DefenderStatus = "Unable to check Defender status"
}

$Results += [PSCustomObject]@{
    Timestamp   = Get-Date
    Check       = "Windows Defender"
    Status      = $DefenderStatus
    NISTControl = "SI-3"
}

# ── 4. Export Compliance Report ───────────────────────────────────────────────
if (-not (Test-Path ".\reports")) { New-Item -ItemType Directory -Path ".\reports" | Out-Null }
$Results | Export-Csv -Path $ReportPath -NoTypeInformation
Write-Host "`nCompliance audit complete. Report saved to: $ReportPath" -ForegroundColor Cyan
