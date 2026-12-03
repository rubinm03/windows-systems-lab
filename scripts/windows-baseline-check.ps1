# Read-only Windows security checks.
# This script reports findings; it does not change settings.

$checks = @()

try {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)

    if ($profiles.Count -eq 0) {
        $checks += [pscustomobject]@{
            Check  = "Windows Firewall"
            Status = "REVIEW"
            Finding = "No firewall profiles were returned."
        }
    }
    elseif (@($profiles | Where-Object { $_.Enabled -ne $true }).Count -eq 0) {
        $checks += [pscustomobject]@{
            Check  = "Windows Firewall"
            Status = "PASS"
            Finding = "All reported firewall profiles are enabled."
        }
    }
    else {
        $checks += [pscustomobject]@{
            Check  = "Windows Firewall"
            Status = "REVIEW"
            Finding = "At least one firewall profile is disabled."
        }
    }
}
catch {
    $checks += [pscustomobject]@{
        Check  = "Windows Firewall"
        Status = "REVIEW"
        Finding = "Could not read firewall status. Check it in Windows Security."
    }
}

try {
    $defender = Get-MpComputerStatus -ErrorAction Stop

    if ($defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled) {
        $checks += [pscustomobject]@{
            Check  = "Microsoft Defender"
            Status = "PASS"
            Finding = "Antivirus and real-time protection are enabled."
        }
    }
    else {
        $checks += [pscustomobject]@{
            Check  = "Microsoft Defender"
            Status = "REVIEW"
            Finding = "Defender reports protection off or unavailable. Another antivirus may be in use; confirm in Windows Security."
        }
    }
}
catch {
    $checks += [pscustomobject]@{
        Check  = "Microsoft Defender"
        Status = "REVIEW"
        Finding = "Could not read Defender status. Check it in Windows Security."
    }
}

$checks | Format-Table -Wrap -AutoSize

Write-Host ""
Write-Host "Read-only check complete. No settings were changed."
