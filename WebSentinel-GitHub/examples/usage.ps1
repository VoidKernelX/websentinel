# WebSentinel CLI walkthrough for Windows PowerShell.
#
# Usage:
#   .\examples\usage.ps1 -Target https://your-authorized-target.example
#
# Only scan systems you own or have explicit written permission to test.

param(
    [string]$Target = "https://example.com"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

if ($env:WEBSENTINEL_CONFIRM -ne "1") {
    Write-Host "Target: $Target"
    Write-Host "Only continue if you are authorized to test this system."
    $answer = Read-Host "Type 'yes' to continue"
    if ($answer -ne "yes") {
        Write-Host "Cancelled."
        exit 1
    }
}

function Invoke-Ws {
    param([string[]]$Arguments)
    Write-Host ""
    Write-Host "==> python main.py $($Arguments -join ' ')"
    python main.py @Arguments --yes --no-color
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Invoke-Ws @("scan", $Target, "--no-probe-schemes")
Invoke-Ws @("ssl", $Target)
Invoke-Ws @("headers", $Target)
Invoke-Ws @("dns", $Target)
Invoke-Ws @("tech", $Target)
Invoke-Ws @("links", $Target, "--max-pages", "2", "--max-links", "20")
Invoke-Ws @("full", $Target, "--report-dir", "./reports")

Write-Host ""
Write-Host "Reports written to .\reports"
