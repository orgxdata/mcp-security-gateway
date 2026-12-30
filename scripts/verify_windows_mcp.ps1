<#
.SYNOPSIS
    Verify OIS PLATFORM MCP Server v0.2.3-remote-dev on Windows PowerShell 5.1.
.DESCRIPTION
    Checks Python/pip dependencies, official MCP SDK v2.3.0 detection, bundled CKA/DKA modules,
    cross-platform Win32 Job Object compute enforcement, stdio transport, live loopback
    Streamable HTTP startup/shutdown, MCP lifecycle, auth success/failure, OAuth 2.1 CSRF +
    owner-passcode + redirect-URI security, Host/Origin DNS rebinding protection, and safe tool gating.
    Does NOT activate ngrok.
#>
param(
    [int]$TestPort = 8081
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PythonExe = (Get-Command python -ErrorAction Stop).Source
$env:PYTHONUTF8 = "1"
$env:OIS_MCP_TEST_PORT = "$TestPort"
$env:PYTHONPATH = (Join-Path $RepoRoot "src")

Write-Host "=== 1. Python & Pip Dependency Check ===" -ForegroundColor Cyan
& $PythonExe --version
& $PythonExe -m pip check

Write-Host "`n=== 2. Official MCP SDK Entry Point Check (--check-only) ===" -ForegroundColor Cyan
& $PythonExe (Join-Path $RepoRoot "mcp_server\ois_mcp_sdk_wrapper.py") --check-only

Write-Host "`n=== 3. Running Cross-Platform, HTTP, OAuth & Security Verification Suite ===" -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    & $PythonExe -m unittest tests/test_remote_mcp_dev.py -v
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}

if ($code -ne 0) {
    Write-Host "`n[FAIL] One or more verification tests failed (exit code $code)." -ForegroundColor Red
    exit $code
}

Write-Host "`n[PASS] All Windows local verification checks passed! Ready for owner review before ngrok activation." -ForegroundColor Green
exit 0
