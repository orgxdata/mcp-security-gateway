<#
.SYNOPSIS
    Start the OIS PLATFORM Remote-Dev MCP Server (v0.2.3-remote-dev) on Windows PowerShell 5.1.
.DESCRIPTION
    Automatically resolves bundled CKA Phase V modules, DKA Phase I modules, DKA schema, and
    synthetic datasets relative to the extracted package directory. Binds strictly to 127.0.0.1
    by default. Does NOT activate ngrok or expose any public tunnel.
#>
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8080,
    [ValidateSet("remote_safe", "remote_full")]
    [string]$Profile = "remote_safe",
    [string]$NgrokHost = "",
    [switch]$EnableOAuth
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$CkaDir = Join-Path $RepoRoot "bundled_modules\demo_cka\modules"
$DkaDir = Join-Path $RepoRoot "bundled_modules\demo_dka\modules"
$DkaSchema = Join-Path $RepoRoot "bundled_modules\demo_dka\schemas\dka_module.schema.json"
$DatasetsCfg = Join-Path $RepoRoot "fixtures\registered_datasets.json"
$WorkspaceDir = Join-Path $RepoRoot "isolated_workspaces\windows_live_dev"
$AuditLog = Join-Path $RepoRoot "evidence\windows_http_audit.jsonl"

foreach ($p in @($CkaDir, $DkaDir, $DkaSchema, $DatasetsCfg)) {
    if (-not (Test-Path $p)) {
        throw "Required bundled dependency missing: $p"
    }
}

$PythonExe = (Get-Command python -ErrorAction Stop).Source
$env:PYTHONUTF8 = "1"

if (-not $env:OIS_MCP_AUTH_TOKEN) {
    $env:OIS_MCP_AUTH_TOKEN = & $PythonExe -c "import secrets; print(secrets.token_urlsafe(32))"
    Write-Host "[ois-mcp] Generated ephemeral session OIS_MCP_AUTH_TOKEN in memory (not saved to disk)." -ForegroundColor Yellow
}

if ($NgrokHost) {
    $env:OIS_MCP_ALLOWED_HOSTS = $NgrokHost
}

if ($EnableOAuth) {
    if (-not $env:OIS_MCP_OAUTH_ISSUER_URL) {
        if ($NgrokHost) {
            $env:OIS_MCP_OAUTH_ISSUER_URL = "https://$NgrokHost"
        } else {
            $env:OIS_MCP_OAUTH_ISSUER_URL = "http://${BindHost}:${Port}"
        }
    }
    if (-not $env:OIS_MCP_OAUTH_CLIENT_ID) {
        $env:OIS_MCP_OAUTH_CLIENT_ID = "ois-remote-dev-client"
    }
    if (-not $env:OIS_MCP_OAUTH_CLIENT_SECRET) {
        $env:OIS_MCP_OAUTH_CLIENT_SECRET = & $PythonExe -c "import secrets; print(secrets.token_urlsafe(24))"
        Write-Host "[ois-mcp] Generated ephemeral OIS_MCP_OAUTH_CLIENT_SECRET in memory." -ForegroundColor Yellow
    }
    if (-not $env:OIS_MCP_OAUTH_OWNER_PASSCODE) {
        $env:OIS_MCP_OAUTH_OWNER_PASSCODE = & $PythonExe -c "import secrets; print(secrets.token_urlsafe(18))"
        Write-Host "[ois-mcp] Generated ephemeral OIS_MCP_OAUTH_OWNER_PASSCODE in memory (required to approve /oauth/authorize consent)." -ForegroundColor Yellow
    }
}

Write-Host "[ois-mcp] Starting OIS PLATFORM MCP Server v0.2.3-remote-dev on http://${BindHost}:${Port}/mcp (profile=$Profile)..." -ForegroundColor Cyan
Write-Host "[ois-mcp] Press Ctrl+C to stop cleanly." -ForegroundColor Cyan

& $PythonExe (Join-Path $RepoRoot "mcp_server\ois_mcp_server.py") `
    --transport streamable-http `
    --host $BindHost `
    --port $Port `
    --mcp-path /mcp `
    --profile $Profile `
    --workspace-dir $WorkspaceDir `
    --cka-modules-dir $CkaDir `
    --dka-modules-dir $DkaDir `
    --dka-schema-path $DkaSchema `
    --datasets-config $DatasetsCfg `
    --audit-output $AuditLog
