param(
    [string]$Addr = "127.0.0.1:8790",
    [string]$Proxy = "127.0.0.1:8788",
    [switch]$Background
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PgBin = "C:\Program Files\PostgreSQL\18\bin"
$PgData = Join-Path $Root "data\pgdata"
$PgLog = Join-Path $Root "data\postgres.log"
$MartexBin = Join-Path $Root "dist\martex.exe"
$EnvFile = Join-Path $Root ".env"

if (-not (Test-Path $MartexBin)) {
    throw "Binary not found: $MartexBin"
}
if (-not (Test-Path $PgData)) {
    throw "PostgreSQL data directory not found: $PgData"
}

# Load .env into current process environment
if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "" -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -lt 1) { continue }
        $key = $trimmed.Substring(0, $idx).Trim()
        $val = $trimmed.Substring($idx + 1).Trim()
        if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
            $val = $val.Substring(1, $val.Length - 2)
        }
        [Environment]::SetEnvironmentVariable($key, $val, "Process")
    }
}

# Native non-Docker runtime settings
$env:ARTEX_ALLOW_UNISOLATED = "1"
$env:ARTEX_SANDBOX = "off"
$env:ARTEX_JWT_KEY_DIR = Join-Path $Root "keys"

# Ensure local portable PostgreSQL (port 25434) is running
& "$PgBin\pg_ctl.exe" -D $PgData status *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[martex-local] Starting local PostgreSQL on 127.0.0.1:25434..."
    $pgProc = Start-Process -FilePath "$PgBin\pg_ctl.exe" -ArgumentList @("-D", $PgData, "-l", $PgLog, "-w", "start") -WindowStyle Hidden -Wait -PassThru
    if ($pgProc.ExitCode -ne 0) {
        throw "Failed to start local PostgreSQL (see $PgLog)"
    }
}

Set-Location $Root
$martexArgs = @("-addr", $Addr, "-proxy", $Proxy, "-data", (Join-Path $Root "data"))

if ($Background) {
    $outLog = Join-Path $Root "data\martex.stdout.log"
    $errLog = Join-Path $Root "data\martex.stderr.log"
    $proc = Start-Process -FilePath $MartexBin -ArgumentList $martexArgs -WorkingDirectory $Root -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -WindowStyle Hidden
    Write-Host "[martex-local] Started Martex (PID $($proc.Id)) at http://$Addr"
    Write-Host "[martex-local] Logs: $outLog / $errLog"
} else {
    Write-Host "[martex-local] Starting Martex at http://$Addr (Ctrl-C to stop)"
    & $MartexBin @martexArgs
}
