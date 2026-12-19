$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PgBin = "C:\Program Files\PostgreSQL\18\bin"
$PgData = Join-Path $Root "data\pgdata"
$MartexBin = Join-Path $Root "dist\martex.exe"

$procs = Get-CimInstance Win32_Process -Filter "Name='martex.exe' OR Name='artex.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -eq $MartexBin -or $_.ExecutablePath -eq (Join-Path $Root "dist\artex.exe") }
foreach ($p in $procs) {
    Write-Host "[martex-local] Stopping $($p.Name) (PID $($p.ProcessId))..."
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
}

if (Test-Path $PgData) {
    & "$PgBin\pg_ctl.exe" -D $PgData status *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[martex-local] Stopping local PostgreSQL..."
        & "$PgBin\pg_ctl.exe" -D $PgData stop -m fast
    }
}
Write-Host "[martex-local] Stopped."
