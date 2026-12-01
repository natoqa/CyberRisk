$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$envFile = Join-Path $root '.env'
if ([IO.File]::Exists($envFile)) { throw "A local .env already exists. Preserve it and configure the database manually." }
$bytes = [byte[]]::new(32)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
function Get-LocalSecret {
    $rng.GetBytes($bytes)
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}
$dbPassword = Get-LocalSecret
$adminPassword = Get-LocalSecret
$jwt = Get-LocalSecret
$rng.Dispose()
wsl.exe -d Ubuntu -- pg_ctlcluster 16 main start
if ($LASTEXITCODE -notin @(0, 2)) { throw "PostgreSQL could not start." }
$cluster = (wsl.exe -d Ubuntu -- pg_lsclusters --no-header 16 main | Out-String).Trim()
$dbPort = ($cluster -split "\s+")[2]
if ($dbPort -notmatch "^\d+$") { throw "Could not determine the PostgreSQL port." }
@"
CREATE ROLE cyberrisk_local LOGIN PASSWORD '$dbPassword';
CREATE DATABASE cyberrisk OWNER cyberrisk_local;
CREATE DATABASE cyberrisk_test OWNER cyberrisk_local;
CREATE DATABASE cyberrisk_e2e OWNER cyberrisk_local;
"@ | wsl.exe -d Ubuntu -- runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d postgres
if ($LASTEXITCODE -ne 0) { throw "PostgreSQL setup failed. Check if dedicated local role and databases already exist." }
[IO.File]::WriteAllText($envFile, @"
DATABASE_URL=postgresql+psycopg://cyberrisk_local:${dbPassword}@127.0.0.1:${dbPort}/cyberrisk
JWT_SECRET=$jwt
SECURE_COOKIES=0
APP_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
SOURCE_MODE=offline
BOOTSTRAP_ADMIN_EMAIL=admin@cyberrisk.local
BOOTSTRAP_ADMIN_PASSWORD=$adminPassword
"@ + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
Write-Output 'Dedicated databases and untracked .env created.'
