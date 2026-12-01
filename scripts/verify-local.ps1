$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Set-Location -LiteralPath $root
$localPython = Join-Path $root '.tools/venv313/Scripts/python.exe'
if (!(Test-Path -LiteralPath $localPython)) { $localPython = (Get-Command python).Source }
$localValues = @{}
foreach ($line in [IO.File]::ReadAllLines((Join-Path $root '.env'))) {
    if ($line -match '^([A-Z0-9_]+)=(.*)$') { $localValues[$Matches[1]] = $Matches[2] }
}
if (!$env:CYBERRISK_TEST_DATABASE_URL -or !$env:CYBERRISK_E2E_DATABASE_URL) {
    $base = [Uri]($localValues.DATABASE_URL -replace '^postgresql\+psycopg:', 'postgresql:')
    if ($base.Host -ne '127.0.0.1' -or $base.AbsolutePath -ne '/cyberrisk') { throw 'Set explicit URLs for the two isolated test databases.' }
}
if (!$env:CYBERRISK_TEST_DATABASE_URL) {
    $env:CYBERRISK_TEST_DATABASE_URL = $localValues.DATABASE_URL + '_test'
}
if (!$env:CYBERRISK_E2E_DATABASE_URL) {
    $env:CYBERRISK_E2E_DATABASE_URL = $localValues.DATABASE_URL + '_e2e'
}
if ($env:CYBERRISK_TEST_DATABASE_URL -eq $localValues.DATABASE_URL -or
    $env:CYBERRISK_E2E_DATABASE_URL -eq $localValues.DATABASE_URL -or
    $env:CYBERRISK_TEST_DATABASE_URL -eq $env:CYBERRISK_E2E_DATABASE_URL) {
    throw 'The operational database and the two test databases must be distinct.'
}
$env:PYTHONPATH = Join-Path $root 'backend'
& $localPython -B -m ruff check engine backend streamlit_app scripts
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $localPython -B -m pytest -p no:cacheprovider engine/tests backend/tests --cov=cyberrisk_engine --cov=backend/app --cov-report=term --cov-report=xml -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $localPython -B scripts/generate_datasets.py --check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:DATABASE_URL = $env:CYBERRISK_E2E_DATABASE_URL
& $localPython -B -m alembic -c backend/alembic.ini upgrade head
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $localPython -B -m alembic -c backend/alembic.ini check
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $localPython -B -m app.bootstrap
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$env:E2E_PYTHON = $localPython
$env:E2E_ADMIN_EMAIL = $localValues.BOOTSTRAP_ADMIN_EMAIL
$env:E2E_ADMIN_PASSWORD = $localValues.BOOTSTRAP_ADMIN_PASSWORD
if (!$env:E2E_BROWSER) { $env:E2E_BROWSER = 'msedge' }
Set-Location -LiteralPath (Join-Path $root 'frontend')
npm.cmd run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
npm.cmd run test:e2e
exit $LASTEXITCODE
