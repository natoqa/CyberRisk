$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $root '.tools/venv313/Scripts/python.exe'
if (!(Test-Path -LiteralPath $python)) { $python = (Get-Command python).Source }
$api = $null
$lab = $null
try {
    $api = Start-Process -FilePath $python -ArgumentList @('-B','-m','uvicorn','--app-dir','backend','app.main:app','--host','127.0.0.1','--port','8000') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $lab = Start-Process -FilePath $python -ArgumentList @('-B','-m','streamlit','run','streamlit_app/app.py','--server.address','127.0.0.1','--server.port','8501') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    Write-Output 'Scientific Lab is available at http://127.0.0.1:8501 once started.'
    Write-Output 'Vite serves the workspace at http://127.0.0.1:5173.'
    Push-Location -LiteralPath (Join-Path $root 'frontend')
    try { npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort }
    finally { Pop-Location }
}
finally {
    foreach ($service in @($api, $lab)) {
        if ($null -ne $service -and !$service.HasExited) { Stop-Process -Id $service.Id }
    }
}
