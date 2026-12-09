$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    throw "Missing .venv virtual environment. Create it with: py -3.13 -m venv .venv"
}
if (-not (Test-Path ".env")) {
    Write-Warning ".env not found. Copying .env.example to .env."
    Copy-Item ".env.example" ".env"
}
Write-Host "Applying database migrations..."
& ".\.venv\Scripts\python.exe" -m alembic upgrade head
if ($LASTEXITCODE -ne 0) {
    throw "Database migrations failed."
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw "Node.js is required but was not found in PATH."
}

Write-Host "Starting Secure Code Analyzer..."
$backend = Start-Process -PassThru -FilePath ".\.venv\Scripts\python.exe" -ArgumentList "-m","uvicorn","backend.app.main:app","--reload","--host","0.0.0.0","--port","8000" -WorkingDirectory $PSScriptRoot -WindowStyle Normal
$frontend = Start-Process -PassThru -FilePath "npm.cmd" -ArgumentList "run","dev","--","--host","0.0.0.0" -WorkingDirectory $PSScriptRoot -WindowStyle Normal

$lanAddresses = @(
    Get-NetIPConfiguration -ErrorAction SilentlyContinue |
        Where-Object { $_.NetAdapter.Status -eq "Up" } |
        ForEach-Object { $_.IPv4Address.IPAddress } |
        Where-Object { $_ -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' } |
        Select-Object -Unique
)

if ($lanAddresses.Count -gt 0) {
    foreach ($address in $lanAddresses) {
        Write-Host "LAN frontend: http://${address}:5173"
        Write-Host "API docs:    http://${address}:8000/docs"
    }
} else {
    Write-Warning "No private LAN IPv4 address was detected. Use 'ipconfig' to find your PC's IPv4 address."
}
Write-Host "Local:       http://127.0.0.1:5173"
Write-Host "Press Ctrl+C to stop this script. It will close the two child processes."
try {
    Wait-Process -Id $backend.Id,$frontend.Id
} finally {
    foreach ($process in @($backend, $frontend)) {
        if (!$process.HasExited) { $process.Kill() }
    }
}
