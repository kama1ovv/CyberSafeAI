# Run from this folder or the project root, using the project's Python 3.12 environment.
param([string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$source = Split-Path -Parent $PSScriptRoot
if (!$OutputDirectory) {
    $OutputDirectory = Join-Path (Split-Path -Parent $source) ('CyberSafeAI-Windows-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Select a new output directory.' }
$release = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$work = Join-Path $env:TEMP ('CyberSafeAI-' + [Guid]::NewGuid())
$python = Join-Path $source '.venv\Scripts\python.exe'
$previous = $env:PYTHONPATH
Push-Location $source
try {
    & $python -m pip install --target "$work\tools" 'pyinstaller==6.22.3'
    if ($LASTEXITCODE) { throw 'Build tools failed' }
    $env:PYTHONPATH = "$work\tools"
    & $python -m PyInstaller --workpath "$work\cache" --distpath $release windows\CyberSafeAI.spec
    if ($LASTEXITCODE) { throw 'Build failed' }
    $exe = Join-Path $release 'CyberSafeAI\CyberSafeAI.exe'
    $probe = Start-Process -FilePath $exe -ArgumentList '--self-test' -WindowStyle Hidden -Wait -PassThru
    if ($probe.ExitCode) { throw 'Executable diagnostics failed' }
    & $python -B windows\installer.py "$release\CyberSafeAI" "$release\CyberSafeAI-Setup.msi"
    if ($LASTEXITCODE) { throw 'Installer failed' }
    Copy-Item -LiteralPath 'windows\START.txt' -Destination $release
    Write-Output $release
} finally {
    Pop-Location
    $env:PYTHONPATH = $previous
}
