<#
.SYNOPSIS
  PivotHound installer for Windows (PowerShell 5.1 or 7+).
.DESCRIPTION
  Creates a virtual environment in .venv, installs the requirements, copies keys.env.example to keys.env (if missing) and runs a no-key example.
  Needs Python 3.10+ from https://www.python.org/downloads/ (tick "Add python.exe to PATH") or:  winget install Python.Python.3.12
.PARAMETER Extras
  Also install the optional tools (holehe, Sherlock, Maigret, user-scanner): requirements-extra.txt
.PARAMETER Image
  Also install the optional image-mode libraries (Pillow, imagehash, piexif, rapidocr): requirements-image.txt
.PARAMETER NoRun
  Do not run the example lookup at the end.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Extras -Image
#>
param([switch]$Extras, [switch]$Image, [switch]$NoRun)
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

# 1. find Python 3.10+ (the "py" launcher first, then python on PATH)
function Test-Py($exe, $pre) {
    try { return ((& $exe @pre -c "import sys; print(int(sys.version_info >= (3,10)))" 2>$null) -eq "1") } catch { return $false }
}
$py = $null
if ((Get-Command py -ErrorAction SilentlyContinue) -and (Test-Py "py" @("-3"))) { $py = @{ exe = "py"; pre = @("-3") } }
elseif ((Get-Command python -ErrorAction SilentlyContinue) -and (Test-Py "python" @())) { $py = @{ exe = "python"; pre = @() } }
if (-not $py) { throw "Python 3.10+ not found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH') or run: winget install Python.Python.3.12" }
function Invoke-Py { & $py.exe @($py.pre) @args }
Write-Host "Using $(Invoke-Py --version)"

# 2. virtual environment
if (-not (Test-Path ".venv\Scripts\python.exe")) { Invoke-Py -m venv .venv }
$vpy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
& $vpy -m pip install --upgrade pip | Out-Null
& $vpy -m pip install -r requirements.txt
if ($Image)  { & $vpy -m pip install -r requirements-image.txt }
if ($Extras) { & $vpy -m pip install -r requirements-extra.txt }

# 3. keys file (all keys are optional; PivotHound runs with none)
if (-not (Test-Path "keys.env")) { Copy-Item "keys.env.example" "keys.env"; Write-Host "Created keys.env - open it in a text editor and paste any API keys you have." }

# 4. example run
if (-not $NoRun) {
    Write-Host "`nExample lookup (no keys needed):"
    & $vpy pivothound.py username octocat --pivot 0 --no-variants --out "$PSScriptRoot\reports"
    Write-Host "`nOpen the newest folder under .\reports and double-click graph.html for the interactive entity map."
}
Write-Host "`nNext time:  .\.venv\Scripts\Activate.ps1   then   python pivothound.py email someone@example.com --pivot 1"
