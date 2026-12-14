# Builds k970unlock.exe. Needs PyInstaller:  pip install pyinstaller
$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
# Prefer the copy that ships in this folder; fall back to the tree it was built from.
$dll = Join-Path $here "libusb64.dll"
if (-not (Test-Path $dll)) { $dll = Join-Path (Split-Path $here) "unlock\libusb64.dll" }
if (-not (Test-Path $dll)) {
  throw "libusb64.dll not found. Put a 64-bit libusb-1.0 build named libusb64.dll next to build.ps1. See NOTICE."
}

# PyInstaller writes its progress log to stderr, and under Windows PowerShell 5.1
# that trips $ErrorActionPreference="Stop" even on a completely clean build.
# Judge it by its exit code instead.
$ErrorActionPreference = "Continue"
# --onedir, not --onefile: a onefile exe unpacks itself into %TEMP% on every
# launch, which fails outright where TEMP is restricted. onedir runs in place,
# starts faster, and trips antivirus heuristics far less often. The tool already
# ships beside a bootloaders folder, so a folder costs nothing.
# --noconfirm: without it PyInstaller stops to ask before replacing a non-empty
# dist folder, and that prompt can never be answered from a script.
pyinstaller --onedir --console --clean --noconfirm `
  --name k970unlock `
  --add-binary "$dll;." `
  --hidden-import usb.backend.libusb1 `
  --hidden-import serial.tools.list_ports `
  (Join-Path $here "k970unlock.py")
$rc = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($rc -ne 0) { throw "pyinstaller failed with exit code $rc" }

# libusb is LGPL, so its notice has to travel with the binary we ship.
foreach ($f in @("LICENSE", "NOTICE", "README.md")) {
  $src = Join-Path $here $f
  if (Test-Path $src) { Copy-Item $src (Join-Path $here "dist\k970unlock") -Force }
}

$exe = Join-Path $here "dist\k970unlock\k970unlock.exe"
if (-not (Test-Path $exe)) { throw "pyinstaller reported success but $exe is missing" }
Write-Host "`nBuilt: $exe"
Write-Host "Ship the dist\k970unlock folder as it is. Do NOT add Huawei's images to it."
Write-Host "Each user supplies 'bootloaders\hisi970' themselves, from PotatoNV-next v2.2.1."
Write-Host "Sanity-check the build with:  .\dist\k970unlock\k970unlock.exe --check --loader <folder>"
