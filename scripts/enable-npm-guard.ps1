# Turn ON the DepGuard guard: plain `npm install ...` gets checked first, automatically.
# Run in PowerShell from anywhere:  powershell -ExecutionPolicy Bypass -File enable-npm-guard.ps1
$ErrorActionPreference = "Stop"
$depguardDir = Split-Path -Parent $PSScriptRoot           # the depguard folder (scripts\ is inside it)
$guardJs = Join-Path $depguardDir "src\guard.js"
if (-not (Test-Path $guardJs)) { throw "guard.js not found at $guardJs - run this from the real depguard folder." }

# Find the REAL npm before any shim exists, and remember it.
$realNpm = (where.exe npm | Where-Object { $_ -notlike "*depguard-shim*" -and $_ -like "*.cmd" } | Select-Object -First 1)
if (-not $realNpm) { $realNpm = (where.exe npm | Where-Object { $_ -notlike "*depguard-shim*" } | Select-Object -First 1) }
if (-not $realNpm) { throw "Could not find your real npm. Is Node.js installed?" }
Write-Host "Real npm: $realNpm"

$shimDir = Join-Path $HOME ".depguard-shim"
New-Item -ItemType Directory -Force -Path $shimDir | Out-Null
foreach ($name in @("npm.cmd","npm.ps1")) {
  $tpl = Get-Content (Join-Path $depguardDir "shim\$name") -Raw
  $tpl = $tpl.Replace("__REAL_NPM__", $realNpm).Replace("__GUARD_JS__", $guardJs)
  Set-Content -Path (Join-Path $shimDir $name) -Value $tpl -Encoding ASCII
}
Write-Host "Shim written to $shimDir"

# Put the shim FIRST in the PATH so `npm` finds the guard before the real npm.
# NOTE: Windows searches the MACHINE Path before the USER Path, and Node is
# usually installed machine-wide (C:\Program Files\nodejs) — so the shim must
# go in front of the MACHINE Path, which needs an Administrator PowerShell.
$userPath = [Environment]::GetEnvironmentVariable("Path","User")
if ($userPath -notlike "*$shimDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$shimDir;$userPath", "User")
  Write-Host "Added $shimDir to the front of your user PATH."
} else { Write-Host "Shim folder is already on your user PATH." }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$machinePath = [Environment]::GetEnvironmentVariable("Path","Machine")
if ($machinePath -notlike "*$shimDir*") {
  if ($isAdmin) {
    [Environment]::SetEnvironmentVariable("Path", "$shimDir;$machinePath", "Machine")
    Write-Host "Added $shimDir to the front of your MACHINE PATH (this is the one that makes it win)."
  } else {
    Write-Host ""
    Write-Host "ONE MORE STEP - this window is not Administrator, and Windows checks the"
    Write-Host "machine PATH (where real npm lives) BEFORE your user PATH, so the guard"
    Write-Host "cannot win yet. Open PowerShell as Administrator and run this one line:"
    Write-Host "  [Environment]::SetEnvironmentVariable(`"Path`", `"$shimDir;`" + [Environment]::GetEnvironmentVariable(`"Path`",`"Machine`"), `"Machine`")"
  }
} else { Write-Host "Shim folder is already at the front of your machine PATH." }

Write-Host ""
Write-Host "DONE. Close this terminal, open a NEW one, and plain 'npm install <pkg>' is now guarded."
Write-Host "Try:  npm install reqeusts   (should be BLOCKED, npm never runs)"
Write-Host "      npm install is-odd     (should be checked, then install normally)"
