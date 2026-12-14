# Turn the DepGuard guard OFF and give plain npm back.
$shimDir = Join-Path $HOME ".depguard-shim"
$userPath = [Environment]::GetEnvironmentVariable("Path","User")
if ($userPath -like "*$shimDir*") {
  $parts = $userPath -split ";" | Where-Object { $_ -and $_ -ne $shimDir }
  [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), "User")
  Write-Host "Removed $shimDir from your user PATH."
}
$machinePath = [Environment]::GetEnvironmentVariable("Path","Machine")
if ($machinePath -like "*$shimDir*") {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($isAdmin) {
    $parts = $machinePath -split ";" | Where-Object { $_ -and $_ -ne $shimDir }
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), "Machine")
    Write-Host "Removed $shimDir from your machine PATH."
  } else {
    Write-Host "Note: $shimDir is still in machine PATH. Run PowerShell as Administrator to remove it:"
    Write-Host "  [Environment]::SetEnvironmentVariable(`"Path`", (([Environment]::GetEnvironmentVariable(`"Path`",`"Machine`") -split `";`" | ? { `$_ -and `$_ -ne `"$shimDir`" }) -join `";`"), `"Machine`")"
  }
}
if (Test-Path $shimDir) { Remove-Item -Recurse -Force $shimDir; Write-Host "Deleted $shimDir" }
Write-Host "DONE. Close this terminal and open a NEW one - npm is back to normal."
