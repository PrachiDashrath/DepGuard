# Turn the DepGuard guard OFF and give plain npm back.
$shimDir = Join-Path $HOME ".depguard-shim"
$userPath = [Environment]::GetEnvironmentVariable("Path","User")
if ($userPath -like "*$shimDir*") {
  $parts = $userPath -split ";" | Where-Object { $_ -and $_ -ne $shimDir }
  [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), "User")
  Write-Host "Removed $shimDir from your PATH."
}
if (Test-Path $shimDir) { Remove-Item -Recurse -Force $shimDir; Write-Host "Deleted $shimDir" }
Write-Host "DONE. Close this terminal and open a NEW one - npm is back to normal."
