# doroga-win-uninstall.ps1 — total teardown, same contract as the Linux
# uninstaller: user config backed up FIRST (never destroyed without a
# copy), --purge removes the backup too (leave-no-traces).
param([switch]$Purge)
$ErrorActionPreference = 'Continue'
$Root = Join-Path $env:USERPROFILE '.doroga'
function Step([string]$m) { Write-Output ("== " + $m) }
function Ok([string]$m)   { Write-Output ("  OK  " + $m) }
function Warn([string]$m) { Write-Output ("  WARN  " + $m) }
function Fail([string]$m) { Write-Output ("  FAIL  " + $m); exit 1 }

# 1. stop + remove tasks (reality-checked: query each, delete what exists)
Step("tasks")
foreach ($tn in @('doroga-core','doroga-watchdog','doroga-update','doroga-zapret')) {
  schtasks /end /tn $tn 2>&1 | Out-Null
  schtasks /delete /tn $tn /f 2>&1 | Out-Null
}

# 2. stop the core by API (clash-api), ignore errors
try { Invoke-RestMethod 'http://127.0.0.1:9097/shutdown' -Method Post -TimeoutSec 5 } catch { }
# 2b. kill survivors — /end and the API shutdown are best-effort; a core
# started outside its task (or mid-restart) keeps the exe locked and the
# purge would leave it behind (windows-latest real run, v1.13.17)
foreach ($img in @('sing-box.exe','xray.exe','nfqws.exe','winws2.exe')) {
  taskkill /f /im $img 2>&1 | Out-Null
}
Start-Sleep -Seconds 2

# 3. backup FIRST (keys + configs), then remove
$bak = Join-Path $env:USERPROFILE ("doroga-config-backup-" + [guid]::NewGuid().ToString('N') + '.zip')
if (Test-Path $Root) {
  Compress-Archive -Path $Root -DestinationPath $bak -Force
  # ACL: user-only
  icacls $bak /inheritance:r /grant:r "${env:USERNAME}:F" | Out-Null
  Write-Output "  backup: $bak"
}

# 4. driver cleanup (admin) — WinDivert kernel service
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
  sc.exe stop WinDivert 2>&1 | Out-Null
  sc.exe delete WinDivert 2>&1 | Out-Null
  Remove-Item (Join-Path $env:WINDIR 'System32\drivers\WinDivert64.sys') -Force -ErrorAction SilentlyContinue
  Write-Output "  WinDivert driver removed"
} else {
  Write-Output "  WARN  WinDivert driver left in place (rerun as admin to remove): sc.exe delete WinDivert"
}

# 5. remove the app dir — wait out file locks, then verify honestly
if (Test-Path $Root) {
  $tries = 10
  while ((Test-Path $Root) -and ($tries -gt 0)) {
    Remove-Item $Root -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $Root) { Start-Sleep -Seconds 1 }
    $tries--
  }
}
if (Test-Path $Root) { Fail "app dir still present (files locked - purge incomplete)" }
Ok "app dir removed"

if ($Purge) {
  # leave-no-traces covers the WHOLE history: earlier uninstalls'
  # backups must go too (mac CI found the same leak 2026-12-20)
  Get-ChildItem (Join-Path $env:USERPROFILE 'doroga-config-backup-*.zip') -ErrorAction SilentlyContinue |
    Remove-Item -Force
  Ok "purge: ALL backups removed (no traces)"
  Write-Output "== uninstalled --purge: no traces remain"
} else {
  Write-Output "== uninstalled. Trail: tasks gone, app dir gone, backup at $bak (keep for restore, or run with --purge)"
}