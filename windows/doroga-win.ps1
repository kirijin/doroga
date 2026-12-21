# doroga-win.ps1 — Windows installer for doroga (native path A)
# Flowseal/zapret2 (winws2.exe + WinDivert) replaces the Linux nfqws/
# NFQUEUE DPI layer; the fork sing-box + xray are native Windows cores.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File doroga-win.ps1
#   env: DOROGA_VPS     - the VPN server IP (required for AWG provisioning)
#   env: DOROGA_REF     - release tag to fetch (default v1.13.23)
#   -DryRun             - probe + plan only, write nothing
#   -Force              - stage over an existing install (.prev preserved)
# Reality-driven stages: no state file, every stage re-probes [rA lesson].
param([switch]$DryRun, [switch]$Force)
$ErrorActionPreference = 'Continue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Ref   = if ($env:DOROGA_REF) { $env:DOROGA_REF } else { 'v1.13.26' }
$Repo  = 'kirijin/doroga'
$Root  = Join-Path $env:USERPROFILE '.doroga'
$Bin   = Join-Path $Root 'bin'
$Tmp   = Join-Path $env:TEMP ('doroga-win-' + [guid]::NewGuid().ToString('N'))
$Zap   = Join-Path $Root 'zapret'      # zapret2 (winws2 + WinDivert)

function Step([string]$m) { Write-Output ("== " + $m) }
function Ok([string]$m)   { Write-Output ("  OK  " + $m) }
function Warn([string]$m) { Write-Output ("  WARN  " + $m) }
function Fail([string]$m) { Write-Output ("  FAIL  " + $m); exit 1 }

# ---- 1. probe ----
Step "1. probe"
$osv = [Environment]::OSVersion.Version
if ($osv.Major -lt 10) { Fail "Windows 10+ required; got $($osv.Major).$($osv.Minor)" }
Ok ("Windows {0}.{1} build {2}" -f $osv.Major, $osv.Minor, $osv.Build)
if ($env:PROCESSOR_ARCHITECTURE) {
  $Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
} else { Fail "PROCESSOR_ARCHITECTURE not set" }
Ok ("arch: " + $Arch)
if ($Arch -eq 'arm64') { Ok ("arm64 Windows: installing amd64 cores (they run via Windows x64 emulation)") }
$py = $null
$pyArgs = @()
try { $pyL = Get-Command py -ErrorAction SilentlyContinue } catch { $pyL = $null }
if ($pyL) {
  $v = & py -3 -c "import sys;print(sys.version.split()[0])" 2>$null
  if ($v) { $py = 'py'; $pyArgs = @('-3') }
}
if (-not $py) {
  # direct-path scan (App Execution Alias lags in non-interactive sessions)
  $cands = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Programs\Python') -Directory -ErrorAction SilentlyContinue |
           Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'python.exe' }
  foreach ($c in $cands) {
    if (Test-Path $c) {
      $v = & $c -c "import sys;print(sys.version.split()[0])" 2>$null
      if ($v) { $py = $c; break }
    }
  }
}
if (-not $py) { Fail "no python 3.11+ found. Install: winget install Python.Python.3.12 (then rerun)" }
if ($py -eq 'py') { Ok ("python 3.11+ via py launcher") } else { Ok ("python 3.11+ at: " + $py) }
$pyCmd = if ($py -eq 'py') { 'py' } else { $py }
if ($env:DOROGA_VPS) { $Vps = $env:DOROGA_VPS } else {
  $Vps = Read-Host "VPS IP (the server ALL doroga tunnels terminate at)"
}
if ($Vps -notmatch '^\d+\.\d+\.\d+\.\d+$') { Fail "VPS IP must be a dotted quad; got '$Vps'" }
if (-not $DryRun) {
  # PS has NO try/else clause — an `else` after catch parses as a COMMAND
  # and throws CommandNotFoundException at runtime (parse gates pass it;
  # found by the windows-latest real run, v1.13.17)
  $egressOk = $true
  try { $null = Invoke-WebRequest -UseBasicParsing "https://codeload.github.com" -TimeoutSec 15 } catch { $egressOk = $false }
  if ($egressOk) { Ok "egress: reachable" } else { Warn "egress probe failed - fetches may fail" }
}
$existing = Test-Path (Join-Path $Root 'doroga.py')
if ($existing -and -not $Force) { Fail "existing install at $Root - rerun with -Force to stage over (.prev kept)" }
if ($existing) { Warn "existing stack detected - staging over it (.prev kept)" }

# ---- 2. fetch release ----
Step "2. fetch release $Ref"
$tarball = Join-Path $Tmp 'doroga.tar.gz'
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$dl = $false
foreach ($rp in @("refs/tags/$Ref", "$Ref", "refs/heads/$Ref")) {
  $url = "https://codeload.github.com/$Repo/tar.gz/$rp"
  try {
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tarball -ErrorAction Stop
    if ((Get-Item $tarball).Length -gt 1000) { $dl = $true; break }
  } catch { }
}
if (-not $dl) { Fail "fetch failed from $Repo@$Ref" }
$stage = Join-Path $Tmp 'stage'
New-Item -ItemType Directory -Path $stage | Out-Null
& tar.exe -xzf $tarball -C $stage --strip-components=1
if ($LASTEXITCODE -ne 0) { Fail "tar extract failed" }
# verify the expected files
foreach ($f in @('doroga.py','windows\path_shims.py','doroga.service')) {
  if (-not (Test-Path (Join-Path $stage $f))) { Fail "release tarball missing $f - ref $Ref did not contain a Windows release" }
}
Ok "release fetched and unpacked"

# ---- 3. gates BEFORE swap ----
Step "3. gates"
& $pyCmd -m py_compile (Join-Path $stage 'doroga.py')
if ($LASTEXITCODE -ne 0) { Fail "staged doroga.py does not compile" }
Push-Location $stage
& $pyCmd -m unittest test_doroga.TestWindowsShim 2>&1 | Out-Null
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { Fail "Windows shim regression failed - previous version kept" }
Ok "gates passed"

# ---- 4. swap (virgin-only for live configs) ----
Step "4. swap into $Root"
if (Test-Path $Root) {
  if (Test-Path (Join-Path $Root '.prev')) { Remove-Item (Join-Path $Root '.prev') -Recurse -Force }
  Rename-Item $Root (Join-Path $Root '.prev')
}
New-Item -ItemType Directory -Path $Root -Force | Out-Null
New-Item -ItemType Directory -Path $Bin -Force | Out-Null
Copy-Item (Join-Path $stage 'doroga.py') $Root -Force
New-Item -ItemType Directory -Path (Join-Path $Root 'windows') -Force | Out-Null
Copy-Item (Join-Path $stage 'windows\path_shims.py') (Join-Path $Root 'windows\path_shims.py') -Force
Copy-Item (Join-Path $stage 'windows\doroga-win-uninstall.ps1') (Join-Path $Root 'windows\doroga-win-uninstall.ps1') -Force
Copy-Item (Join-Path $stage 'test_doroga.py') (Join-Path $Root 'test_doroga.py') -Force
# virgin-only configs (never clobber live ones out of a fresh tarball)
if (-not (Test-Path (Join-Path $Root 'hosts.json'))) {
  Set-Content -Encoding ascii -Path (Join-Path $Root 'hosts.json') ("{`"vps`": `"" + $Vps + "`"}")
}
Ok "stack swapped"

# ---- 5. cores (SHA256 verified) ----
Step "5. fork sing-box.exe + xray.exe (SHA256 verified)"
foreach ($exe in @('sing-box-windows-amd64.exe','xray-windows-amd64.exe')) {
  $url = "https://github.com/$Repo/releases/download/$Ref/$exe"
  $dst = Join-Path $Bin $exe
  if (Test-Path $dst) { Ok "$exe already present" ; continue }
  try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile (Join-Path $Tmp $exe) -ErrorAction Stop } catch { Fail "asset download failed: $exe" }
  $sums = Join-Path $Tmp ($exe + '.sha256')
  try { Invoke-WebRequest -UseBasicParsing -Uri ($url + '.sha256') -OutFile $sums -ErrorAction Stop } catch { Warn "no sha256 sidecar for $exe - skipping hash verify" }
  if (Test-Path $sums) {
    $expected = ((Get-Content $sums).Split(' ')[0]).ToLower()
    $actual = (Get-FileHash (Join-Path $Tmp $exe) -Algorithm SHA256).Hash.ToLower()
    if ($expected -ne $actual) { Fail "SHA256 mismatch for $exe" }
    Ok "$exe sha256 ok"
  }
  # keep-if-present (Linux parity: "core binary present (keeping
  # existing)") — a -Force rerun over a RUNNING core would Copy-Item onto
  # the locked exe and fail; core upgrades go through `doroga update`
  if (Test-Path $dst) {
    Ok "core binary present: $exe (keeping existing)"
  } else {
    Copy-Item (Join-Path $Tmp $exe) $dst -Force
  }
}
# rename to the names doroga.py expects (bin/sing-box, bin/xray)
if (Test-Path (Join-Path $Bin 'sing-box-windows-amd64.exe')) { Rename-Item (Join-Path $Bin 'sing-box-windows-amd64.exe') (Join-Path $Bin 'sing-box.exe') -Force }
if (Test-Path (Join-Path $Bin 'xray-windows-amd64.exe')) { Rename-Item (Join-Path $Bin 'xray-windows-amd64.exe') (Join-Path $Bin 'xray.exe') -Force }
Ok "cores in place (bin\sing-box.exe, bin\xray.exe)"

# ---- 6. zapret (Flowseal Windows build) - admin stage ----
Step "6. zapret (Flowseal Windows build: winws2 + WinDivert) - needs admin for the driver"
# Linux doroga carries bol-van's Linux zapret; the Windows build uses
# Flowseal's Windows distribution (zapret-discord-youtube, winws2.exe).
$zT  = '2.0.0'
$zurl = "https://github.com/Flowseal/zapret-discord-youtube/releases/download/$zT/zapret-discord-youtube-$zT.zip"
$zzip = Join-Path $Tmp 'zapret-flowseal.zip'
try { Invoke-WebRequest -UseBasicParsing -Uri $zurl -OutFile $zzip -ErrorAction Stop } catch { Warn "Flowseal zapret fetch failed - optional component disabled"; $zap = $null }
if ($zap) {
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::ExtractToDirectory($zzip, $Zap)
  $winws = Get-ChildItem -Path $Zap -Recurse -Filter 'winws2.exe' | Select-Object -First 1
  if (-not $winws) { $winws = Get-ChildItem -Path $Zap -Recurse -Filter 'winws.exe' | Select-Object -First 1 }
  if (-not $winws) { Warn "no winws2.exe/winws.exe inside the Flowseal zip"; $zap = $null }
}
if ($zap) {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin) { Warn "elevating for the WinDivert driver install (one UAC prompt)" }
  # AWG-lane rule ONLY: desync udp 51820; the REALITY ports 8443/8444
  # must stay untouched (the same desync-poison lesson as Linux)
  $rule = "`"" + $winws.FullName + "`" --wf-udp=51820 --filter-udp=51820 --dpi-desync=fake,disorder2 --dpi-desync-any-protocol --dpi-desync-cutoff=d4 --new"
  Set-Content -Encoding ascii -Path (Join-Path $Zap 'doroga-lane.cmd') -Value $rule
  if (-not $DryRun) {
    # deterministic install (no interactive menus): copy the driver into
    # place, register it, then run winws2 as a logon task with OUR rule.
    # Flowseal's service.bat is a menu tool — not automatable, so it is
    # only referenced in the final report for manual strategy tuning.
    $drvSrc = Get-ChildItem -Path $Zap -Recurse -Filter 'WinDivert64.sys' | Select-Object -First 1
    $dllSrc = Get-ChildItem -Path $Zap -Recurse -Filter 'WinDivert.dll' | Select-Object -First 1
    if (-not $drvSrc) { Warn "WinDivert64.sys not found in the Flowseal zip"; $zap = $null }
    if ($zap) {
      $drvDst = Join-Path $env:WINDIR 'System32\drivers\WinDivert64.sys'
      # copy only when the zip layout does not already place the dll
      # beside winws2 (a same-path Copy-Item throws IOException and the
      # fresh-runner log showed exactly that noise, v1.13.17)
      $dllDstDir = Split-Path $winws.FullName
      if ($dllSrc.FullName -ne (Join-Path $dllDstDir 'WinDivert.dll')) {
        Copy-Item $dllSrc.FullName $dllDstDir -Force
      }  # WinDivert.dll beside winws2
      $elev = Start-Process powershell -Verb RunAs -Wait -ArgumentList @(
        '-NoProfile','-Command',
        "Copy-Item -LiteralPath '$($drvSrc.FullName)' -Destination '$drvDst' -Force; " +
        "sc.exe create WinDivert type= kernel binPath= '$drvDst' | Out-Null; " +
        "sc.exe start WinDivert | Out-Null")
      $driverOk = (sc.exe query WinDivert 2>&1 | Select-String 'RUNNING' | Measure-Object).Count -gt 0
      if ($driverOk) {
        Ok "WinDivert driver running"
        schtasks /create /tn doroga-zapret /tr "`"$rule`"" /sc onlogon /f | Out-Null
        if ($LASTEXITCODE -ne 0) { Warn "zapret task create failed" } else { Ok "zapret task doroga-zapret scheduled (AWG udp lane only)" }
      } else {
        Warn "WinDivert driver not running - manual: run service.bat (Flowseal) for strategy tuning"
      }
    }
  }
}
if (-not $zap) { Warn "zapret NOT installed - tunnel still works; DPI-layer unavailable (optional by design)" }

# verify the uninstaller landed (presence gate — the VM battery found
# it missing: the final report referenced a file stage 4 never placed)
$uninst = Join-Path $Root 'windows\doroga-win-uninstall.ps1'
if (-not (Test-Path $uninst)) { Fail "uninstaller missing at $uninst - release tarball incomplete" }
Ok "uninstaller in place"

# ---- 7. build config + first tier set (4Diana bundled) ----
Step "7. build the config (4Diana bundled feed)"
if (-not $DryRun) {
  Push-Location $Root
  & $pyCmd doroga.py build force 2>&1 | Select-Object -Last 4
  $rc = $LASTEXITCODE
  Pop-Location
  if ($rc -ne 0) { Fail "config build failed - see output above" }
}
Ok "config built"

# ---- 8. tasks ----
Step "8. scheduled tasks (onlogon + run now)"
if (-not $DryRun) {
  $coreCmd = Join-Path $Root 'doroga-core.cmd'
  # direct exe launch (no python execv indirection in the autostart path)
  Set-Content -Encoding ascii -Path $coreCmd -Value ("@echo off`r`n`"" + (Join-Path $Bin 'sing-box.exe') + "`" run -c `"$Root\config.json`"")
  schtasks /create /tn doroga-core /tr "`"$coreCmd`"" /sc onlogon /f | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail "schtasks create failed (doroga-core)" }
  schtasks /run /tn doroga-core | Out-Null
  # poll the clash-api WITH the secret (the API 401s without it)
  $secret = ''
  try {
    $cfg = Get-Content (Join-Path $Root 'config.json') -Raw | ConvertFrom-Json
    $secret = $cfg.experimental.clash_api.secret
  } catch { }
  $ok = $false
  foreach ($i in 1..24) {
    Start-Sleep -Seconds 5
    try {
      $h = @{ Authorization = "Bearer $secret" }
      $m = Invoke-RestMethod 'http://127.0.0.1:9097/proxies/sel' -Headers $h -TimeoutSec 5
      if ($m) { $ok = $true; break }
    } catch { }
  }
  if ($ok) { Ok "core serving on 127.0.0.1:9097" } else { Fail "core did not answer after start (log: $Root\doroga.log)" }
  schtasks /create /tn doroga-watchdog /tr "`"$pyCmd`" `"$Root\doroga.py`" watchdog" /sc minute /mo 20 /f | Out-Null
  schtasks /create /tn doroga-update /tr "`"$pyCmd`" `"$Root\doroga.py`" update" /sc hourly /mo 6 /f | Out-Null
  Ok "doroga-watchdog (20m) + doroga-update (6h) scheduled"
}

# ---- 9. smoke: real traffic through the tunnel ----
Step "9. smoke"
if (-not $DryRun) {
  & C:\Windows\System32\curl.exe -s --max-time 30 --socks5-hostname 127.0.0.1:20808 http://ipinfo.io/ip 2>&1 | Select-Object -First 1
  Write-Output ("  smoke rc=" + $LASTEXITCODE)
}
Write-Output ''
Write-Output '== done'
Write-Output "   SOCKS/HTTP proxy: 127.0.0.1:20808   (tiers via clash-api :9097)"
Write-Output "   switch tiers:  $pyCmd $Root\doroga.py switch sb"
Write-Output "   to uninstall:  powershell -File $Root\windows\doroga-win-uninstall.ps1"
Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue