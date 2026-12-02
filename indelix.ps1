<#
  INDELIX control script (Windows PowerShell 5.1+). Requires Docker Desktop. Node.js is needed only to rebuild the UI.

    .\indelix.ps1 demo        build if needed, start everything, open the dashboard
    .\indelix.ps1 reset       wipe all state (fresh chain, fresh keys) and start again
    .\indelix.ps1 status      health of every service
    .\indelix.ps1 attack a01  run one attack as root in the victim (a01..a11)
    .\indelix.ps1 shell       open a ROOT shell on the victim (be the attacker yourself)
    .\indelix.ps1 heal        undo demo side effects (restart agent, flush firewall, remove hooks)
    .\indelix.ps1 bundle      export a court evidence bundle to .\evidence\
    .\indelix.ps1 verifier    open the zero-backend court verifier (works with the API stopped)
    .\indelix.ps1 test        forge + pytest + verifier vectors + phase 2/3/4 acceptance suites
    .\indelix.ps1 bench       measure E1-E10 -> docs\evidence\results.md
    .\indelix.ps1 ui          rebuild dashboard + verifier
    .\indelix.ps1 stop        stop the stack (state kept)
    .\indelix.ps1 logs [svc]  follow logs
#>
param([Parameter(Position = 0)][string]$Cmd = 'help', [Parameter(Position = 1)][string]$Arg = '')
# 'Continue': Windows PowerShell 5.1 turns docker's progress output on stderr into terminating errors under 'Stop'.
# Failures are raised explicitly with `throw` instead.
$ErrorActionPreference = 'Continue'
Set-Location -Path $PSScriptRoot
$env:MSYS_NO_PATHCONV = '1'
$Dash = 'http://localhost:7700'
$Api = 'http://localhost:7701'

function Say($m, $c = 'Cyan') { Write-Host "  > $m" -ForegroundColor $c }
function Ok($m) { Write-Host "  OK $m" -ForegroundColor Green }

function Assert-Docker {
  docker info --format '{{.ServerVersion}}' 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Say 'Starting Docker Desktop...' Yellow
    $dd = @("$env:LOCALAPPDATA\Programs\DockerDesktop\Docker Desktop.exe", "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($dd) { Start-Process $dd }
    for ($i = 0; $i -lt 60; $i++) { Start-Sleep 3; docker info 2>$null | Out-Null; if ($LASTEXITCODE -eq 0) { break } }
    if ($LASTEXITCODE -ne 0) { throw 'Docker is not running.' }
  }
}

function Build-UI([switch]$Force) {
  foreach ($p in @('dashboard', 'verifier')) {
    $dist = Join-Path $p 'dist\index.html'
    if ($Force -or -not (Test-Path $dist)) {
      if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "npm not found and $dist missing" }
      Say "Building $p ..."
      Push-Location $p
      if (-not (Test-Path node_modules)) { npm install --no-audit --no-fund | Out-Null }
      npx vite build | Out-Null
      Pop-Location
    }
  }
}

function Wait-Healthy([int]$Timeout = 120, [int]$History = 1) {
  # Ready = all 3 witnesses anchoring AND at least $History sealed seconds each (so the timeline is never empty).
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt $Timeout) {
    try {
      $s = Invoke-RestMethod "$Api/api/state" -TimeoutSec 2
      $live = @($s.nodes | Where-Object { -not $_.silent -and $_.lastEpoch -ge $History }).Count
      if ($live -ge 3) { Ok ("all 3 witnesses anchoring, {0} seconds of sealed history, after {1:N1} s" -f $History, $sw.Elapsed.TotalSeconds); return }
    } catch { }
    Start-Sleep -Milliseconds 700
  }
  throw 'Stack did not become healthy in time - run .\indelix.ps1 logs'
}

switch ($Cmd) {
  'demo' {
    Assert-Docker; Build-UI
    Say 'Starting the Indelix stack (chain, deployer, vault+collector, victim, gateway, watchtower, API, dashboard, traffic)...'
    docker compose up -d --build 2>&1 | Out-Null
    Wait-Healthy
    Ok "Dashboard  $Dash"
    Ok "SOC API    $Api/api/state"
    Ok "Ledger RPC http://localhost:8545"
    Start-Process $Dash
  }
  'reset' {
    Assert-Docker
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Say 'Stopping everything and deleting ALL state: ledger, keys, vault, logs, local stores, bundles...'
    docker compose kill 2>&1 | Out-Null          # state is being deleted anyway — no graceful shutdown needed
    docker compose down -v -t 0 2>&1 | Out-Null
    Say 'Starting fresh: new chain, new contract, new genesis keys escrowed to the auditor...'
    docker compose up -d 2>&1 | Out-Null
    Wait-Healthy -History 12
    Ok ("reset complete in {0:N1} s" -f $sw.Elapsed.TotalSeconds)
  }
  'status' {
    docker compose ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
    try {
      $s = Invoke-RestMethod "$Api/api/state" -TimeoutSec 3
      foreach ($n in $s.nodes) { "{0,-13} epoch {1,6}  silent={2}  seen {3}s ago" -f $n.name, $n.lastEpoch, $n.silent, $n.secondsSinceSeen }
      "counters: " + ($s.counters | ConvertTo-Json -Compress)
    } catch { Say 'SOC API not reachable' Yellow }
  }
  'attack' {
    if ($Arg -notmatch '^a(0[1-9]|1[01])$') { throw 'usage: .\indelix.ps1 attack a01..a11' }
    $f = (Get-ChildItem "demo\attacks\$Arg*.sh").Name
    docker compose exec -T -u root victim bash "/attacks/$f"
  }
  'shell' { Say 'You are root on victim-01. Every command you run is already on another machine.' Red; docker compose exec -u root victim bash }
  'heal' { Invoke-RestMethod -Method Post "$Api/api/demo/heal" | ConvertTo-Json }
  'bundle' {
    $m = Invoke-RestMethod -Method Post "$Api/api/bundle?node=victim-01"
    New-Item -ItemType Directory -Force evidence | Out-Null
    $out = "evidence\indelix-$($m.sha256.Substring(0,12)).indelix.json"
    Invoke-WebRequest "$Api/api/bundle/$($m.sha256)" -OutFile $out
    Ok "bundle $out  sha256=$($m.sha256)  ($($m.epochs) epochs, $($m.receipts) receipts, $($m.findings) findings)"
  }
  'verifier' { Start-Process (Resolve-Path 'verifier\dist\index.html') }
  'ui' { Build-UI -Force; Ok 'dashboard + verifier rebuilt' }
  'test' {
    Assert-Docker
    Say 'forge test (contract)'; docker run --rm -v "${PWD}\contracts:/work" -w /work ghcr.io/foundry-rs/foundry:stable "forge test" | Select-Object -Last 3
    Say 'pytest (indelix_core, tailer)'; docker compose run --rm tools python -m pytest -q tests 2>&1 | Select-Object -Last 2
    Say 'verifier test vectors (browser core)'; Push-Location verifier; node test/vectors.test.mjs; Pop-Location
    Say 'Phase 2 acceptance'; docker compose run --rm tools python -m scripts.phase2_check 2>&1 | Select-String 'PASS|FAIL|PHASE'
    Say 'Phase 3 acceptance'; docker compose run --rm tools python -m scripts.phase3_check 2>&1 | Select-String 'PASS|FAIL|PHASE'
    Say 'Phase 4 acceptance (all 11 attacks)'; docker compose run --rm tools python -m scripts.phase4_check 2>&1 | Select-String 'PASS|FAIL|PHASE'
  }
  'bench' {
    Push-Location verifier; node test/pq-bench.mjs; Pop-Location
    docker compose run --rm -e EVIDENCE_DIR=/opt/indelix/docs/evidence tools python -m bench.run_all
    Ok 'docs\evidence\results.md'
  }
  'stop' { docker compose stop }
  'logs' { if ($Arg) { docker compose logs -f --tail 100 $Arg } else { docker compose logs -f --tail 50 } }
  default { Get-Help $PSCommandPath -Detailed | Out-String | Write-Host; Get-Content $PSCommandPath -TotalCount 17 | Select-Object -Skip 1 }
}
