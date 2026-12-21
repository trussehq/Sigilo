# The self-test (what selftest.sh does on Linux) on Windows: the three roles run here, the services run somewhere
# else (services.sh). Halfway the network to the services is cut and restored, which needs an administrator
# shell; without one it asks you to do it by hand.
#   .\selftest.ps1 -Services 192.0.2.10 [-Port 18081] [-App target\debug\sigilo-example-app.exe]
param([Parameter(Mandatory)][string]$Services, [int]$Port = 18081, [string]$App = "target\debug\sigilo-example-app.exe")
$ErrorActionPreference = "Stop"
$run = -join ((48..57) + (97..102) | Get-Random -Count 6 | ForEach-Object { [char]$_ })
$out = Join-Path $env:TEMP "sigilo-selftest-$run"
$shared = "$out\shared"
New-Item -ItemType Directory $shared, "$out\data" | Out-Null
Write-Host "results in $out"
$env:SIGILO_EXAMPLE_DELIVERY = "ws://${Services}:${Port}/v0/ws"
$env:SIGILO_EXAMPLE_DIRECTORY = "http://${Services}:$($Port + 1)"
$env:SIGILO_EXAMPLE_LOGIN = "http://${Services}:$($Port + 2)"
$env:SIGILO_EXAMPLE_SHARED = $shared
$env:SIGILO_EXAMPLE_POLL_MS = "2000"

function Start-Role($role, $name, $partner, $window) {
  $env:SIGILO_EXAMPLE_SELFTEST = $role
  $env:SIGILO_EXAMPLE_NAME = "$name-$run"
  $env:SIGILO_EXAMPLE_PARTNER = "$partner-$run"
  $env:SIGILO_EXAMPLE_WINDOW = $window
  $env:SIGILO_EXAMPLE_DATA = "$out\data\$role"
  Start-Process $App -PassThru -RedirectStandardOutput "$out\$role.out" -RedirectStandardError "$out\$role.err"
}
$roles = @(
  (Start-Role ana ana bruno main),
  (Start-Role bruno bruno ana trusted),
  (Start-Role bruno2 bruno ana main),
  (Start-Role bruno3 bruno ana main)
)

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$cut = $false
$end = (Get-Date).AddMinutes(15)
try {
  while ((Get-Date) -lt $end) {
    if (-not $cut -and (Test-Path "$shared\cut-ready")) {
      $cut = $true
      if ($admin) { netsh advfirewall firewall add rule name=sigilo-cut dir=out action=block remoteip=$Services | Out-Null }
      else { Write-Host "CUT the network to $Services now (disconnect the VM's network)." }
      $cutEnd = (Get-Date).AddMinutes(5)
      while (-not ((Test-Path "$shared\offline-ana") -and (Test-Path "$shared\offline-bruno"))) {
        if ((Get-Date) -gt $cutEnd) { throw "the roles did not notice the cut" }
        # A role that failed (for example, it never noticed the cut) has exited: don't wait for it.
        if (Select-String -Path "$shared\*.log" -Pattern "^(FAIL|ERROR)" -Quiet) { break }
        Start-Sleep 1
      }
      if ($admin) { netsh advfirewall firewall delete rule name=sigilo-cut | Out-Null }
      else { Write-Host "Both noticed. RESTORE the network now." }
    }
    $done = 0
    foreach ($role in "ana", "bruno", "bruno2", "bruno3") {
      $log = "$shared\$role.log"
      if (-not (Test-Path $log)) { continue }
      $text = Get-Content $log
      if ($text -match "^(FAIL|ERROR)") { $text; throw "$role failed" }
      if ($text -match "^DONE") { $done++ }
    }
    if ($done -eq 4) { Get-Content "$shared\*.log"; Write-Host "SELFTEST PASSED"; return }
    Start-Sleep 2
  }
  throw "timed out"
} finally {
  if ($admin) { netsh advfirewall firewall delete rule name=sigilo-cut 2>$null | Out-Null }
  Get-Process sigilo-example-app -ErrorAction SilentlyContinue | Stop-Process -Force
}
