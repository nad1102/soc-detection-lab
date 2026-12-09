param(
  [string]$Root = (Split-Path -Parent $PSScriptRoot),
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not $Sigma) { $Sigma = "sigma" }

$fixtures = Join-Path $PSScriptRoot "windows"
$rules = Join-Path (Join-Path $Root "detections") "sigma"
$fail = 0
$pass = 0

function Read-Events {
  param([string]$Path)
  @(Get-Content $Path | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_ | ConvertFrom-Json })
}

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  if ($Ok) { $script:pass++ } else { $script:fail++ }
  "{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail
}

function Invoke-SigmaMatch {
  param(
    [string]$Rule,
    [string]$Fixture,
    [string]$Product,
    [string]$Service,
    [string]$Category
  )
  $args = @("match", $Rule, "--events", $Fixture, "--product", $Product)
  if ($Service) { $args += @("--service", $Service) }
  if ($Category) { $args += @("--category", $Category) }
  $out = & $Sigma @args 2>&1
  $code = $LASTEXITCODE
  $text = $out -join " "
  $m = [regex]::Match($text, '(\d+) match(?:es)? of (\d+) rule')
  $count = if ($m.Success) { [int]$m.Groups[1].Value } else { -1 }
  return @{
    Valid = ($code -eq 0 -and $m.Success)
    Count = $count
  }
}

# R1: five 4625 for one user inside a real 10-minute sliding window.
function Test-R1Window {
  param($Events, [int]$Threshold = 5, [int]$Minutes = 10)
  $failed = @($Events | Where-Object { $_.EventID -eq 4625 })
  foreach ($anchor in $failed) {
    $start = [datetime]$anchor.'@timestamp'
    $end = $start.AddMinutes($Minutes)
    $count = 0
    foreach ($e in $failed) {
      if ($e.TargetUserName -ne $anchor.TargetUserName) { continue }
      $t = [datetime]$e.'@timestamp'
      if ($t -ge $start -and $t -le $end) { $count++ }
    }
    if ($count -ge $Threshold) { return $true }
  }
  return $false
}

$r1Base = Invoke-SigmaMatch -Rule (Join-Path $rules "R1-brute-force.yml") `
  -Fixture (Join-Path $fixtures "R1-positive.jsonl") -Product windows -Service security
Add-Result "R1 Sigma base" ($r1Base.Valid -and $r1Base.Count -ge 1) "sigma matches=$($r1Base.Count)"
Add-Result "R1 window positive" (Test-R1Window (Read-Events (Join-Path $fixtures "R1-positive.jsonl"))) "5 failures inside 10m"
Add-Result "R1 window short negative" (-not (Test-R1Window (Read-Events (Join-Path $fixtures "R1-negative.jsonl")))) "only 4 failures"
Add-Result "R1 window spread negative" (-not (Test-R1Window (Read-Events (Join-Path $fixtures "R1-window-negative.jsonl")))) "5 failures spread over 12m"

# R2: three case-insensitive keyword 4104 events per host inside 5 minutes.
$keywords = @("DownloadString", "IEX", "FromBase64String", "amsiInitFailed")
function Get-R2Hits {
  param($Events)
  $hits = @()
  foreach ($e in $Events) {
    if ($e.EventID -ne 4104 -or -not $e.ScriptBlockText) { continue }
    $text = $e.ScriptBlockText.ToLowerInvariant()
    foreach ($kw in $keywords) {
      if ($text.Contains($kw.ToLowerInvariant())) { $hits += $e; break }
    }
  }
  return $hits
}
function Test-R2Window {
  param($Events, [int]$Threshold = 3, [int]$Minutes = 5)
  $hits = @(Get-R2Hits $Events)
  foreach ($anchor in $hits) {
    $start = [datetime]$anchor.'@timestamp'
    $end = $start.AddMinutes($Minutes)
    $count = 0
    foreach ($e in $hits) {
      if ($e.Computer -ne $anchor.Computer) { continue }
      $t = [datetime]$e.'@timestamp'
      if ($t -ge $start -and $t -le $end) { $count++ }
    }
    if ($count -ge $Threshold) { return $true }
  }
  return $false
}

$r2Base = Invoke-SigmaMatch -Rule (Join-Path $rules "R2-powershell-4104.yml") `
  -Fixture (Join-Path $fixtures "R2-positive.jsonl") -Product windows -Service powershell
Add-Result "R2 Sigma base" ($r2Base.Valid -and $r2Base.Count -ge 1) "sigma matches=$($r2Base.Count)"
Add-Result "R2 window positive" (Test-R2Window (Read-Events (Join-Path $fixtures "R2-positive.jsonl"))) "3 keyword blocks inside 5m"
Add-Result "R2 window benign negative" (-not (Test-R2Window (Read-Events (Join-Path $fixtures "R2-negative.jsonl")))) "no keyword blocks"
Add-Result "R2 window spread negative" (-not (Test-R2Window (Read-Events (Join-Path $fixtures "R2-window-negative.jsonl")))) "3 blocks spread over 6m"
Add-Result "R2 lowercase positive" (Test-R2Window (Read-Events (Join-Path $fixtures "R2-lowercase-positive.jsonl"))) "lowercase iex/downloadstring still matches"

# R3: five failures then a type 3/10 success for the same user+IP within 15m.
function Test-R3 {
  param($Events)
  $events = @($Events | Sort-Object { [datetime]$_.'@timestamp' })
  $success = @($events | Where-Object { $_.EventID -eq 4624 -and $_.LogonType -in @("3", "10") })
  foreach ($s in $success) {
    $end = [datetime]$s.'@timestamp'
    $start = $end.AddMinutes(-15)
    $failures = @($events | Where-Object {
      $_.EventID -eq 4625 -and $_.TargetUserName -eq $s.TargetUserName -and
      $_.IpAddress -eq $s.IpAddress -and
      ([datetime]$_.'@timestamp') -ge $start -and ([datetime]$_.'@timestamp') -le $end
    })
    if ($failures.Count -ge 5) { return $true }
  }
  return $false
}
Add-Result "R3 sequence positive" (Test-R3 (Read-Events (Join-Path $fixtures "R3-positive.jsonl"))) "5 failures then type 3 success"
Add-Result "R3 type-2 negative" (-not (Test-R3 (Read-Events (Join-Path $fixtures "R3-negative.jsonl")))) "type 2 success must not match"
Add-Result "R3 multi-user negative" (-not (Test-R3 (Read-Events (Join-Path $fixtures "R3-multiuser-negative.jsonl")))) "failures split across users/IPs"
Add-Result "R3 multi-IP negative" (-not (Test-R3 (Read-Events (Join-Path $fixtures "R3-multiip-negative.jsonl")))) "same user, failures split across two IPs"
Add-Result "R3 timeout negative" (-not (Test-R3 (Read-Events (Join-Path $fixtures "R3-timeout-negative.jsonl")))) "success 16m after last failure (20m span > 15m maxspan)"
Add-Result "R3 LogonType 10 positive" (Test-R3 (Read-Events (Join-Path $fixtures "R3-lt10-positive.jsonl"))) "RDP success still matches"

# R4: fixture schema / first-seen-country logic. This is NOT the New Terms engine.
function Test-R4 {
  param($Events)
  $successful = @($Events | Where-Object { $_.ResultType -eq 0 })
  foreach ($group in ($successful | Group-Object UserPrincipalName)) {
    $countries = @($group.Group | ForEach-Object { $_.Location.countryOrRegion } | Sort-Object -Unique)
    if ($countries.Count -gt 1) { return $true }
  }
  return $false
}
Add-Result "R4 country positive" (Test-R4 (Read-Events (Join-Path $fixtures "R4-positive.jsonl"))) "two successful countries for one UPN"
Add-Result "R4 same-country negative" (-not (Test-R4 (Read-Events (Join-Path $fixtures "R4-negative.jsonl")))) "one country only"
Add-Result "R4 failed-login negative" (-not (Test-R4 (Read-Events (Join-Path $fixtures "R4-failed-country-negative.jsonl")))) "country 2 is ResultType 50126 and must be ignored"
Write-Output "NOTE R4: this harness checks fixture schema + country cardinality; it does not run the Elastic New Terms engine."

# R5: actual Sigma match against process_creation fixtures.
function Test-R5 {
  param([string]$Fixture)
  $rule = Join-Path $rules "R5-office-child-shell.yml"
  $r = Invoke-SigmaMatch -Rule $rule -Fixture (Join-Path $fixtures $Fixture) `
    -Product windows -Category process_creation
  return $r
}
$r5p = Test-R5 "R5-positive.json"
$r5n = Test-R5 "R5-negative.json"
Add-Result "R5 Sigma positive" ($r5p.Valid -and $r5p.Count -ge 1) "WINWORD -> cmd must match"
Add-Result "R5 Sigma negative" ($r5n.Valid -and $r5n.Count -eq 0) "explorer -> cmd must not match"

# R6: schtasks /create with suspicious command path/tool.
$r6p = Invoke-SigmaMatch -Rule (Join-Path $rules "R6-scheduled-task-creation.yml") `
  -Fixture (Join-Path $fixtures "R6-positive.jsonl") -Product windows -Category process_creation
$r6n = Invoke-SigmaMatch -Rule (Join-Path $rules "R6-scheduled-task-creation.yml") `
  -Fixture (Join-Path $fixtures "R6-negative.jsonl") -Product windows -Category process_creation
Add-Result "R6 Sigma positive" ($r6p.Valid -and $r6p.Count -ge 1) "schtasks -> powershell/public must match"
Add-Result "R6 Sigma negative" ($r6n.Valid -and $r6n.Count -eq 0) "query and benign task must not match"

# R7: LSASS process_access with credential-dump rights.
$r7p = Invoke-SigmaMatch -Rule (Join-Path $rules "R7-lsass-memory-access.yml") `
  -Fixture (Join-Path $fixtures "R7-positive.jsonl") -Product windows -Category process_access
$r7n = Invoke-SigmaMatch -Rule (Join-Path $rules "R7-lsass-memory-access.yml") `
  -Fixture (Join-Path $fixtures "R7-negative.jsonl") -Product windows -Category process_access
Add-Result "R7 Sigma positive" ($r7p.Valid -and $r7p.Count -ge 1) "procdump/powershell -> lsass must match"
Add-Result "R7 Sigma negative" ($r7n.Valid -and $r7n.Count -eq 0) "MsMpEng and 0x1000 must not match"

Write-Output "== summary =="
Write-Output "cases=$($pass + $fail) pass=$pass failures=$fail"
exit $fail
