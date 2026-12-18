param(
  [string]$Root = (Split-Path -Parent $PSScriptRoot),
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not $Sigma) { $Sigma = "sigma" }

$fixtures = Join-Path $PSScriptRoot "windows"
$rules = Join-Path (Join-Path $Root "detections") "sigma"
$ndjsonRules = Join-Path $Root "rules"
$eqlPath = Join-Path (Join-Path (Join-Path $Root "detections") "elastic") "rules.eql"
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

# R1: five 4625 for one non-machine user inside a real 10-minute sliding window.
function Test-R1Window {
  param($Events, [int]$Threshold = 5, [int]$Minutes = 10)
  $failed = @($Events | Where-Object {
    $_.EventID -eq 4625 -and $_.TargetUserName -and -not $_.TargetUserName.EndsWith('$')
  })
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

# R1b: five distinct non-machine TargetUserName values from 1 IP inside 10 minutes.
function Test-R1bWindow {
  param($Events, [int]$Threshold = 5, [int]$Minutes = 10)
  $failed = @($Events | Where-Object {
    $_.EventID -eq 4625 -and $_.TargetUserName -and -not $_.TargetUserName.EndsWith('$') -and
    $_.IpAddress -and $_.IpAddress -notin @("-", "127.0.0.1", "::1")
  })
  foreach ($anchor in $failed) {
    $start = [datetime]$anchor.'@timestamp'
    $end = $start.AddMinutes($Minutes)
    $users = @()
    foreach ($e in $failed) {
      if ($e.IpAddress -ne $anchor.IpAddress) { continue }
      $t = [datetime]$e.'@timestamp'
      if ($t -ge $start -and $t -le $end) { $users += $e.TargetUserName }
    }
    if ((@($users | Sort-Object -Unique)).Count -ge $Threshold) { return $true }
  }
  return $false
}

$r1Base = Invoke-SigmaMatch -Rule (Join-Path $rules "R1-brute-force.yml") `
  -Fixture (Join-Path $fixtures "R1-positive.jsonl") -Product windows -Service security
Add-Result "R1 Sigma base" ($r1Base.Valid -and $r1Base.Count -ge 1) "sigma matches=$($r1Base.Count)"
Add-Result "R1 window positive" (Test-R1Window (Read-Events (Join-Path $fixtures "R1-positive.jsonl"))) "5 failures inside 10m"
Add-Result "R1 window short negative" (-not (Test-R1Window (Read-Events (Join-Path $fixtures "R1-negative.jsonl")))) "only 4 failures"
Add-Result "R1 window spread negative" (-not (Test-R1Window (Read-Events (Join-Path $fixtures "R1-window-negative.jsonl")))) "5 failures spread over 12m"

$r1bBase = Invoke-SigmaMatch -Rule (Join-Path $rules "R1b-failed-logon-network.yml") `
  -Fixture (Join-Path $fixtures "R1b-positive.jsonl") -Product windows -Service security
$r1bBaseNeg = Invoke-SigmaMatch -Rule (Join-Path $rules "R1b-failed-logon-network.yml") `
  -Fixture (Join-Path $fixtures "R1b-local-ip-negative.jsonl") -Product windows -Service security
Add-Result "R1b Sigma base" ($r1bBase.Valid -and $r1bBase.Count -eq 5) "sigma matches=$($r1bBase.Count)"
Add-Result "R1b Sigma local/empty IP negative" ($r1bBaseNeg.Valid -and $r1bBaseNeg.Count -eq 0) "sigma matches=$($r1bBaseNeg.Count)"
Add-Result "R1b spray positive" (Test-R1bWindow (Read-Events (Join-Path $fixtures "R1b-positive.jsonl"))) "5 distinct users from 1 IP inside 10m"
Add-Result "R1b same-user negative" (-not (Test-R1bWindow (Read-Events (Join-Path $fixtures "R1b-negative.jsonl")))) "5 failures for 1 user is not spray"

# R2: three case-insensitive keyword 4104 events per host inside 5 minutes.
$keywords = @("DownloadString", "DownloadFile", "Net.WebClient", "IEX", "Invoke-Expression", "FromBase64String", "amsiInitFailed")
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

# R2a: single-event PowerShell download cradle / AMSI tamper.
$r2aPos = Invoke-SigmaMatch -Rule (Join-Path $rules "R2a-powershell-cradle-amsi.yml") `
  -Fixture (Join-Path $fixtures "R2a-positive.jsonl") -Product windows -Service powershell
$r2aNeg = Invoke-SigmaMatch -Rule (Join-Path $rules "R2a-powershell-cradle-amsi.yml") `
  -Fixture (Join-Path $fixtures "R2a-negative.jsonl") -Product windows -Service powershell
$r2SingleEvents = Read-Events (Join-Path $fixtures "R2-single-cradle.jsonl")
$r2aSingle = Invoke-SigmaMatch -Rule (Join-Path $rules "R2a-powershell-cradle-amsi.yml") `
  -Fixture (Join-Path $fixtures "R2-single-cradle.jsonl") -Product windows -Service powershell
Add-Result "R2a Sigma positive" ($r2aPos.Valid -and $r2aPos.Count -eq 3) "sigma matches=$($r2aPos.Count) expected=3"
Add-Result "R2a Sigma negative" ($r2aNeg.Valid -and $r2aNeg.Count -eq 0) "benign IWR/Get-Help/Base64 must not match"
Add-Result "R2 single cradle misses R2 burst" (-not (Test-R2Window $r2SingleEvents)) "single cradle is below R2 threshold 3"
Add-Result "R2a single cradle matches" ($r2aSingle.Valid -and $r2aSingle.Count -ge 1) "R2a catches single-event cradle (matches=$($r2aSingle.Count))"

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
$r5ext = Test-R5 "R5-positive-extended.jsonl"
$r5n = Test-R5 "R5-negative.json"
Add-Result "R5 Sigma positive" ($r5p.Valid -and $r5p.Count -ge 1) "WINWORD -> cmd must match"
Add-Result "R5 Sigma extended positive" ($r5ext.Valid -and $r5ext.Count -eq 2) "POWERPNT -> WMIC and OUTLOOK -> mshta must match (matches=$($r5ext.Count))"
Add-Result "R5 Sigma negative" ($r5n.Valid -and $r5n.Count -eq 0) "explorer -> cmd must not match"

# R6: schtasks /create or -create with suspicious command path/tool.
$r6p = Invoke-SigmaMatch -Rule (Join-Path $rules "R6-scheduled-task-creation.yml") `
  -Fixture (Join-Path $fixtures "R6-positive.jsonl") -Product windows -Category process_creation
$r6n = Invoke-SigmaMatch -Rule (Join-Path $rules "R6-scheduled-task-creation.yml") `
  -Fixture (Join-Path $fixtures "R6-negative.jsonl") -Product windows -Category process_creation
Add-Result "R6 Sigma positive" ($r6p.Valid -and $r6p.Count -eq 4) "schtasks /create and -create variants must match (matches=$($r6p.Count))"
Add-Result "R6 Sigma negative" ($r6n.Valid -and $r6n.Count -eq 0) "query and benign task must not match"

# R6b: Security 4698 TaskContent scheduled task creation.
$r6bp = Invoke-SigmaMatch -Rule (Join-Path $rules "R6b-scheduled-task-created-4698.yml") `
  -Fixture (Join-Path $fixtures "R6b-positive.jsonl") -Product windows -Service security
$r6bn = Invoke-SigmaMatch -Rule (Join-Path $rules "R6b-scheduled-task-created-4698.yml") `
  -Fixture (Join-Path $fixtures "R6b-negative.jsonl") -Product windows -Service security
Add-Result "R6b Sigma positive" ($r6bp.Valid -and $r6bp.Count -eq 2) "4698 TaskContent powershell/public must match (matches=$($r6bp.Count))"
Add-Result "R6b Sigma negative" ($r6bn.Valid -and $r6bn.Count -eq 0) "4698 vendor + OS xmlns tasks must not match"

# R7: LSASS process_access with credential-dump rights & full-path exclusions.
$r7p = Invoke-SigmaMatch -Rule (Join-Path $rules "R7-lsass-memory-access.yml") `
  -Fixture (Join-Path $fixtures "R7-positive.jsonl") -Product windows -Category process_access
$r7n = Invoke-SigmaMatch -Rule (Join-Path $rules "R7-lsass-memory-access.yml") `
  -Fixture (Join-Path $fixtures "R7-negative.jsonl") -Product windows -Category process_access
Add-Result "R7 Sigma positive" ($r7p.Valid -and $r7p.Count -eq 4) "procdump/powershell/masqueraded svchost + real lab EID 10 -> lsass must match (matches=$($r7p.Count))"
Add-Result "R7 Sigma negative" ($r7n.Valid -and $r7n.Count -eq 0) "Defender paths and 0x1000 must not match"

# Deployed NDJSON == detections/elastic/rules.eql check for EQL rules R5, R6, R6b, R7.
$eqlText = Get-Content $eqlPath -Raw
function Get-EqlBlock {
  param([string]$Marker)
  $escaped = [regex]::Escape($Marker)
  $m = [regex]::Match($eqlText, "(?ms)^// $escaped -[^\r\n]*\r?\n(?:^//[^\r\n]*\r?\n)*(?<q>(?:sequence|any where).*?)(?=\r?\n\r?\n//|\z)")
  if (-not $m.Success) { return "" }
  return (($m.Groups["q"].Value) -replace '\s+', ' ').Trim()
}
foreach ($ruleName in @("R3", "R5", "R6", "R6b", "R7")) {
  $ndObj = Get-Content (Join-Path $ndjsonRules "$ruleName.ndjson") -Raw | ConvertFrom-Json
  $ndNorm = (($ndObj.query) -replace '\s+', ' ').Trim()
  $eqlNorm = Get-EqlBlock $ruleName
  $ok = ($ndObj.type -eq "eql" -and $ndObj.language -eq "eql" -and $eqlNorm -ne "" -and $ndNorm -eq $eqlNorm)
  Add-Result "$ruleName NDJSON query == rules.eql block" $ok "type=$($ndObj.type) match=$($ndNorm -eq $eqlNorm)"
}

Write-Output "== summary =="
Write-Output "cases=$($pass + $fail) pass=$pass failures=$fail"
exit $fail
