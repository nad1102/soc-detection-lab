param(
  [string]$Root = (Split-Path -Parent $PSScriptRoot),
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not $Sigma) {
  $candidate = "D:\HyperV\python-embed\Scripts\sigma.exe"
  $Sigma = if (Test-Path $candidate) { $candidate } else { "sigma" }
}

$fixtures = Join-Path $PSScriptRoot "windows"
$rules = Join-Path (Join-Path $Root "detections") "sigma"
$fail = 0
$pass = 0

function Read-Events {
  param([string]$Path)
  Get-Content $Path | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_ | ConvertFrom-Json }
}

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  if ($Ok) { $script:pass++ } else { $script:fail++ }
  "{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail
}

# R1: five 4625 for one user
$r1p = Read-Events (Join-Path $fixtures "R1-positive.jsonl")
$r1n = Read-Events (Join-Path $fixtures "R1-negative.jsonl")
$r1pMax = ($r1p | Where-Object EventID -eq 4625 | Group-Object TargetUserName | Measure-Object Count -Maximum).Maximum
$r1nMax = ($r1n | Where-Object EventID -eq 4625 | Group-Object TargetUserName | Measure-Object Count -Maximum).Maximum
Add-Result "R1 positive" ($r1pMax -ge 5) "max 4625 per user=$r1pMax (expect >=5)"
Add-Result "R1 negative" ($r1nMax -lt 5) "max 4625 per user=$r1nMax (expect <5)"

# R2: three 4104 keyword events per host
$keywords = @("DownloadString", "IEX", "FromBase64String", "amsiInitFailed")
function Get-R2Max {
  param($Events)
  $hits = $Events | Where-Object {
    $ev = $_
    $ev.EventID -eq 4104 -and ($keywords | Where-Object { $ev.ScriptBlockText -and $ev.ScriptBlockText.Contains($_) })
  }
  $max = ($hits | Group-Object Computer | Measure-Object Count -Maximum).Maximum
  if (-not $max) { return 0 }
  return $max
}
$r2pMax = Get-R2Max (Read-Events (Join-Path $fixtures "R2-positive.jsonl"))
$r2nMax = Get-R2Max (Read-Events (Join-Path $fixtures "R2-negative.jsonl"))
Add-Result "R2 positive" ($r2pMax -ge 3) "max keyword 4104 per host=$r2pMax (expect >=3)"
Add-Result "R2 negative" ($r2nMax -lt 3) "max keyword 4104 per host=$r2nMax (expect <3)"

# R3: five failures then a type 3/10 success for same user+IP within 15m
function Test-R3 {
  param($Events)
  $events = $Events | Sort-Object { [datetime]$_.'@timestamp' }
  $success = $events | Where-Object { $_.EventID -eq 4624 -and $_.LogonType -in @("3", "10") }
  foreach ($s in $success) {
    $start = ([datetime]$s.'@timestamp').AddMinutes(-15)
    $failures = $events | Where-Object {
      $_.EventID -eq 4625 -and $_.TargetUserName -eq $s.TargetUserName -and
      $_.IpAddress -eq $s.IpAddress -and
      ([datetime]$_.'@timestamp') -ge $start -and ([datetime]$_.'@timestamp') -le ([datetime]$s.'@timestamp')
    }
    if ($failures.Count -ge 5) { return $true }
  }
  return $false
}
Add-Result "R3 positive" (Test-R3 (Read-Events (Join-Path $fixtures "R3-positive.jsonl"))) "5 failures then type 3 success"
Add-Result "R3 negative" (-not (Test-R3 (Read-Events (Join-Path $fixtures "R3-negative.jsonl")))) "type 2 success must not match"

# R4: first-seen country logic fixture (Elastic New Terms is the real engine)
function Test-R4 {
  param($Events)
  $ok = $Events | Where-Object ResultType -eq 0 | Group-Object UserPrincipalName | Where-Object {
    ($_.Group | ForEach-Object { $_.Location.countryOrRegion } | Sort-Object -Unique).Count -gt 1
  }
  return [bool]$ok
}
Add-Result "R4 positive" (Test-R4 (Read-Events (Join-Path $fixtures "R4-positive.jsonl"))) "different countries for one UPN (logic fixture)"
Add-Result "R4 negative" (-not (Test-R4 (Read-Events (Join-Path $fixtures "R4-negative.jsonl")))) "same country only"

# R5: actual Sigma match against process_creation fixtures
function Test-R5 {
  param([string]$Fixture)
  $rule = Join-Path $rules "R5-office-child-shell.yml"
  $out = & $Sigma match $rule --events (Join-Path $fixtures $Fixture) `
    --product windows --category process_creation --service sysmon 2>&1
  $text = $out -join " "
  $m = [regex]::Match($text, '(\d+) match(?:es)? of (\d+) rule')
  if ($m.Success) { return [int]$m.Groups[1].Value -ge 1 }
  return $false
}
Add-Result "R5 positive" (Test-R5 "R5-positive.json") "WINWORD -> cmd must match"
Add-Result "R5 negative" (-not (Test-R5 "R5-negative.json")) "explorer -> cmd must not match"

Write-Output "== summary =="
Write-Output "cases=10 pass=$pass failures=$fail"
exit $fail
