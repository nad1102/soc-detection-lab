param(
  [string]$Elastic = "http://192.168.12.3:9200",
  [string]$User,
  [string]$Password
)

$ErrorActionPreference = "Stop"
$windowsFixtures = Join-Path (Split-Path -Parent $PSScriptRoot) "windows"

if (-not $User -or -not $Password) {
  $cred = "D:\HyperV\cred.txt"
  if (Test-Path $cred) {
    $inElk = $false
    foreach ($line in Get-Content $cred) {
      $t = $line.Trim()
      if ($t -match '^\[(.+)\]$') { $inElk = ($matches[1] -match 'ELK - Elasticsearch'); continue }
      if ($inElk -and $t -match '^user\s*[:=]\s*(.+)$') { $User = $matches[1].Trim() }
      if ($inElk -and $t -match '^password\s*[:=]\s*(.+)$') { $Password = $matches[1].Trim() }
    }
  }
}
if (-not $User -or -not $Password) { throw "Set -User/-Password or ELK_USER/ELK_PASSWORD" }

$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${User}:${Password}"))
$headers = @{ Authorization = "Basic $auth" }
$pass = 0
$fail = 0

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  if ($Ok) { $script:pass++ } else { $script:fail++ }
  "{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail
}

function Reset-Index {
  param([string]$Index, [string]$Fixture)
  try { Invoke-RestMethod -Uri "$Elastic/$Index" -Method Delete -Headers $headers | Out-Null } catch {}
  $body = New-Object System.Text.StringBuilder
  foreach ($line in (Get-Content $Fixture | Where-Object { $_.Trim() -ne "" })) {
    [void]$body.AppendLine('{"index":{"_index":"' + $Index + '"}}')
    [void]$body.AppendLine($line)
  }
  $r = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=true" -Method Post -Headers $headers `
    -ContentType "application/x-ndjson" -Body $body.ToString()
  if ($r.errors) { throw "bulk index failed for $Index" }
}

function Get-MaxBucket {
  param($Response, [string]$Agg)
  $buckets = $Response.aggregations.$Agg.buckets
  if (-not $buckets) { return 0 }
  return ($buckets | Measure-Object doc_count -Maximum).Maximum
}

# R1: max 4625 per user
Reset-Index "soclab-win-r1-pos" (Join-Path $windowsFixtures "R1-positive.jsonl")
Reset-Index "soclab-win-r1-neg" (Join-Path $windowsFixtures "R1-negative.jsonl")
$r1Body = @{
  size = 0
  query = @{ term = @{ EventID = 4625 } }
  aggs = @{ users = @{ terms = @{ field = "TargetUserName.keyword"; size = 20 } } }
} | ConvertTo-Json -Depth 10
$r1p = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1Body
$r1n = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1Body
Add-Result "R1 Elastic positive" ((Get-MaxBucket $r1p "users") -ge 5) "max=$((Get-MaxBucket $r1p 'users'))"
Add-Result "R1 Elastic negative" ((Get-MaxBucket $r1n "users") -lt 5) "max=$((Get-MaxBucket $r1n 'users'))"

# R2: max keyword 4104 per host
Reset-Index "soclab-win-r2-pos" (Join-Path $windowsFixtures "R2-positive.jsonl")
Reset-Index "soclab-win-r2-neg" (Join-Path $windowsFixtures "R2-negative.jsonl")
$r2Body = @{
  size = 0
  query = @{
    bool = @{
      filter = @(@{ term = @{ EventID = 4104 } })
      should = @(
        @{ wildcard = @{ "ScriptBlockText.keyword" = "*DownloadString*" } },
        @{ wildcard = @{ "ScriptBlockText.keyword" = "*IEX*" } },
        @{ wildcard = @{ "ScriptBlockText.keyword" = "*FromBase64String*" } },
        @{ wildcard = @{ "ScriptBlockText.keyword" = "*amsiInitFailed*" } }
      )
      minimum_should_match = 1
    }
  }
  aggs = @{ hosts = @{ terms = @{ field = "Computer.keyword"; size = 20 } } }
} | ConvertTo-Json -Depth 10
$r2p = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
$r2n = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
Add-Result "R2 Elastic positive" ((Get-MaxBucket $r2p "hosts") -ge 3) "max=$((Get-MaxBucket $r2p 'hosts'))"
Add-Result "R2 Elastic negative" ((Get-MaxBucket $r2n "hosts") -lt 3) "max=$((Get-MaxBucket $r2n 'hosts'))"

# R3: EQL sequence
function Test-R3Eql {
  param([string]$Index)
  $query = 'sequence by TargetUserName.keyword, IpAddress.keyword with maxspan=15m [any where EventID == 4625] with runs=5 [any where EventID == 4624 and LogonType in ("3","10")]'
  $body = @{ query = $query; size = 10 } | ConvertTo-Json -Depth 5
  $r = Invoke-RestMethod -Uri "$Elastic/$Index/_eql/search" -Method Post -Headers $headers -ContentType "application/json" -Body $body
  if ($r.hits.sequences) { return ($r.hits.sequences.Count -gt 0) }
  return $false
}
Reset-Index "soclab-win-r3-pos" (Join-Path $windowsFixtures "R3-positive.jsonl")
Reset-Index "soclab-win-r3-neg" (Join-Path $windowsFixtures "R3-negative.jsonl")
Add-Result "R3 Elastic positive" (Test-R3Eql "soclab-win-r3-pos") "EQL sequence"
Add-Result "R3 Elastic negative" (-not (Test-R3Eql "soclab-win-r3-neg")) "EQL sequence"

# R4: country cardinality per UPN (logic equivalent; New Terms engine not used here)
function Test-R4 {
  param([string]$Index)
  $body = @{
    size = 0
    aggs = @{
      users = @{
        terms = @{ field = "UserPrincipalName.keyword"; size = 20 }
        aggs = @{ countries = @{ cardinality = @{ field = "Location.countryOrRegion.keyword" } } }
      }
    }
  } | ConvertTo-Json -Depth 10
  $r = Invoke-RestMethod -Uri "$Elastic/$Index/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $body
  foreach ($b in $r.aggregations.users.buckets) {
    if ($b.countries.value -gt 1) { return $true }
  }
  return $false
}
Reset-Index "soclab-win-r4-pos" (Join-Path $windowsFixtures "R4-positive.jsonl")
Reset-Index "soclab-win-r4-neg" (Join-Path $windowsFixtures "R4-negative.jsonl")
Add-Result "R4 Elastic positive" (Test-R4 "soclab-win-r4-pos") "country cardinality >1"
Add-Result "R4 Elastic negative" (-not (Test-R4 "soclab-win-r4-neg")) "country cardinality =1"

# R5: EQL process-creation
function Test-R5Eql {
  param([string]$Index)
  $query = 'any where EventID == 1 and (ParentImage : "*WINWORD.EXE" or ParentImage : "*EXCEL.EXE") and (Image : "*cmd.exe" or Image : "*powershell.exe" or Image : "*rundll32.exe" or Image : "*mshta.exe" or Image : "*wscript.exe" or Image : "*regsvr32.exe" or Image : "*certutil.exe" or Image : "*bitsadmin.exe")'
  $body = @{ query = $query; size = 10 } | ConvertTo-Json -Depth 5
  $r = Invoke-RestMethod -Uri "$Elastic/$Index/_eql/search" -Method Post -Headers $headers -ContentType "application/json" -Body $body
  return ([int]$r.hits.total.value -gt 0)
}
Reset-Index "soclab-win-r5-pos" (Join-Path $windowsFixtures "R5-positive.json")
Reset-Index "soclab-win-r5-neg" (Join-Path $windowsFixtures "R5-negative.json")
Add-Result "R5 Elastic positive" (Test-R5Eql "soclab-win-r5-pos") "EQL process creation"
Add-Result "R5 Elastic negative" (-not (Test-R5Eql "soclab-win-r5-neg")) "EQL process creation"

Write-Output "== summary =="
Write-Output "cases=10 pass=$pass failures=$fail"
exit $fail
