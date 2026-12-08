param(
  [string]$Elastic = $(if ($env:ELK_URL) { $env:ELK_URL } else { "http://localhost:9200" }),
  [string]$Kibana = $(if ($env:KIBANA_URL) { $env:KIBANA_URL } else { "http://localhost:5601" }),
  [string]$User = $env:ELK_USER,
  [string]$Password = $env:ELK_PASSWORD,
  [string]$CredFile
)

$ErrorActionPreference = "Stop"
$testsRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent $testsRoot

if ((-not $User -or -not $Password) -and $CredFile) {
  if (Test-Path $CredFile) {
    $inElk = $false
    foreach ($line in Get-Content $CredFile) {
      $t = $line.Trim()
      if ($t -match '^\[(.+)\]$') { $inElk = ($matches[1] -match 'ELK - Elasticsearch'); continue }
      if ($inElk -and $t -match '^user\s*[:=]\s*(.+)$') { $User = $matches[1].Trim() }
      if ($inElk -and $t -match '^password\s*[:=]\s*(.+)$') { $Password = $matches[1].Trim() }
    }
  }
}
if (-not $User -or -not $Password) {
  throw "Set ELK_USER/ELK_PASSWORD (or pass -CredFile), plus ELK_URL/KIBANA_URL if not localhost."
}

$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${User}:${Password}"))
$esHeaders = @{ Authorization = "Basic $auth" }
$kibanaHeaders = @{ Authorization = "Basic $auth"; "kbn-xsrf" = "true" }
$index = "soclab-r4-nt-test"
$ruleId = "soclab-r4-nt-test-" + ([guid]::NewGuid().ToString("N").Substring(0, 8))

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  Write-Host ("{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail)
  return $Ok
}

$pass = $true
try {
  # 1. Test index with enough sign-in history for New Terms.
  try { Invoke-RestMethod -Uri "$Elastic/$index" -Method Delete -Headers $esHeaders | Out-Null } catch {}
  $mapping = @{
    settings = @{ number_of_replicas = 0 }
    mappings = @{
      properties = @{
        "@timestamp" = @{ type = "date" }
        "ResultType" = @{ type = "integer" }
        "UserPrincipalName" = @{ type = "keyword" }
        "IPAddress" = @{ type = "ip" }
        "AppDisplayName" = @{ type = "keyword" }
        "Location" = @{ properties = @{ "countryOrRegion" = @{ type = "keyword" } } }
      }
    }
  } | ConvertTo-Json -Depth 10
  Invoke-RestMethod -Uri "$Elastic/$index" -Method Put -Headers $esHeaders `
    -ContentType "application/json" -Body $mapping | Out-Null

  function T([int]$Minutes) {
    (Get-Date).ToUniversalTime().AddMinutes($Minutes).ToString("yyyy-MM-ddTHH:mm:ssZ")
  }
  $docs = @(
    @{ ResultType = 0; UserPrincipalName = "nt-positive@example.test"; Location = @{ countryOrRegion = "VN" }; IPAddress = "203.0.113.10"; AppDisplayName = "Office 365"; "@timestamp" = (T -6) },
    @{ ResultType = 0; UserPrincipalName = "nt-positive@example.test"; Location = @{ countryOrRegion = "JP" }; IPAddress = "198.51.100.20"; AppDisplayName = "Office 365"; "@timestamp" = (T -5) },
    @{ ResultType = 0; UserPrincipalName = "nt-positive@example.test"; Location = @{ countryOrRegion = "VN" }; IPAddress = "203.0.113.10"; AppDisplayName = "Office 365"; "@timestamp" = (T -4) },
    @{ ResultType = 50126; UserPrincipalName = "nt-failed-only@example.test"; Location = @{ countryOrRegion = "JP" }; IPAddress = "198.51.100.21"; AppDisplayName = "Office 365"; "@timestamp" = (T -3) },
    @{ ResultType = 0; UserPrincipalName = "nt-same@example.test"; Location = @{ countryOrRegion = "VN" }; IPAddress = "203.0.113.11"; AppDisplayName = "Office 365"; "@timestamp" = (T -2) },
    @{ ResultType = 0; UserPrincipalName = "nt-same@example.test"; Location = @{ countryOrRegion = "VN" }; IPAddress = "203.0.113.12"; AppDisplayName = "Office 365"; "@timestamp" = (T -1) },
    @{ ResultType = 0; UserPrincipalName = "nt-existing@example.test"; Location = @{ countryOrRegion = "VN" }; IPAddress = "203.0.113.30"; AppDisplayName = "Office 365"; "@timestamp" = (T -2880) },
    @{ ResultType = 0; UserPrincipalName = "nt-existing@example.test"; Location = @{ countryOrRegion = "VN" }; IPAddress = "203.0.113.31"; AppDisplayName = "Office 365"; "@timestamp" = (T -2) },
    @{ ResultType = 0; UserPrincipalName = "nt-existing@example.test"; Location = @{ countryOrRegion = "JP" }; IPAddress = "198.51.100.31"; AppDisplayName = "Office 365"; "@timestamp" = (T -1) }
  )
  $bulk = New-Object System.Text.StringBuilder
  foreach ($doc in $docs) {
    [void]$bulk.AppendLine('{"index":{"_index":"' + $index + '"}}')
    [void]$bulk.AppendLine(($doc | ConvertTo-Json -Compress -Depth 10))
  }
  $bulkResponse = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=true" -Method Post -Headers $esHeaders `
    -ContentType "application/x-ndjson" -Body $bulk.ToString()
  if ($bulkResponse.errors) { throw "bulk index failed" }

  # 2. Real New Terms rule (same shape as rules/R4.ndjson).
  $ruleBody = @{
    rule_id = $ruleId
    name = "SOCLAB R4 New Terms temporary test"
    description = "Temporary rule to validate the New Terms engine"
    risk_score = 21
    severity = "low"
    type = "new_terms"
    language = "kuery"
    index = @($index)
    query = "ResultType:0"
    new_terms_fields = @("UserPrincipalName", "Location.countryOrRegion")
    history_window_start = "now-30d"
    from = "now-1h"
    interval = "1m"
    enabled = $true
  } | ConvertTo-Json -Depth 8
  Invoke-RestMethod -Uri "$Kibana/api/detection_engine/rules" -Method Post -Headers $kibanaHeaders `
    -ContentType "application/json" -Body $ruleBody | Out-Null

  # 3. Wait for the rule scheduler (1m interval, max 3m).
  $alerts = $null
  for ($i = 1; $i -le 18; $i++) {
    Start-Sleep -Seconds 10
    $query = @{ size = 50; query = @{ term = @{ "kibana.alert.rule.rule_id" = $ruleId } } } | ConvertTo-Json -Depth 6
    try {
      $alerts = Invoke-RestMethod -Uri "$Elastic/.alerts-security.alerts-default/_search" -Method Post `
        -Headers $esHeaders -ContentType "application/json" -Body $query
    } catch { $alerts = $null }
    if ($alerts -and [int]$alerts.hits.total.value -ge 4) { break }
  }
  if (-not $alerts) { throw "Could not query the alerts index" }
  $sources = @($alerts.hits.hits | ForEach-Object { $_.'_source' })
  $terms = @($sources | ForEach-Object { "$($_.UserPrincipalName)|$($_.Location.countryOrRegion)" })
  $expected = @(
    "nt-positive@example.test|VN",
    "nt-positive@example.test|JP",
    "nt-same@example.test|VN",
    "nt-existing@example.test|JP"
  )

  $pass = (Add-Result "R4 New Terms alert count" ([int]$alerts.hits.total.value -eq 4) "total=$($alerts.hits.total.value) expected=4") -and $pass
  foreach ($term in $expected) {
    $pass = (Add-Result "R4 New Terms $term" ($terms -contains $term) "present=$($terms -contains $term)") -and $pass
  }
  $failedTerm = @($terms | Where-Object { $_ -like "nt-failed-only@*" })
  $pass = (Add-Result "R4 New Terms failed-login negative" ($failedTerm.Count -eq 0) "failed-only alerts=$($failedTerm.Count)") -and $pass
  $duplicate = @($terms | Where-Object { $_ -eq "nt-same@example.test|VN" })
  $pass = (Add-Result "R4 New Terms repeat negative" ($duplicate.Count -eq 1) "same-country alerts=$($duplicate.Count) expected=1") -and $pass
  $historical = @($terms | Where-Object { $_ -eq "nt-existing@example.test|VN" })
  $pass = (Add-Result "R4 New Terms historical suppression" ($historical.Count -eq 0) "nt-existing VN alerts=$($historical.Count) expected=0") -and $pass
}
finally {
  try { Invoke-RestMethod -Uri "$Kibana/api/detection_engine/rules?rule_id=$ruleId" -Method Delete -Headers $kibanaHeaders | Out-Null } catch {}
  try { Invoke-RestMethod -Uri "$Elastic/$index" -Method Delete -Headers $esHeaders | Out-Null } catch {}
  try {
    $deleteQuery = @{ query = @{ term = @{ "kibana.alert.rule.rule_id" = $ruleId } } } | ConvertTo-Json -Depth 5
    Invoke-RestMethod -Uri "$Elastic/.alerts-security.alerts-default/_delete_by_query?refresh=true" -Method Post `
      -Headers $esHeaders -ContentType "application/json" -Body $deleteQuery | Out-Null
  } catch {}
  Write-Output "cleanup: rule=$ruleId index=$index alerts=deleted"
}

if ($pass) {
  Write-Output "R4 New Terms engine: PASS"
  exit 0
} else {
  Write-Output "R4 New Terms engine: FAIL"
  exit 1
}
