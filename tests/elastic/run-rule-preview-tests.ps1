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
$windowsFixtures = Join-Path $testsRoot "windows"
$rulesRoot = Join-Path $repoRoot "rules"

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
$pass = 0
$fail = 0

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  if ($Ok) { $script:pass++ } else { $script:fail++ }
  "{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail
}

# Load production winlogbeat-8.17.0 mappings & index settings (analysis, total_fields limit) so real field analyzers & dynamic templates apply.
$tpl = Invoke-RestMethod -Uri "$Elastic/_index_template/winlogbeat-8.17.0" -Headers $esHeaders
$winlogMappings = $tpl.index_templates[0].index_template.template.mappings
$winlogIndexSettings = $tpl.index_templates[0].index_template.template.settings.index

function New-PreviewDoc {
  param($Event, [datetime]$ShiftBaseUtc, [datetime]$MaxTsUtc)
  $eid = [string]$Event.EventID
  $eventData = @{}
  foreach ($name in @("TargetUserName", "IpAddress", "LogonType", "ParentImage", "Image", "CommandLine", "TargetImage", "SourceImage", "GrantedAccess", "TaskContent", "TaskName", "ScriptBlockText")) {
    if ($Event.PSObject.Properties[$name]) {
      $eventData[$name] = [string]$Event.$name
    }
  }
  $ts = ([datetime]$Event.'@timestamp').ToUniversalTime()
  $offset = $MaxTsUtc - $ts
  $shifted = $ShiftBaseUtc.Subtract($offset).ToString("yyyy-MM-ddTHH:mm:ss.fffZ")

  $doc = @{
    "@timestamp" = $shifted
    event = @{ code = [string]$eid }
    winlog = @{
      event_id = [string]$eid
      event_data = $eventData
    }
  }
  if ($Event.PSObject.Properties["Computer"]) {
    $doc["host"] = @{ name = [string]$Event.Computer }
  }
  if ($eid -eq "4104" -and $Event.PSObject.Properties["ScriptBlockText"]) {
    $doc["message"] = "Creating Scriptblock text (1 of 1):`n" + [string]$Event.ScriptBlockText
  } elseif ($eid -eq "4698" -and $Event.PSObject.Properties["TaskContent"]) {
    $doc["message"] = "A scheduled task was created.`nTask Content:`n" + [string]$Event.TaskContent
  }
  return $doc
}

function Load-PreviewIndex {
  param([string]$Index, [string]$FixturePath)
  try { Invoke-RestMethod -Uri "$Elastic/$Index" -Method Delete -Headers $esHeaders | Out-Null } catch {}
  $settings = @{ number_of_replicas = 0 }
  if ($winlogIndexSettings.analysis) { $settings["analysis"] = $winlogIndexSettings.analysis }
  if ($winlogIndexSettings.mapping) { $settings["mapping"] = $winlogIndexSettings.mapping }
  $bodyObj = @{
    settings = $settings
    mappings = $winlogMappings
  }
  $bodyJson = $bodyObj | ConvertTo-Json -Depth 30 -Compress
  Invoke-RestMethod -Uri "$Elastic/$Index" -Method Put -Headers $esHeaders `
    -ContentType "application/json" -Body $bodyJson | Out-Null

  $events = @(Get-Content $FixturePath | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_ | ConvertFrom-Json })
  $maxTs = ($events | ForEach-Object { ([datetime]$_.'@timestamp').ToUniversalTime() } | Measure-Object -Maximum).Maximum
  $shiftBase = (Get-Date).ToUniversalTime().AddMinutes(-1)

  $bulk = New-Object System.Text.StringBuilder
  foreach ($ev in $events) {
    $doc = New-PreviewDoc -Event $ev -ShiftBaseUtc $shiftBase -MaxTsUtc $maxTs
    [void]$bulk.AppendLine('{"index":{"_index":"' + $Index + '"}}')
    [void]$bulk.AppendLine(($doc | ConvertTo-Json -Compress -Depth 20))
  }
  $r = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=true" -Method Post -Headers $esHeaders `
    -ContentType "application/x-ndjson" -Body $bulk.ToString()
  if ($r.errors) { throw "bulk index failed for $Index" }
}

$stripFields = @("id", "created_at", "created_by", "updated_at", "updated_by", "revision", "execution_summary", "immutable", "rule_source", "version")

function Invoke-RulePreviewCount {
  param([string]$RuleFile, [string]$Index)
  $raw = Get-Content (Join-Path $rulesRoot $RuleFile) -Raw | ConvertFrom-Json
  $payload = @{}
  foreach ($p in $raw.PSObject.Properties) {
    if ($p.Name -in $stripFields) { continue }
    $payload[$p.Name] = $p.Value
  }
  $payload["index"] = @($Index)
  if (-not $payload.ContainsKey("from") -or -not $payload["from"]) {
    $payload["from"] = "now-10m"
  }
  $payload["invocationCount"] = 1
  $payload["timeframeEnd"] = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")

  $json = $payload | ConvertTo-Json -Depth 20
  $resp = Invoke-RestMethod -Uri "$Kibana/api/detection_engine/rules/preview" -Method Post `
    -Headers $kibanaHeaders -ContentType "application/json" -Body $json
  $previewId = $resp.previewId
  if (-not $previewId) { throw "Preview API did not return previewId for $RuleFile" }

  # Wait briefly for preview execution to write to .preview.alerts-security.alerts-*
  $count = 0
  $searchBody = @{ query = @{ term = @{ "kibana.alert.rule.uuid" = $previewId } } } | ConvertTo-Json -Depth 5
  for ($i = 1; $i -le 12; $i++) {
    Start-Sleep -Seconds 1
    try { Invoke-RestMethod -Uri "$Elastic/.preview.alerts-security.alerts-*/_refresh" -Method Post -Headers $esHeaders | Out-Null } catch {}
    try {
      $c = Invoke-RestMethod -Uri "$Elastic/.preview.alerts-security.alerts-*/_count" -Method Post `
        -Headers $esHeaders -ContentType "application/json" -Body $searchBody
      $count = [int]$c.count
      if ($count -gt 0) { break }
    } catch { $count = 0 }
  }
  return $count
}

$cases = @(
  @{ rule = "R1.ndjson"; name = "R1 preview positive"; fixture = "R1-positive.jsonl"; expectPos = $true },
  @{ rule = "R1.ndjson"; name = "R1 preview short negative"; fixture = "R1-negative.jsonl"; expectPos = $false },
  @{ rule = "R1.ndjson"; name = "R1 preview window negative"; fixture = "R1-window-negative.jsonl"; expectPos = $false },
  @{ rule = "R1b.ndjson"; name = "R1b preview positive"; fixture = "R1b-positive.jsonl"; expectPos = $true },
  @{ rule = "R1b.ndjson"; name = "R1b preview negative"; fixture = "R1b-negative.jsonl"; expectPos = $false },
  @{ rule = "R2.ndjson"; name = "R2 preview positive"; fixture = "R2-positive.jsonl"; expectPos = $true },
  @{ rule = "R2.ndjson"; name = "R2 preview negative"; fixture = "R2-negative.jsonl"; expectPos = $false },
  @{ rule = "R2.ndjson"; name = "R2 preview window negative"; fixture = "R2-window-negative.jsonl"; expectPos = $false },
  @{ rule = "R2.ndjson"; name = "R2 preview lowercase positive"; fixture = "R2-lowercase-positive.jsonl"; expectPos = $true },
  @{ rule = "R2a.ndjson"; name = "R2a preview positive"; fixture = "R2a-positive.jsonl"; expectPos = $true; expectExact = 3 },
  @{ rule = "R2a.ndjson"; name = "R2a preview negative"; fixture = "R2a-negative.jsonl"; expectPos = $false },
  @{ rule = "R2a.ndjson"; name = "R2a preview single cradle"; fixture = "R2-single-cradle.jsonl"; expectPos = $true },
  @{ rule = "R3.ndjson"; name = "R3 preview positive"; fixture = "R3-positive.jsonl"; expectPos = $true },
  @{ rule = "R3.ndjson"; name = "R3 preview type-2 negative"; fixture = "R3-negative.jsonl"; expectPos = $false },
  @{ rule = "R3.ndjson"; name = "R3 preview timeout negative"; fixture = "R3-timeout-negative.jsonl"; expectPos = $false },
  @{ rule = "R5.ndjson"; name = "R5 preview positive"; fixture = "R5-positive.json"; expectPos = $true },
  @{ rule = "R5.ndjson"; name = "R5 preview extended positive"; fixture = "R5-positive-extended.jsonl"; expectPos = $true },
  @{ rule = "R5.ndjson"; name = "R5 preview negative"; fixture = "R5-negative.json"; expectPos = $false },
  @{ rule = "R6.ndjson"; name = "R6 preview positive"; fixture = "R6-positive.jsonl"; expectPos = $true },
  @{ rule = "R6.ndjson"; name = "R6 preview negative"; fixture = "R6-negative.jsonl"; expectPos = $false },
  @{ rule = "R6b.ndjson"; name = "R6b preview positive"; fixture = "R6b-positive.jsonl"; expectPos = $true },
  @{ rule = "R6b.ndjson"; name = "R6b preview negative"; fixture = "R6b-negative.jsonl"; expectPos = $false },
  @{ rule = "R7.ndjson"; name = "R7 preview positive"; fixture = "R7-positive.jsonl"; expectPos = $true },
  @{ rule = "R7.ndjson"; name = "R7 preview negative"; fixture = "R7-negative.jsonl"; expectPos = $false }
)

try {
  $n = 0
  foreach ($c in $cases) {
    $n++
    $idx = "soclab-preview-" + ($c.rule -replace '\.ndjson$', '').ToLowerInvariant() + "-$n"
    Load-PreviewIndex -Index $idx -FixturePath (Join-Path $windowsFixtures $c.fixture)
    $alerts = Invoke-RulePreviewCount -RuleFile $c.rule -Index $idx
    if ($c.ContainsKey("expectExact")) {
      $ok = ($alerts -eq $c.expectExact)
      Add-Result $c.name $ok "alerts=$alerts expectExact=$($c.expectExact)"
    } else {
      $ok = if ($c.expectPos) { $alerts -ge 1 } else { $alerts -eq 0 }
      Add-Result $c.name $ok "alerts=$alerts expectPos=$($c.expectPos)"
    }
  }
}
finally {
  try {
    $indices = Invoke-RestMethod -Uri "$Elastic/_cat/indices/soclab-preview-*?h=index&format=json" -Headers $esHeaders
    foreach ($i in $indices) {
      Invoke-RestMethod -Uri "$Elastic/$($i.index)" -Method Delete -Headers $esHeaders | Out-Null
      Write-Output "deleted $($i.index)"
    }
  } catch {
    Write-Output "no temporary soclab-preview-* indices to delete"
  }
  try {
    $remaining = Invoke-RestMethod -Uri "$Elastic/_cat/indices/soclab-preview-*?h=index&format=json" -Headers $esHeaders
    Write-Output "cleanup check: remaining=$(@($remaining).Count)"
  } catch {
    Write-Output "cleanup check: remaining=0"
  }
}

Write-Output "== summary =="
Write-Output "cases=$($pass + $fail) pass=$pass failures=$fail"
exit $fail
