param(
  [string]$Elastic = $(if ($env:ELK_URL) { $env:ELK_URL } else { "http://localhost:9200" }),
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
  throw "Set ELK_USER/ELK_PASSWORD (or pass -CredFile) and ELK_URL if the lab is not localhost."
}

$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${User}:${Password}"))
$headers = @{ Authorization = "Basic $auth" }
$pass = 0
$fail = 0

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  if ($Ok) { $script:pass++ } else { $script:fail++ }
  "{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail
}

function Add-WinlogFields {
  param($Event)
  if (-not $Event.PSObject.Properties["EventID"]) { return $Event }
  $eid = [string]$Event.EventID
  $eventData = @{}
  foreach ($name in @("TargetUserName", "IpAddress", "LogonType", "ParentImage", "Image", "CommandLine", "TargetImage", "SourceImage", "GrantedAccess", "TaskContent", "TaskName")) {
    if ($Event.PSObject.Properties[$name]) {
      $eventData[$name] = [string]$Event.$name
    }
  }
  $Event | Add-Member -NotePropertyName "event" -NotePropertyValue @{ code = ($eid -as [int]) } -Force
  $Event | Add-Member -NotePropertyName "winlog" -NotePropertyValue @{ event_id = $eid; event_data = $eventData } -Force
  if ($Event.PSObject.Properties["Computer"]) {
    $Event | Add-Member -NotePropertyName "host" -NotePropertyValue @{ name = $Event.Computer } -Force
  }
  return $Event
}

function Reset-Index {
  param([string]$Index, [string]$Fixture)
  try { Invoke-RestMethod -Uri "$Elastic/$Index" -Method Delete -Headers $headers | Out-Null } catch {}
  $mapping = @{
    settings = @{ number_of_replicas = 0 }
    mappings = @{
      properties = @{
        "@timestamp" = @{ type = "date" }
        "winlog" = @{
          properties = @{
            "event_id" = @{ type = "keyword" }
            "event_data" = @{
              properties = @{
                "TargetUserName" = @{ type = "keyword" }
                "IpAddress" = @{ type = "keyword" }
                "LogonType" = @{ type = "keyword" }
                "ParentImage" = @{ type = "keyword" }
                "Image" = @{ type = "keyword" }
                "CommandLine" = @{ type = "keyword" }
                "TargetImage" = @{ type = "keyword" }
                "SourceImage" = @{ type = "keyword" }
                "GrantedAccess" = @{ type = "keyword" }
                "TaskContent" = @{ type = "keyword" }
                "TaskName" = @{ type = "keyword" }
              }
            }
          }
        }
        "host" = @{ properties = @{ "name" = @{ type = "keyword" } } }
        "ScriptBlockText" = @{ type = "text"; analyzer = "simple" }
        "UserPrincipalName" = @{ type = "keyword" }
        "Location" = @{ properties = @{ "countryOrRegion" = @{ type = "keyword" } } }
      }
    }
  } | ConvertTo-Json -Depth 10
  Invoke-RestMethod -Uri "$Elastic/$Index" -Method Put -Headers $headers `
    -ContentType "application/json" -Body $mapping | Out-Null

  $body = New-Object System.Text.StringBuilder
  foreach ($line in (Get-Content $Fixture | Where-Object { $_.Trim() -ne "" })) {
    $obj = $line | ConvertFrom-Json
    $obj = Add-WinlogFields $obj
    $json = $obj | ConvertTo-Json -Compress -Depth 20
    [void]$body.AppendLine('{"index":{"_index":"' + $Index + '"}}')
    [void]$body.AppendLine($json)
  }
  $r = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=true" -Method Post -Headers $headers `
    -ContentType "application/x-ndjson" -Body $body.ToString()
  if ($r.errors) { throw "bulk index failed for $Index" }
}

function Get-MaxTimeBucketCount {
  param($Response, [string]$TimeAgg, [string]$TermAgg)
  $max = 0
  $buckets = $Response.aggregations.$TimeAgg.buckets
  if (-not $buckets) { return 0 }
  foreach ($bucket in $buckets) {
    $terms = $bucket.$TermAgg.buckets
    if (-not $terms) { continue }
    foreach ($term in $terms) {
      if ($term.doc_count -gt $max) { $max = $term.doc_count }
    }
  }
  return $max
}

function Get-MaxTimeBucketCardinality {
  param($Response, [string]$TimeAgg, [string]$TermAgg, [string]$CardAgg)
  $max = 0
  $buckets = $Response.aggregations.$TimeAgg.buckets
  if (-not $buckets) { return 0 }
  foreach ($bucket in $buckets) {
    $terms = $bucket.$TermAgg.buckets
    if (-not $terms) { continue }
    foreach ($term in $terms) {
      $val = [int]$term.$CardAgg.value
      if ($val -gt $max) { $max = $val }
    }
  }
  return $max
}

function Get-EqlCount {
  param([string]$Index, [string]$Query)
  $body = @{ query = $Query; size = 20 } | ConvertTo-Json -Depth 5
  $r = Invoke-RestMethod -Uri "$Elastic/$Index/_eql/search" -Method Post -Headers $headers `
    -ContentType "application/json" -Body $body
  if ($r.hits.sequences -and $r.hits.sequences.Count -gt 0) { return $r.hits.sequences.Count }
  if ($r.hits.events -and $r.hits.events.Count -gt 0) { return $r.hits.events.Count }
  return [int]$r.hits.total.value
}

function Test-Eql {
  param([string]$Index, [string]$Query)
  return ((Get-EqlCount $Index $Query) -gt 0)
}

try {
  $r1Rule = Get-Content (Join-Path $rulesRoot "R1.ndjson") -Raw | ConvertFrom-Json
  $r1bRule = Get-Content (Join-Path $rulesRoot "R1b.ndjson") -Raw | ConvertFrom-Json
  $r2Rule = Get-Content (Join-Path $rulesRoot "R2.ndjson") -Raw | ConvertFrom-Json
  $r3Rule = Get-Content (Join-Path $rulesRoot "R3.ndjson") -Raw | ConvertFrom-Json
  $r5Rule = Get-Content (Join-Path $rulesRoot "R5.ndjson") -Raw | ConvertFrom-Json
  $r6Rule = Get-Content (Join-Path $rulesRoot "R6.ndjson") -Raw | ConvertFrom-Json
  $r6bRule = Get-Content (Join-Path $rulesRoot "R6b.ndjson") -Raw | ConvertFrom-Json
  $r7Rule = Get-Content (Join-Path $rulesRoot "R7.ndjson") -Raw | ConvertFrom-Json

  # R1: threshold from rules/R1.ndjson, 10m time buckets, excluding machine accounts.
  Reset-Index "soclab-win-r1-pos" (Join-Path $windowsFixtures "R1-positive.jsonl")
  Reset-Index "soclab-win-r1-neg" (Join-Path $windowsFixtures "R1-negative.jsonl")
  Reset-Index "soclab-win-r1-window-neg" (Join-Path $windowsFixtures "R1-window-negative.jsonl")
  $r1Body = @{
    size = 0
    query = @{
      bool = @{
        filter = @(@{ term = @{ "winlog.event_id" = "4625" } })
        must_not = @(@{ wildcard = @{ "winlog.event_data.TargetUserName" = "*$" } })
      }
    }
    aggs = @{
      by_time = @{
        date_histogram = @{ field = "@timestamp"; fixed_interval = "10m" }
        aggs = @{ users = @{ terms = @{ field = "winlog.event_data.TargetUserName"; size = 50 } } }
      }
    }
  } | ConvertTo-Json -Depth 10
  $r1p = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1Body
  $r1n = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1Body
  $r1w = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1-window-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1Body
  $r1Threshold = [int]$r1Rule.threshold.value
  Add-Result "R1 Elastic window positive" ((Get-MaxTimeBucketCount $r1p "by_time" "users") -ge $r1Threshold) "max/10m=$((Get-MaxTimeBucketCount $r1p 'by_time' 'users')) threshold=$r1Threshold"
  Add-Result "R1 Elastic 4-failure negative" ((Get-MaxTimeBucketCount $r1n "by_time" "users") -lt $r1Threshold) "max/10m=$((Get-MaxTimeBucketCount $r1n 'by_time' 'users'))"
  Add-Result "R1 Elastic spread negative" ((Get-MaxTimeBucketCount $r1w "by_time" "users") -lt $r1Threshold) "max/10m=$((Get-MaxTimeBucketCount $r1w 'by_time' 'users')) over 12m"

  # R1b: password spray, terms on IpAddress + cardinality of TargetUserName per 10m bucket >= 5.
  Reset-Index "soclab-win-r1b-pos" (Join-Path $windowsFixtures "R1b-positive.jsonl")
  Reset-Index "soclab-win-r1b-neg" (Join-Path $windowsFixtures "R1b-negative.jsonl")
  $r1bBody = @{
    size = 0
    query = @{
      bool = @{
        filter = @(@{ term = @{ "winlog.event_id" = "4625" } })
        must_not = @(
          @{ wildcard = @{ "winlog.event_data.TargetUserName" = "*$" } },
          @{ terms = @{ "winlog.event_data.IpAddress" = @("-", "127.0.0.1", "::1") } }
        )
      }
    }
    aggs = @{
      by_time = @{
        date_histogram = @{ field = "@timestamp"; fixed_interval = "10m" }
        aggs = @{
          ips = @{
            terms = @{ field = "winlog.event_data.IpAddress"; size = 50 }
            aggs = @{ distinct_users = @{ cardinality = @{ field = "winlog.event_data.TargetUserName" } } }
          }
        }
      }
    }
  } | ConvertTo-Json -Depth 12
  $r1bp = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1b-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1bBody
  $r1bn = Invoke-RestMethod -Uri "$Elastic/soclab-win-r1b-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r1bBody
  $r1bCardThreshold = [int]$r1bRule.threshold.cardinality[0].value
  Add-Result "R1b Elastic spray positive" ((Get-MaxTimeBucketCardinality $r1bp "by_time" "ips" "distinct_users") -ge $r1bCardThreshold) "max_users/10m=$((Get-MaxTimeBucketCardinality $r1bp 'by_time' 'ips' 'distinct_users')) threshold=$r1bCardThreshold"
  Add-Result "R1b Elastic same-user negative" ((Get-MaxTimeBucketCardinality $r1bn "by_time" "ips" "distinct_users") -lt $r1bCardThreshold) "max_users/10m=$((Get-MaxTimeBucketCardinality $r1bn 'by_time' 'ips' 'distinct_users'))"

  # R2: threshold from rules/R2.ndjson; query the ScriptBlockText text field so
  # script blocks longer than 256 characters are still searchable.
  Reset-Index "soclab-win-r2-pos" (Join-Path $windowsFixtures "R2-positive.jsonl")
  Reset-Index "soclab-win-r2-neg" (Join-Path $windowsFixtures "R2-negative.jsonl")
  Reset-Index "soclab-win-r2-window-neg" (Join-Path $windowsFixtures "R2-window-negative.jsonl")
  Reset-Index "soclab-win-r2-lower-pos" (Join-Path $windowsFixtures "R2-lowercase-positive.jsonl")
  Reset-Index "soclab-win-r2-long-pos" (Join-Path $windowsFixtures "R2-long-positive.jsonl")
  $r2Body = @{
    size = 0
    query = @{
      bool = @{
        filter = @(@{ term = @{ "winlog.event_id" = "4104" } })
        should = @(
          @{ match_phrase = @{ ScriptBlockText = "DownloadString" } },
          @{ match_phrase = @{ ScriptBlockText = "DownloadFile" } },
          @{ match_phrase = @{ ScriptBlockText = "Net.WebClient" } },
          @{ match_phrase = @{ ScriptBlockText = "IEX" } },
          @{ match_phrase = @{ ScriptBlockText = "Invoke-Expression" } },
          @{ match_phrase = @{ ScriptBlockText = "FromBase64String" } },
          @{ match_phrase = @{ ScriptBlockText = "amsiInitFailed" } }
        )
        minimum_should_match = 1
      }
    }
    aggs = @{
      by_time = @{
        date_histogram = @{ field = "@timestamp"; fixed_interval = "5m" }
        aggs = @{ hosts = @{ terms = @{ field = "host.name"; size = 50 } } }
      }
    }
  } | ConvertTo-Json -Depth 10
  $r2Threshold = [int]$r2Rule.threshold.value
  $r2p = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
  $r2n = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
  $r2w = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-window-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
  $r2l = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-lower-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
  $r2long = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2-long-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r2Body
  Add-Result "R2 Elastic window positive" ((Get-MaxTimeBucketCount $r2p "by_time" "hosts") -ge $r2Threshold) "max/5m=$((Get-MaxTimeBucketCount $r2p 'by_time' 'hosts')) threshold=$r2Threshold"
  Add-Result "R2 Elastic benign negative" ((Get-MaxTimeBucketCount $r2n "by_time" "hosts") -lt $r2Threshold) "max/5m=$((Get-MaxTimeBucketCount $r2n 'by_time' 'hosts'))"
  Add-Result "R2 Elastic spread negative" ((Get-MaxTimeBucketCount $r2w "by_time" "hosts") -lt $r2Threshold) "max/5m=$((Get-MaxTimeBucketCount $r2w 'by_time' 'hosts')) over 6m"
  Add-Result "R2 Elastic lowercase positive" ((Get-MaxTimeBucketCount $r2l "by_time" "hosts") -ge $r2Threshold) "case-insensitive query"
  Add-Result "R2 Elastic long block positive" ((Get-MaxTimeBucketCount $r2long "by_time" "hosts") -ge $r2Threshold) "ScriptBlockText >300 chars still indexed"

  # R2a: single-event cradle / AMSI tamper on ScriptBlockText (simple analyzer).
  Reset-Index "soclab-win-r2a-pos" (Join-Path $windowsFixtures "R2a-positive.jsonl")
  Reset-Index "soclab-win-r2a-neg" (Join-Path $windowsFixtures "R2a-negative.jsonl")
  $r2aBody = @{
    query = @{
      bool = @{
        filter = @(@{ term = @{ "winlog.event_id" = "4104" } })
        should = @(
          @{
            bool = @{
              filter = @(
                @{
                  bool = @{
                    should = @(
                      @{ match_phrase = @{ ScriptBlockText = "DownloadString" } },
                      @{ match_phrase = @{ ScriptBlockText = "DownloadFile" } },
                      @{ match_phrase = @{ ScriptBlockText = "DownloadData" } },
                      @{ match_phrase = @{ ScriptBlockText = "Net.WebClient" } },
                      @{ match_phrase = @{ ScriptBlockText = "Invoke-WebRequest" } },
                      @{ match_phrase = @{ ScriptBlockText = "Invoke-RestMethod" } },
                      @{ match_phrase = @{ ScriptBlockText = "Start-BitsTransfer" } }
                    )
                    minimum_should_match = 1
                  }
                },
                @{
                  bool = @{
                    should = @(
                      @{ match_phrase = @{ ScriptBlockText = "IEX" } },
                      @{ match_phrase = @{ ScriptBlockText = "Invoke-Expression" } }
                    )
                    minimum_should_match = 1
                  }
                }
              )
            }
          },
          @{ match_phrase = @{ ScriptBlockText = "amsiInitFailed" } },
          @{ match_phrase = @{ ScriptBlockText = "AmsiUtils" } },
          @{ match_phrase = @{ ScriptBlockText = "AmsiScanBuffer" } }
        )
        minimum_should_match = 1
      }
    }
  } | ConvertTo-Json -Depth 15
  $r2ap = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2a-pos/_count" -Method Post -Headers $headers -ContentType "application/json" -Body $r2aBody
  $r2an = Invoke-RestMethod -Uri "$Elastic/soclab-win-r2a-neg/_count" -Method Post -Headers $headers -ContentType "application/json" -Body $r2aBody
  Add-Result "R2a Elastic positive" ([int]$r2ap.count -eq 3) "hits=$($r2ap.count) expected=3"
  Add-Result "R2a Elastic negative" ([int]$r2an.count -eq 0) "hits=$($r2an.count) expected=0"

  # R3: run the actual EQL query from rules/R3.ndjson.
  Reset-Index "soclab-win-r3-pos" (Join-Path $windowsFixtures "R3-positive.jsonl")
  Reset-Index "soclab-win-r3-neg" (Join-Path $windowsFixtures "R3-negative.jsonl")
  Reset-Index "soclab-win-r3-multiuser-neg" (Join-Path $windowsFixtures "R3-multiuser-negative.jsonl")
  Reset-Index "soclab-win-r3-multiip-neg" (Join-Path $windowsFixtures "R3-multiip-negative.jsonl")
  Reset-Index "soclab-win-r3-timeout-neg" (Join-Path $windowsFixtures "R3-timeout-negative.jsonl")
  Reset-Index "soclab-win-r3-lt10-pos" (Join-Path $windowsFixtures "R3-lt10-positive.jsonl")
  $r3Query = $r3Rule.query
  Add-Result "R3 Elastic sequence positive" (Test-Eql "soclab-win-r3-pos" $r3Query) "EQL from rules/R3.ndjson"
  Add-Result "R3 Elastic type-2 negative" (-not (Test-Eql "soclab-win-r3-neg" $r3Query)) "LogonType 2"
  Add-Result "R3 Elastic multi-user negative" (-not (Test-Eql "soclab-win-r3-multiuser-neg" $r3Query)) "failures split across users/IPs"
  Add-Result "R3 Elastic multi-IP negative" (-not (Test-Eql "soclab-win-r3-multiip-neg" $r3Query)) "same user, failures split across two IPs"
  Add-Result "R3 Elastic timeout negative" (-not (Test-Eql "soclab-win-r3-timeout-neg" $r3Query)) "success after maxspan"
  Add-Result "R3 Elastic LogonType 10 positive" (Test-Eql "soclab-win-r3-lt10-pos" $r3Query) "RDP success"

  # R4: ResultType 0 only; a failed login from a second country must not match.
  Reset-Index "soclab-win-r4-pos" (Join-Path $windowsFixtures "R4-positive.jsonl")
  Reset-Index "soclab-win-r4-neg" (Join-Path $windowsFixtures "R4-negative.jsonl")
  Reset-Index "soclab-win-r4-failed-country-neg" (Join-Path $windowsFixtures "R4-failed-country-negative.jsonl")
  $r4Body = @{
    size = 0
    query = @{ term = @{ ResultType = 0 } }
    aggs = @{
      users = @{
        terms = @{ field = "UserPrincipalName"; size = 50 }
        aggs = @{ countries = @{ cardinality = @{ field = "Location.countryOrRegion" } } }
      }
    }
  } | ConvertTo-Json -Depth 10
  $r4pos = Invoke-RestMethod -Uri "$Elastic/soclab-win-r4-pos/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r4Body
  function Test-R4Response {
    param($Response)
    foreach ($b in $Response.aggregations.users.buckets) {
      if ($b.countries.value -gt 1) { return $true }
    }
    return $false
  }
  Add-Result "R4 Elastic country positive" (Test-R4Response $r4pos) "ResultType 0, two countries"
  $r4neg = Invoke-RestMethod -Uri "$Elastic/soclab-win-r4-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r4Body
  Add-Result "R4 Elastic same-country negative" (-not (Test-R4Response $r4neg)) "one country"
  $r4failed = Invoke-RestMethod -Uri "$Elastic/soclab-win-r4-failed-country-neg/_search" -Method Post -Headers $headers -ContentType "application/json" -Body $r4Body
  Add-Result "R4 Elastic failed-login negative" (-not (Test-R4Response $r4failed)) "ResultType 50126 ignored"

  # R5: run the exact deployed EQL query from rules/R5.ndjson (case-preserving paths).
  Reset-Index "soclab-win-r5-pos" (Join-Path $windowsFixtures "R5-positive.json")
  Reset-Index "soclab-win-r5-ext-pos" (Join-Path $windowsFixtures "R5-positive-extended.jsonl")
  Reset-Index "soclab-win-r5-neg" (Join-Path $windowsFixtures "R5-negative.json")
  $r5Eql = $r5Rule.query
  $r5ExtHits = Get-EqlCount "soclab-win-r5-ext-pos" $r5Eql
  Add-Result "R5 Elastic positive" (Test-Eql "soclab-win-r5-pos" $r5Eql) "EQL from rules/R5.ndjson"
  Add-Result "R5 Elastic extended positive" ($r5ExtHits -eq 2) "uppercase POWERPNT/OUTLOOK hits=$r5ExtHits"
  Add-Result "R5 Elastic negative" (-not (Test-Eql "soclab-win-r5-neg" $r5Eql)) "explorer -> cmd"

  # R6: exact deployed EQL query from rules/R6.ndjson.
  Reset-Index "soclab-win-r6-pos" (Join-Path $windowsFixtures "R6-positive.jsonl")
  Reset-Index "soclab-win-r6-neg" (Join-Path $windowsFixtures "R6-negative.jsonl")
  $r6Eql = $r6Rule.query
  $r6Hits = Get-EqlCount "soclab-win-r6-pos" $r6Eql
  Add-Result "R6 Elastic positive" ($r6Hits -eq 4) "schtasks /create and -create hits=$r6Hits"
  Add-Result "R6 Elastic negative" (-not (Test-Eql "soclab-win-r6-neg" $r6Eql)) "query and benign task"

  # R6b: Security 4698 TaskContent EQL from rules/R6b.ndjson.
  Reset-Index "soclab-win-r6b-pos" (Join-Path $windowsFixtures "R6b-positive.jsonl")
  Reset-Index "soclab-win-r6b-neg" (Join-Path $windowsFixtures "R6b-negative.jsonl")
  $r6bEql = $r6bRule.query
  $r6bHits = Get-EqlCount "soclab-win-r6b-pos" $r6bEql
  Add-Result "R6b Elastic positive" ($r6bHits -eq 2) "4698 TaskContent hits=$r6bHits"
  Add-Result "R6b Elastic negative" (-not (Test-Eql "soclab-win-r6b-neg" $r6bEql)) "vendor + OS xmlns tasks"

  # R7: LSASS process_access EQL from rules/R7.ndjson (masquerade-resistant full-path filter).
  Reset-Index "soclab-win-r7-pos" (Join-Path $windowsFixtures "R7-positive.jsonl")
  Reset-Index "soclab-win-r7-neg" (Join-Path $windowsFixtures "R7-negative.jsonl")
  $r7Eql = $r7Rule.query
  $r7Hits = Get-EqlCount "soclab-win-r7-pos" $r7Eql
  Add-Result "R7 Elastic positive" ($r7Hits -eq 4) "procdump/powershell/masqueraded svchost + real lab EID 10 hits=$r7Hits"
  Add-Result "R7 Elastic negative" (-not (Test-Eql "soclab-win-r7-neg" $r7Eql)) "Defender paths and 0x1000"
}
finally {
  # Always remove the temporary lab indices, including the extra edge-case ones.
  try {
    $indices = Invoke-RestMethod -Uri "$Elastic/_cat/indices/soclab-win-*?h=index&format=json" -Headers $headers
    foreach ($i in $indices) {
      Invoke-RestMethod -Uri "$Elastic/$($i.index)" -Method Delete -Headers $headers | Out-Null
      Write-Output "deleted $($i.index)"
    }
  } catch {
    Write-Output "no temporary soclab-win-* indices to delete"
  }
  try {
    $remaining = Invoke-RestMethod -Uri "$Elastic/_cat/indices/soclab-win-*?h=index&format=json" -Headers $headers
    Write-Output "cleanup check: remaining=$(@($remaining).Count)"
  } catch {
    Write-Output "cleanup check: remaining=0"
  }
}

Write-Output "== summary =="
Write-Output "cases=$($pass + $fail) pass=$pass failures=$fail"
exit $fail
