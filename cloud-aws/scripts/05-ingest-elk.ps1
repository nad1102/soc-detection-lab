param(
  [Parameter(Mandatory = $true)][string]$File,
  [string]$Elastic = $(if ($env:ELK_URL) { $env:ELK_URL } else { "http://localhost:9200" }),
  [string]$Index = "cloudtrail-aws-2026.12-v2",
  [string]$User = $(if ($env:ELK_USER) { $env:ELK_USER } else { "elastic" }),
  [string]$Password = $env:ELK_PASSWORD
)

$ErrorActionPreference = "Stop"

if (-not $Password) {
  $secure = Read-Host "Elasticsearch password for $User" -AsSecureString
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  try { $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${User}:${Password}"))
$headers = @{ Authorization = "Basic $auth" }

# CloudTrail bucketPolicy is polymorphic (object or string). If the target index
# does not exist yet, create it with bucketPolicy as `flattened`; otherwise the
# first mixed document aborts the bulk.
$indexExists = $true
try {
  Invoke-RestMethod -Uri "$Elastic/$Index" -Headers $headers | Out-Null
} catch {
  if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) {
    $indexExists = $false
  } else {
    throw
  }
}
if (-not $indexExists) {
  $eventSelectorProps = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
  $eventSelectorProps["includeManagementEvents"] = @{ type = "boolean" }
  $eventSelectorProps["IncludeManagementEvents"] = @{ type = "boolean" }
  $eventSelectorProps["readWriteType"] = @{ type = "keyword" }
  $eventSelectorProps["ReadWriteType"] = @{ type = "keyword" }
  $eventSelectorProps["excludeManagementEventSources"] = @{ type = "keyword" }
  $eventSelectorProps["ExcludeManagementEventSources"] = @{ type = "keyword" }

  $mapping = @{
    mappings = @{
      properties = @{
        requestParameters = @{
          properties = @{
            bucketPolicy = @{ type = "flattened" }
            policyDocument = @{ type = "keyword"; ignore_above = 32766 }
            # wildcard on ARN requires keyword; dynamic text mapping splits on ':' and '/'
            policyArn = @{ type = "keyword"; ignore_above = 2048 }
            eventSelectors = @{
              properties = $eventSelectorProps
            }
            PublicAccessBlockConfiguration = @{
              properties = @{
                BlockPublicAcls       = @{ type = "boolean" }
                IgnorePublicAcls      = @{ type = "boolean" }
                BlockPublicPolicy     = @{ type = "boolean" }
                RestrictPublicBuckets = @{ type = "boolean" }
              }
            }
          }
        }
      }
    }
  } | ConvertTo-Json -Depth 10
  Invoke-RestMethod -Uri "$Elastic/$Index" -Method Put -Headers $headers `
    -ContentType "application/json" -Body $mapping | Out-Null
  Write-Host "created index $Index with bucketPolicy=flattened"
}

$lines = @(Get-Content $File | Where-Object { $_.Trim() -ne "" })
$count = 0

for ($i = 0; $i -lt $lines.Count; $i += 500) {
  $chunk = @($lines[$i..([Math]::Min($i + 499, $lines.Count - 1))])
  $bulk = New-Object System.Text.StringBuilder
  foreach ($line in $chunk) {
    # CloudTrail sometimes stores bucketPolicy as a JSON string. Elasticsearch
    # `flattened` requires an object, so normalize only those lines. Every other
    # line is appended unchanged to preserve ISO-8601 timestamps and avoid
    # PowerShell escaping characters such as < and >.
    $normalized = $line
    try {
      $obj = $line | ConvertFrom-Json
      $requestParameters = $obj.PSObject.Properties["requestParameters"]
      if ($requestParameters -and $requestParameters.Value) {
        $bucketPolicy = $requestParameters.Value.PSObject.Properties["bucketPolicy"]
        if ($bucketPolicy -and $bucketPolicy.Value -is [string] -and $bucketPolicy.Value.Trim().StartsWith("{")) {
          try {
            $requestParameters.Value.bucketPolicy = $bucketPolicy.Value | ConvertFrom-Json
            $normalized = $obj | ConvertTo-Json -Compress -Depth 40
          } catch {
            # Leave malformed strings untouched; the bulk response will report it.
          }
        }
      }
    } catch {
      # Leave unparseable lines untouched; the bulk response will report them.
    }
    [void]$bulk.AppendLine('{"index":{"_index":"' + $Index + '"}}')
    [void]$bulk.AppendLine($normalized)
  }
  $body = $bulk.ToString()
  $response = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=false" `
    -Method Post -Headers $headers -ContentType "application/x-ndjson" -Body $body
  if ($response.errors) {
    $firstError = $response.items | Where-Object { $_.index.error } | Select-Object -First 1 | ConvertTo-Json -Compress -Depth 8
    throw "Bulk ingest reported errors: $firstError"
  }
  $count += $chunk.Count
}

Write-Host "indexed $count records into $Index"
