param(
  [Parameter(Mandatory = $true)][string]$File,
  [string]$Elastic = "http://192.168.12.3:9200",
  [string]$Index = "cloudtrail-aws-2026.12-v2",
  [string]$User = "elastic",
  [string]$Password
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
$lines = @(Get-Content $File | Where-Object { $_.Trim() -ne "" })
$count = 0

for ($i = 0; $i -lt $lines.Count; $i += 500) {
  $chunk = @($lines[$i..([Math]::Min($i + 499, $lines.Count - 1))])
  $bulk = New-Object System.Text.StringBuilder
  foreach ($line in $chunk) {
    [void]$bulk.AppendLine('{"index":{"_index":"' + $Index + '"}}')
    [void]$bulk.AppendLine($line)
  }
  $body = $bulk.ToString()
  $response = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=false" `
    -Method Post -Headers $headers -ContentType "application/x-ndjson" -Body $body
  if ($response.errors) {
    $firstError = $response.items | Select-Object -First 1 | ConvertTo-Json -Compress -Depth 8
    throw "Bulk ingest reported errors: $firstError"
  }
  $count += $chunk.Count
}

Write-Host "indexed $count records into $Index"
