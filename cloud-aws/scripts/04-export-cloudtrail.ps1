param(
  [Parameter(Mandatory = $true)][string]$Bucket,
  [string]$Prefix = "AWSLogs",
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$Out = "..\evidence\raw\cloudtrail-export.ndjson"
)

$ErrorActionPreference = "Stop"
if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
  $awsCandidate = if ($env:AWS_CLI_PATH) { $env:AWS_CLI_PATH } else { "C:\Program Files\Amazon\AWSCLIV2\aws.exe" }
  if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }
}
$tmp = Join-Path $env:TEMP ("cloudtrail-export-" + [guid]::NewGuid().ToString("N"))

function Expand-GzipText {
  param([string]$Path)
  $stream = [System.IO.File]::OpenRead($Path)
  try {
    $gzip = New-Object System.IO.Compression.GZipStream($stream, [System.IO.Compression.CompressionMode]::Decompress)
    try {
      $output = New-Object System.IO.MemoryStream
      try {
        $gzip.CopyTo($output)
        return [System.Text.Encoding]::UTF8.GetString($output.ToArray())
      } finally { $output.Dispose() }
    } finally { $gzip.Dispose() }
  } finally { $stream.Dispose() }
}

function Test-ServiceSourceIp {
  param([string]$Value)
  if (-not $Value) { return $true }
  return ($Value -match '(?i)(amazonaws\.com|AWS Internal|AWS Service|^AWS$|^AWS\s)')
}

try {
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null

  $keys = aws s3api list-objects-v2 --bucket $Bucket --prefix $Prefix `
    --profile $Profile --region $Region --query "Contents[].Key" --output text
  if ($LASTEXITCODE -ne 0) { throw "s3api list-objects-v2 failed for s3://$Bucket/$Prefix" }
  $keyText = ($keys -join " ").Trim()
  if (-not $keyText -or $keyText -eq "None") { throw "No objects under s3://$Bucket/$Prefix" }

  $records = New-Object System.Collections.Generic.List[string]
  $seen = New-Object 'System.Collections.Generic.HashSet[string]'
  foreach ($key in ($keyText -split "\s+")) {
    if (-not $key) { continue }
    if ($key -notlike "*.json.gz") { continue }
    $local = Join-Path $tmp ([guid]::NewGuid().ToString("N") + ".json.gz")
    aws s3api get-object --bucket $Bucket --key $key $local --profile $Profile --region $Region | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "get-object failed for $key" }
    $json = Expand-GzipText -Path $local
    $obj = $json | ConvertFrom-Json
    foreach ($record in $obj.Records) {
      $eventId = [string]$record.eventID
      if ($eventId -and -not $seen.Add($eventId)) { continue }

      if ($record.sourceIPAddress -and -not (Test-ServiceSourceIp $record.sourceIPAddress)) {
        $record.sourceIPAddress = "<REDACTED_IP>"
      }
      if ($record.userIdentity) {
        if ($record.userIdentity.accessKeyId) { $record.userIdentity.accessKeyId = "<REDACTED_KEY_ID>" }
        if ($record.userIdentity.principalId) { $record.userIdentity.principalId = "<REDACTED_PRINCIPAL>" }
        if ($record.userIdentity.accountId) { $record.userIdentity.accountId = "123456789012" }
        if ($record.userIdentity.arn) {
          $record.userIdentity.arn = $record.userIdentity.arn -replace "\b\d{12}\b", "123456789012"
        }
        if ($record.userIdentity.sessionContext -and $record.userIdentity.sessionContext.sessionIssuer) {
          $issuer = $record.userIdentity.sessionContext.sessionIssuer
          if ($issuer.principalId) { $issuer.principalId = "<REDACTED_PRINCIPAL>" }
          if ($issuer.accountId) { $issuer.accountId = "123456789012" }
          if ($issuer.arn) { $issuer.arn = $issuer.arn -replace "\b\d{12}\b", "123456789012" }
        }
      }
      if ($record.recipientAccountId) { $record.recipientAccountId = "123456789012" }

      $line = $record | ConvertTo-Json -Compress -Depth 30
      $line = $line -replace "\b\d{12}\b", "123456789012"
      $line = $line -replace "AKIA[0-9A-Z]{16}", "<REDACTED_KEY_ID>"
      $line = $line -replace "ASIA[0-9A-Z]{16}", "<REDACTED_KEY_ID>"
      $line = $line -replace "AIDA[0-9A-Z]{16}", "<REDACTED_PRINCIPAL>"
      $line = $line -replace "AROA[0-9A-Z]{16}", "<REDACTED_PRINCIPAL>"
      $records.Add($line)
    }
  }

  $outPath = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $PSScriptRoot $Out }
  $outPath = [System.IO.Path]::GetFullPath($outPath)
  $outDir = Split-Path -Parent $outPath
  if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
  [System.IO.File]::WriteAllLines($outPath, $records, [System.Text.UTF8Encoding]::new($false))
  Write-Host "wrote $($records.Count) redacted records to $outPath"
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
