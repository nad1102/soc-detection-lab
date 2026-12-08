param(
  [Parameter(Mandatory = $true)][string]$Bucket,
  [string]$Prefix = "AWSLogs",
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$Out = "..\evidence\raw\cloudtrail-export.ndjson"
)

$ErrorActionPreference = "Stop"
$awsCandidate = "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }
$tmp = Join-Path $env:TEMP ("cloudtrail-export-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

function Expand-GzipText {
  param([string]$Path)
  $stream = [System.IO.File]::OpenRead($Path)
  $gzip = New-Object System.IO.Compression.GZipStream($stream, [System.IO.Compression.CompressionMode]::Decompress)
  $output = New-Object System.IO.MemoryStream
  $gzip.CopyTo($output)
  $gzip.Dispose()
  $stream.Dispose()
  return [System.Text.Encoding]::UTF8.GetString($output.ToArray())
}

$keys = aws s3api list-objects-v2 --bucket $Bucket --prefix $Prefix `
  --profile $Profile --region $Region --query "Contents[].Key" --output text
if (-not $keys) { throw "No objects under s3://$Bucket/$Prefix" }

$records = New-Object System.Collections.Generic.List[string]
foreach ($key in ($keys -split "\s+")) {
  if (-not $key) { continue }
  $local = Join-Path $tmp ([guid]::NewGuid().ToString("N") + ".json.gz")
  aws s3api get-object --bucket $Bucket --key $key $local --profile $Profile --region $Region | Out-Null
  $json = Expand-GzipText -Path $local
  $obj = $json | ConvertFrom-Json
  foreach ($record in $obj.Records) {
    if ($record.sourceIPAddress) { $record.sourceIPAddress = "<REDACTED_IP>" }
    if ($record.userIdentity -and $record.userIdentity.accessKeyId) {
      $record.userIdentity.accessKeyId = "<REDACTED>"
    }
    if ($record.recipientAccountId) { $record.recipientAccountId = "123456789012" }
    if ($record.userIdentity -and $record.userIdentity.accountId) {
      $record.userIdentity.accountId = "123456789012"
    }
    if ($record.userIdentity -and $record.userIdentity.arn) {
      $record.userIdentity.arn = $record.userIdentity.arn -replace "\b\d{12}\b", "123456789012"
    }
    $line = $record | ConvertTo-Json -Compress -Depth 30
    $line = $line -replace "\b\d{12}\b", "123456789012"
    $line = $line -replace "AKIA[0-9A-Z]{16}", "<REDACTED_KEY_ID>"
    $records.Add($line)
  }
}

$outPath = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $PSScriptRoot $Out }
$outPath = [System.IO.Path]::GetFullPath($outPath)
$outDir = Split-Path -Parent $outPath
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
[System.IO.File]::WriteAllLines($outPath, $records, [System.Text.UTF8Encoding]::new($false))
Write-Host "wrote $($records.Count) redacted records to $outPath"
Remove-Item -Recurse -Force $tmp
