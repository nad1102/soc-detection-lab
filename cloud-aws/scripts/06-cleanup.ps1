param(
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$User = "soclab-attacker-test",
  [string]$Role = "soclab-test-role",
  [string]$Trail = "soclab-mgmt-trail",
  [string]$Bucket,
  [switch]$DeleteBucket,
  [switch]$Execute
)

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
  $awsCandidate = if ($env:AWS_CLI_PATH) { $env:AWS_CLI_PATH } else { "C:\Program Files\Amazon\AWSCLIV2\aws.exe" }
  if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }
}

$ErrorActionPreference = "Stop"

function Test-Aws {
  param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AwsArgs)
  $previousEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  & aws @AwsArgs --profile $Profile --region $Region *> $null
  $code = $LASTEXITCODE
  $ErrorActionPreference = $previousEap
  return ($code -eq 0)
}

Write-Host "Will delete user=$User role=$Role and stop $Trail."
if ($DeleteBucket -and $Bucket) { Write-Host "Will delete bucket=$Bucket (including all versions)" }
if (-not $Execute) {
  Write-Host "Dry run only. Re-run with -Execute to apply."
  return
}

if (Test-Aws iam get-user --user-name $User) {
  $keys = aws iam list-access-keys --user-name $User --profile $Profile --query "AccessKeyMetadata[].AccessKeyId" --output text
  foreach ($key in (($keys -join " ") -split "\s+")) {
    if ($key) { aws iam delete-access-key --user-name $User --access-key-id $key --profile $Profile | Out-Null }
  }
  aws iam detach-user-policy --user-name $User `
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile $Profile 2>$null | Out-Null
  aws iam delete-user --user-name $User --profile $Profile | Out-Null
  Write-Host "deleted user $User"
} else {
  Write-Host "user not found (already deleted): $User"
}

if (Test-Aws iam get-role --role-name $Role) {
  aws iam delete-role --role-name $Role --profile $Profile | Out-Null
  Write-Host "deleted role $Role"
} else {
  Write-Host "role not found (already deleted): $Role"
}

if (Test-Aws cloudtrail get-trail-status --name $Trail) {
  aws cloudtrail stop-logging --name $Trail --profile $Profile --region $Region | Out-Null
  Write-Host "stopped logging for $Trail"
} else {
  Write-Host "trail not found (already deleted): $Trail"
}

if ($DeleteBucket -and $Bucket) {
  # `s3 rb --force` fails with BucketNotEmpty on versioned buckets, so delete
  # every object version and delete marker first.
  $deletePath = Join-Path $env:TEMP ("soclab-delete-" + [guid]::NewGuid().ToString("N") + ".json")
  try {
    for ($round = 1; $round -le 100; $round++) {
      $raw = aws s3api list-object-versions --bucket $Bucket --profile $Profile --region $Region --output json 2>$null
      if ($LASTEXITCODE -ne 0) {
        Write-Host "bucket not found (already deleted): $Bucket"
        break
      }
      $listed = $raw | ConvertFrom-Json
      $objects = @()
      foreach ($v in @($listed.Versions)) {
        if ($v) { $objects += @{ Key = $v.Key; VersionId = $v.VersionId } }
      }
      foreach ($m in @($listed.DeleteMarkers)) {
        if ($m) { $objects += @{ Key = $m.Key; VersionId = $m.VersionId } }
      }
      if ($objects.Count -eq 0) { break }
      $payload = @{ Objects = $objects; Quiet = $true } | ConvertTo-Json -Depth 5 -Compress
      [System.IO.File]::WriteAllText($deletePath, $payload, [System.Text.UTF8Encoding]::new($false))
      aws s3api delete-objects --bucket $Bucket --delete "file://$deletePath" `
        --profile $Profile --region $Region | Out-Null
      Write-Host "deleted $($objects.Count) object versions (round $round)"
    }
    aws s3api delete-bucket --bucket $Bucket --profile $Profile --region $Region | Out-Null
    Write-Host "deleted bucket $Bucket"
  } finally {
    Remove-Item $deletePath -Force -ErrorAction SilentlyContinue
  }
}

Write-Host "cleanup complete; update evidence/cleanup.txt with retained resources"
