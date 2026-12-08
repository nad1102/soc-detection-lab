param(
  [Parameter(Mandatory = $true)][string]$Bucket,
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$Trail = "soclab-mgmt-trail",
  [switch]$MultiRegion
)

$ErrorActionPreference = "Stop"
$awsCandidate = "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }

function Invoke-Aws {
  param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AwsArgs)
  & aws @AwsArgs --profile $Profile --region $Region
  if ($LASTEXITCODE -ne 0) { throw "aws failed: $($AwsArgs -join ' ')" }
}

Write-Host "== S3 bucket =="
try {
  Invoke-Aws s3api head-bucket --bucket $Bucket | Out-Null
  Write-Host "bucket exists: $Bucket"
} catch {
  if ($Region -eq "us-east-1") {
    Invoke-Aws s3api create-bucket --bucket $Bucket
  } else {
    Invoke-Aws s3api create-bucket --bucket $Bucket `
      --create-bucket-configuration "LocationConstraint=$Region"
  }
}

Invoke-Aws s3api put-public-access-block --bucket $Bucket `
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
Invoke-Aws s3api put-bucket-versioning --bucket $Bucket `
  --versioning-configuration Status=Enabled

$lifecycle = @{
  Rules = @(
    @{ ID = "expire-7d"; Status = "Enabled"; Filter = @{ Prefix = "" }; Expiration = @{ Days = 7 } }
  )
} | ConvertTo-Json -Depth 6
$lifecyclePath = Join-Path $env:TEMP "cloudtrail-lifecycle.json"
[System.IO.File]::WriteAllText($lifecyclePath, $lifecycle, [System.Text.UTF8Encoding]::new($false))
Invoke-Aws s3api put-bucket-lifecycle-configuration --bucket $Bucket `
  --lifecycle-configuration "file://$lifecyclePath"

Write-Host "== CloudTrail =="
$existing = aws cloudtrail describe-trails --trail-name-list $Trail --profile $Profile --region $Region --query "trailList[0].Name" --output text 2>$null
if ($LASTEXITCODE -ne 0 -or $existing -ne $Trail) {
  $trailArgs = @(
    "cloudtrail", "create-trail",
    "--name", $Trail,
    "--s3-bucket-name", $Bucket,
    "--include-global-service-events"
  )
  if ($MultiRegion) { $trailArgs += "--is-multi-region-trail" }
  Invoke-Aws @trailArgs
} else {
  Write-Host "trail exists: $Trail"
}

$selectors = '[{"Name":"Management events","FieldSelectors":[{"Field":"eventCategory","Equals":["Management"]}]}]'
Invoke-Aws cloudtrail put-event-selectors --trail-name $Trail --advanced-event-selectors $selectors
Invoke-Aws cloudtrail start-logging --name $Trail
Write-Host "trail logging started: $Trail"
