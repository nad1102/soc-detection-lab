param(
  [Parameter(Mandatory = $true)][string]$Bucket,
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$Trail = "soclab-mgmt-trail",
  [switch]$MultiRegion
)

$ErrorActionPreference = "Stop"
if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
  $awsCandidate = if ($env:AWS_CLI_PATH) { $env:AWS_CLI_PATH } else { "C:\Program Files\Amazon\AWSCLIV2\aws.exe" }
  if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }
}

function Invoke-Aws {
  param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AwsArgs)
  $previousEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $output = & aws @AwsArgs --profile $Profile --region $Region 2>&1
  $code = $LASTEXITCODE
  $ErrorActionPreference = $previousEap
  if ($code -ne 0) {
    throw "aws failed ($code): $($AwsArgs -join ' ') :: $($output -join ' ')"
  }
  return $output
}

$tempFiles = New-Object System.Collections.Generic.List[string]
function New-TempJson {
  param([Parameter(Mandatory = $true)]$InputObject)
  $path = Join-Path $env:TEMP ("soclab-" + [guid]::NewGuid().ToString("N") + ".json")
  $json = ConvertTo-Json -InputObject $InputObject -Depth 20 -Compress
  [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
  $script:tempFiles.Add($path)
  return $path
}

try {
  Write-Host "== Account =="
  $account = (Invoke-Aws sts get-caller-identity --query Account --output text) -join ""
  $account = $account.Trim()
  if (-not $account) { throw "Could not resolve AWS account for profile $Profile" }

  Write-Host "== S3 bucket =="
  $bucketExists = $false
  # Native stderr becomes a terminating ErrorRecord under EAP=Stop on PS 5.1,
  # so temporarily switch to Continue while probing the bucket.
  $previousEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $headOutput = & aws s3api head-bucket --bucket $Bucket --profile $Profile --region $Region 2>&1
  $headCode = $LASTEXITCODE
  $ErrorActionPreference = $previousEap
  if ($headCode -eq 0) {
    $bucketExists = $true
    Write-Host "bucket exists: $Bucket"
  } else {
    $headText = ($headOutput -join " ")
    if ($headText -match '(?i)404|NoSuchBucket|Not Found|does not exist') {
      $bucketExists = $false
    } elseif ($headText -match '403|Forbidden|AccessDenied') {
      throw "Bucket $Bucket exists in another account or access is denied (403): $headText"
    } elseif ($headText -match '301|PermanentRedirect|Moved Permanently') {
      throw "Bucket $Bucket is in a different region (301); use the bucket's home region: $headText"
    } else {
      throw "head-bucket failed ($headCode): $headText"
    }
  }

  if (-not $bucketExists) {
    if ($Region -eq "us-east-1") {
      Invoke-Aws s3api create-bucket --bucket $Bucket | Out-Null
    } else {
      Invoke-Aws s3api create-bucket --bucket $Bucket `
        --create-bucket-configuration "LocationConstraint=$Region" | Out-Null
    }
    Write-Host "bucket created: $Bucket"
  }

  Invoke-Aws s3api put-public-access-block --bucket $Bucket `
    --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true" | Out-Null
  Invoke-Aws s3api put-bucket-versioning --bucket $Bucket `
    --versioning-configuration Status=Enabled | Out-Null

  $lifecycle = @{
    Rules = @(
      @{ ID = "expire-7d"; Status = "Enabled"; Filter = @{ Prefix = "" }; Expiration = @{ Days = 7 } }
    )
  }
  $lifecyclePath = New-TempJson $lifecycle
  Invoke-Aws s3api put-bucket-lifecycle-configuration --bucket $Bucket `
    --lifecycle-configuration "file://$lifecyclePath" | Out-Null

  # CloudTrail needs an explicit bucket policy before create-trail, otherwise it
  # fails with InsufficientS3BucketPolicyException.
  Write-Host "== S3 bucket policy for CloudTrail =="
  $trailArn = "arn:aws:cloudtrail:$($Region):$($account):trail/$Trail"
  $bucketPolicy = @{
    Version = "2012-10-17"
    Statement = @(
      @{
        Sid = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = @{ Service = "cloudtrail.amazonaws.com" }
        Action = "s3:GetBucketAcl"
        Resource = "arn:aws:s3:::$Bucket"
        Condition = @{ StringEquals = @{ "AWS:SourceArn" = $trailArn } }
      },
      @{
        Sid = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = @{ Service = "cloudtrail.amazonaws.com" }
        Action = "s3:PutObject"
        Resource = "arn:aws:s3:::$Bucket/AWSLogs/$account/*"
        Condition = @{ StringEquals = @{
          "s3:x-amz-acl" = "bucket-owner-full-control"
          "AWS:SourceArn" = $trailArn
        } }
      }
    )
  }
  $policyPath = New-TempJson $bucketPolicy
  Invoke-Aws s3api put-bucket-policy --bucket $Bucket --policy "file://$policyPath" | Out-Null

  Write-Host "== CloudTrail =="
  $previousEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $existing = & aws cloudtrail describe-trails --trail-name-list $Trail `
    --profile $Profile --region $Region --query "trailList[0].Name" --output text 2>$null
  $describeCode = $LASTEXITCODE
  $ErrorActionPreference = $previousEap
  if ($describeCode -ne 0 -or ($existing -join "").Trim() -ne $Trail) {
    $trailArgs = @(
      "cloudtrail", "create-trail",
      "--name", $Trail,
      "--s3-bucket-name", $Bucket,
      "--include-global-service-events"
    )
    if ($MultiRegion) { $trailArgs += "--is-multi-region-trail" }
    Invoke-Aws @trailArgs | Out-Null
    Write-Host "trail created: $Trail"
  } else {
    Write-Host "trail exists: $Trail"
    if ($MultiRegion) {
      Invoke-Aws cloudtrail update-trail --name $Trail --is-multi-region-trail | Out-Null
    }
  }

  $selectors = @(
    @{
      Name = "Management events"
      FieldSelectors = @(@{ Field = "eventCategory"; Equals = @("Management") })
    }
  )
  $selectorsPath = New-TempJson $selectors
  Invoke-Aws cloudtrail put-event-selectors --trail-name $Trail `
    --advanced-event-selectors "file://$selectorsPath" | Out-Null
  Invoke-Aws cloudtrail start-logging --name $Trail | Out-Null
  Write-Host "trail logging started: $Trail"
}
finally {
  foreach ($path in $tempFiles) {
    Remove-Item $path -Force -ErrorAction SilentlyContinue
  }
}
