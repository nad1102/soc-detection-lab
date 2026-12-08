param(
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$User = "soclab-attacker-test",
  [string]$Role = "soclab-test-role",
  [string]$Trail = "soclab-mgmt-trail",
  [string]$PublicBucket,
  [switch]$Execute
)

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
  $awsCandidate = if ($env:AWS_CLI_PATH) { $env:AWS_CLI_PATH } else { "C:\Program Files\Amazon\AWSCLIV2\aws.exe" }
  if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }
}

$ErrorActionPreference = "Stop"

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

function Test-Aws {
  param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AwsArgs)
  $previousEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  & aws @AwsArgs --profile $Profile --region $Region *> $null
  $code = $LASTEXITCODE
  $ErrorActionPreference = $previousEap
  return ($code -eq 0)
}

$s5Status = if ($PublicBucket) {
  "S5: put a public read policy on existing bucket $PublicBucket"
} else {
  "S5: skipped (pass -PublicBucket <existing-test-bucket> to generate the S3 event)"
}

Write-Host "S1: create user + access key"
Write-Host "S2: attach AdministratorAccess"
Write-Host "S3: create/assume $Role"
Write-Host "S4: stop/start CloudTrail"
Write-Host $s5Status

if (-not $Execute) {
  Write-Host "Dry run only. Re-run with -Execute to create the sandbox identities/events."
  return
}

$trustPath = $null
try {
  $account = (Invoke-Aws sts get-caller-identity --query Account --output text) -join ""
  $account = $account.Trim()
  if (-not $account) { throw "Could not resolve AWS account" }

  # S1: user + first access key (idempotent).
  if (-not (Test-Aws iam get-user --user-name $User)) {
    Invoke-Aws iam create-user --user-name $User | Out-Null
    Write-Host "created user $User"
  } else {
    Write-Host "user exists: $User"
  }

  $keys = (Invoke-Aws iam list-access-keys --user-name $User --query "AccessKeyMetadata[].AccessKeyId" --output text) -join " "
  if (-not $keys.Trim() -or $keys.Trim() -eq "None") {
    Invoke-Aws iam create-access-key --user-name $User | Out-Null
    Write-Host "created access key for $User"
  } else {
    Write-Host "access key already exists for $User"
  }

  # S2: AdministratorAccess (idempotent).
  Invoke-Aws iam attach-user-policy --user-name $User `
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess | Out-Null
  Write-Host "attached AdministratorAccess to $User"

  # S3: trust policy and role. ${account} is required; $account:root would be
  # parsed by PowerShell as a scoped variable and produce an empty ARN.
  $trust = @{
    Version = "2012-10-17"
    Statement = @(
      @{
        Effect = "Allow"
        Principal = @{ AWS = "arn:aws:iam::${account}:root" }
        Action = "sts:AssumeRole"
      }
    )
  }
  $trustPath = Join-Path $env:TEMP ("soclab-trust-" + [guid]::NewGuid().ToString("N") + ".json")
  [System.IO.File]::WriteAllText($trustPath, ($trust | ConvertTo-Json -Depth 8 -Compress), [System.Text.UTF8Encoding]::new($false))

  if (-not (Test-Aws iam get-role --role-name $Role)) {
    Invoke-Aws iam create-role --role-name $Role `
      --assume-role-policy-document "file://$trustPath" | Out-Null
    Write-Host "created role $Role"
  } else {
    Invoke-Aws iam update-assume-role-policy --role-name $Role `
      --policy-document "file://$trustPath" | Out-Null
    Write-Host "updated trust policy for $Role"
  }

  # IAM is eventually consistent: retry AssumeRole instead of failing once.
  $roleArn = "arn:aws:iam::${account}:role/$Role"
  $assumed = $false
  for ($attempt = 1; $attempt -le 6; $attempt++) {
    $previousEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $output = & aws sts assume-role --role-arn $roleArn `
      --role-session-name soclab-test --profile $Profile --region $Region 2>&1
    $assumeCode = $LASTEXITCODE
    $ErrorActionPreference = $previousEap
    if ($assumeCode -eq 0) {
      $assumed = $true
      Write-Host "assumed role on attempt $attempt"
      break
    }
    Write-Host "assume-role not ready (attempt $attempt/6); waiting 10s"
    Start-Sleep -Seconds 10
  }
  if (-not $assumed) { throw "AssumeRole failed after 6 attempts for $roleArn" }

  # S4: generate StopLogging / StartLogging events.
  Invoke-Aws cloudtrail stop-logging --name $Trail | Out-Null
  Start-Sleep -Seconds 2
  Invoke-Aws cloudtrail start-logging --name $Trail | Out-Null
  Write-Host "generated StopLogging and StartLogging events"

  # S5: optional, only against an existing test bucket.
  if ($PublicBucket) {
    $publicPolicy = @{
      Version = "2012-10-17"
      Statement = @(
        @{
          Sid = "SOCLabPublicRead"
          Effect = "Allow"
          Principal = "*"
          Action = "s3:GetObject"
          Resource = "arn:aws:s3:::$PublicBucket/*"
        }
      )
    }
    $publicPath = Join-Path $env:TEMP ("soclab-public-" + [guid]::NewGuid().ToString("N") + ".json")
    try {
      [System.IO.File]::WriteAllText($publicPath, ($publicPolicy | ConvertTo-Json -Depth 8 -Compress), [System.Text.UTF8Encoding]::new($false))
      Invoke-Aws s3api put-bucket-policy --bucket $PublicBucket --policy "file://$publicPath" | Out-Null
      Write-Host "put public read policy on $PublicBucket"
    } finally {
      Remove-Item $publicPath -Force -ErrorAction SilentlyContinue
    }
  } else {
    Write-Host $s5Status
  }
}
finally {
  if ($trustPath) { Remove-Item $trustPath -Force -ErrorAction SilentlyContinue }
}
