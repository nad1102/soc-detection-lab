param(
  [string]$Profile = "soclab-sandbox",
  [string]$Region = "ap-southeast-2",
  [string]$User = "soclab-attacker-test",
  [string]$Trail = "soclab-mgmt-trail",
  [switch]$Execute
)

$awsCandidate = "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }

$ErrorActionPreference = "Stop"

Write-Host "S1: create user + access key"
Write-Host "S2: attach AdministratorAccess"
Write-Host "S3: create/assume soclab-test-role"
Write-Host "S4: stop/start CloudTrail"
Write-Host "S5: put public bucket policy on a test bucket"

if (-not $Execute) {
  Write-Host "Dry run only. Re-run with -Execute to create the sandbox identities/events."
  return
}

$account = aws sts get-caller-identity --profile $Profile --query Account --output text
if (-not $account) { throw "Could not resolve AWS account" }

aws iam create-user --user-name $User --profile $Profile
aws iam create-access-key --user-name $User --profile $Profile | Out-Null
aws iam attach-user-policy --user-name $User `
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile $Profile

$trust = @{
  Version = "2012-10-17"
  Statement = @(
    @{
      Effect = "Allow"
      Principal = @{ AWS = "arn:aws:iam::$account:root" }
      Action = "sts:AssumeRole"
    }
  )
} | ConvertTo-Json -Depth 8
$trustPath = Join-Path $env:TEMP "soclab-trust.json"
[System.IO.File]::WriteAllText($trustPath, $trust, [System.Text.UTF8Encoding]::new($false))

aws iam create-role --role-name soclab-test-role `
  --assume-role-policy-document "file://$trustPath" --profile $Profile
aws sts assume-role --role-arn "arn:aws:iam::$account:role/soclab-test-role" `
  --role-session-name soclab-test --profile $Profile | Out-Null

aws cloudtrail stop-logging --name $Trail --profile $Profile --region $Region
aws cloudtrail start-logging --name $Trail --profile $Profile --region $Region

Write-Host "Now create a test bucket and apply a public policy manually; keep it non-production."
