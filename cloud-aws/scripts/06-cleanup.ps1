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

$awsCandidate = "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }

$ErrorActionPreference = "Stop"

Write-Host "Will delete user=$User role=$Role and rotate/stop $Trail."
if ($DeleteBucket -and $Bucket) { Write-Host "Will delete bucket=$Bucket" }
if (-not $Execute) {
  Write-Host "Dry run only. Re-run with -Execute to apply."
  return
}

$keys = aws iam list-access-keys --user-name $User --profile $Profile --query "AccessKeyMetadata[].AccessKeyId" --output text 2>$null
foreach ($key in ($keys -split "\s+")) {
  if ($key) {
    aws iam delete-access-key --user-name $User --access-key-id $key --profile $Profile
  }
}
aws iam detach-user-policy --user-name $User `
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess --profile $Profile 2>$null
aws iam delete-user --user-name $User --profile $Profile 2>$null
aws iam delete-role --role-name $Role --profile $Profile 2>$null
aws cloudtrail stop-logging --name $Trail --profile $Profile --region $Region 2>$null

if ($DeleteBucket -and $Bucket) {
  aws s3 rb "s3://$Bucket" --force --profile $Profile --region $Region
}

Write-Host "cleanup complete; update evidence/cleanup.txt with retained resources"
