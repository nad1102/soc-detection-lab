param(
  [string]$Profile = "soclab-sandbox",
  [string]$Elastic = $(if ($env:ELK_URL) { $env:ELK_URL } else { "http://localhost:9200" }),
  [string]$ElasticUser = $env:ELK_USER,
  [string]$ElasticPassword = $env:ELK_PASSWORD,
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not (Get-Command aws -ErrorAction SilentlyContinue)) {
  $awsCandidate = if ($env:AWS_CLI_PATH) { $env:AWS_CLI_PATH } else { "C:\Program Files\Amazon\AWSCLIV2\aws.exe" }
  if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }
}
if (-not $Sigma) { $Sigma = "sigma" }

$ErrorActionPreference = "Continue"

Write-Host "== tools =="
aws --version
# sigma-cli has no --version flag; --help still proves the CLI is runnable.
& $Sigma --help *> $null
if ($LASTEXITCODE -eq 0) { Write-Host "sigma CLI: OK" } else { Write-Warning "sigma CLI not runnable: $Sigma" }

Write-Host "== AWS identity =="
$account = aws sts get-caller-identity --profile $Profile --query "Account" --output text 2>$null
if ($LASTEXITCODE -eq 0 -and $account) {
  $account = ($account -join "").Trim()
  $suffix = if ($account.Length -ge 4) { $account.Substring($account.Length - 4) } else { "????" }
  Write-Host "AccountOK=true (****$suffix)"
} else {
  Write-Warning "AWS identity check failed for profile $Profile"
}

Write-Host "== Elasticsearch =="
try {
  $headers = @{}
  if ($ElasticUser -and $ElasticPassword) {
    $auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${ElasticUser}:${ElasticPassword}"))
    $headers["Authorization"] = "Basic $auth"
  }
  $root = Invoke-RestMethod -Uri $Elastic -Headers $headers -TimeoutSec 5
  Write-Host $root.tagline
} catch {
  Write-Warning "Elasticsearch not reachable: $($_.Exception.Message)"
}
