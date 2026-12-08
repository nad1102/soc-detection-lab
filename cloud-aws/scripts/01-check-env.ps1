param(
  [string]$Profile = "soclab-sandbox",
  [string]$Elastic = "http://192.168.12.3:9200"
)

$awsCandidate = "C:\Program Files\Amazon\AWSCLIV2\aws.exe"
if (Test-Path $awsCandidate) { Set-Alias -Name aws -Value $awsCandidate -Scope Script }

$ErrorActionPreference = "Continue"

Write-Host "== tools =="
aws --version
sigma --version

Write-Host "== AWS identity =="
aws sts get-caller-identity --profile $Profile --query "Account" --output text

Write-Host "== Elasticsearch =="
try {
  $root = Invoke-RestMethod -Uri $Elastic -TimeoutSec 5
  Write-Host $root.tagline
} catch {
  Write-Warning "Elasticsearch not reachable: $($_.Exception.Message)"
}
