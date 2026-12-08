param(
  [string]$Root = "D:\Ryan\soclab\cloud-aws",
  [string]$Sigma = "D:\HyperV\python-embed\Scripts\sigma.exe"
)
$ErrorActionPreference = "Continue"
$fail = 0
Write-Output "== sigma check =="
& $Sigma check "$Root\detections\sigma\cloud" 2>&1 | ForEach-Object { $_ }
if ($LASTEXITCODE -ne 0) { $fail++ }

$cases = @(
  @{ rule = "aws_iam_admin_policy_attached.yml"; events = "attach-user-policy.json"; expect = $true },
  @{ rule = "aws_iam_access_key_created.yml"; events = "create-access-key.json"; expect = $true },
  @{ rule = "aws_cloudtrail_stopped_or_deleted.yml"; events = "stop-logging.json"; expect = $true },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public.json"; expect = $true },
  @{ rule = "aws_iam_access_key_created.yml"; events = "attach-user-policy.json"; expect = $false },
  @{ rule = "aws_cloudtrail_stopped_or_deleted.yml"; events = "start-logging.json"; expect = $false },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "get-bucket-acl.json"; expect = $false }
)
foreach ($c in $cases) {
  $rule = Join-Path "$Root\detections\sigma\cloud" $c.rule
  $ev = Join-Path "$Root\tests\fixtures" $c.events
  $out = & $Sigma match $rule --events $ev --product aws --service cloudtrail 2>&1
  $text = $out -join " "
  $m = [regex]::Match($text, '(\d+) match(?:es)? of (\d+) rule')
  $count = if ($m.Success) { [int]$m.Groups[1].Value } else { 0 }
  $ok = (($count -ge 1) -eq $c.expect)
  if (-not $ok) { $fail++ }
  "{0} {1} vs {2}: matches={3} expected={4}" -f ($(if($ok){"PASS"}else{"FAIL"})), $c.rule, $c.events, $count, $c.expect
}
Write-Output "== summary =="
Write-Output "failures=$fail"
exit $fail
