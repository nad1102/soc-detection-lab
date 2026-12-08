param(
  [string]$Root = (Split-Path -Parent $PSScriptRoot),
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not $Sigma) {
  $candidate = "D:\HyperV\python-embed\Scripts\sigma.exe"
  $Sigma = if (Test-Path $candidate) { $candidate } else { "sigma" }
}

$ErrorActionPreference = "Continue"
$fail = 0

Write-Output "== sigma check =="
$ruleRoot = Join-Path (Join-Path (Join-Path $Root "detections") "sigma") "cloud"
$fixtureRoot = Join-Path (Join-Path $Root "tests") "fixtures"
$checkOut = & $Sigma check -x attacktag -x escaped_wildcard $ruleRoot 2>&1
$checkCode = $LASTEXITCODE
$checkOut | ForEach-Object { $_ }
if ($checkCode -ne 0) { $fail++ }

$cases = @(
  @{ rule = "aws_iam_admin_policy_attached.yml"; events = "attach-user-policy.json"; expect = $true; note = "admin policy real" },
  @{ rule = "aws_iam_admin_policy_attached.yml"; events = "attach-group-policy.json"; expect = $true; note = "attach group policy synthetic" },
  @{ rule = "aws_iam_admin_policy_attached.yml"; events = "attach-user-policy-failed.json"; expect = $false; note = "failed attach negative" },
  @{ rule = "aws_iam_admin_policy_attached.yml"; events = "read-only-policy.json"; expect = $false; note = "read-only negative" },
  @{ rule = "aws_iam_access_key_created.yml"; events = "create-access-key.json"; expect = $true; note = "access key real" },
  @{ rule = "aws_iam_access_key_created.yml"; events = "create-access-key-failed.json"; expect = $false; note = "failed call negative" },
  @{ rule = "aws_iam_access_key_created.yml"; events = "attach-user-policy.json"; expect = $false; note = "wrong event negative" },
  @{ rule = "aws_cloudtrail_stopped_or_deleted.yml"; events = "stop-logging.json"; expect = $true; note = "stop logging real" },
  @{ rule = "aws_cloudtrail_stopped_or_deleted.yml"; events = "delete-trail.json"; expect = $true; note = "delete trail synthetic" },
  @{ rule = "aws_cloudtrail_stopped_or_deleted.yml"; events = "start-logging.json"; expect = $false; note = "start logging negative" },
  @{ rule = "aws_cloudtrail_stopped_or_deleted.yml"; events = "stop-logging-failed.json"; expect = $false; note = "failed stop logging negative" },
  @{ rule = "aws_cloudtrail_updated.yml"; events = "update-trail-real.json"; expect = $true; note = "update trail real" },
  @{ rule = "aws_cloudtrail_updated.yml"; events = "update-trail.json"; expect = $true; note = "update trail synthetic" },
  @{ rule = "aws_cloudtrail_updated.yml"; events = "stop-logging.json"; expect = $false; note = "stop logging negative" },
  @{ rule = "aws_cloudtrail_updated.yml"; events = "update-trail-failed.json"; expect = $false; note = "failed update trail negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public.json"; expect = $true; note = "public policy real" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public-aws.json"; expect = $true; note = "public AWS principal synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy.json"; expect = $false; note = "trail policy negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public-failed.json"; expect = $false; note = "failed public policy negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-public.json"; expect = $true; note = "public ACL synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-public-rw.json"; expect = $true; note = "public-read-write ACL synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-private.json"; expect = $false; note = "private ACL negative" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-real.json"; expect = $true; note = "no MFA real" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-no-mfa.json"; expect = $true; note = "no MFA synthetic" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-mfa.json"; expect = $false; note = "MFA negative" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-failed.json"; expect = $false; note = "failed login negative" }
)

$pass = 0
foreach ($c in $cases) {
  $rule = Join-Path $ruleRoot $c.rule
  $ev = Join-Path $fixtureRoot $c.events
  $out = & $Sigma match $rule --events $ev --product aws --service cloudtrail 2>&1
  $text = $out -join " "
  $m = [regex]::Match($text, '(\d+) match(?:es)? of (\d+) rule')
  $count = if ($m.Success) { [int]$m.Groups[1].Value } else { 0 }
  $ok = (($count -ge 1) -eq $c.expect)
  if ($ok) { $pass++ } else { $fail++ }
  "{0} {1} vs {2}: matches={3} expected={4} ({5})" -f ($(if($ok){"PASS"}else{"FAIL"})), $c.rule, $c.events, $count, $c.expect, $c.note
}

Write-Output "== summary =="
Write-Output "cases=$($cases.Count) pass=$pass failures=$fail"
exit $fail
