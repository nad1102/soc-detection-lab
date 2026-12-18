param(
  [string]$Root = (Split-Path -Parent $PSScriptRoot),
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not $Sigma) { $Sigma = "sigma" }

$ErrorActionPreference = "Continue"
$fail = 0

Write-Output "== sigma check =="
$ruleRoot = Join-Path (Join-Path (Join-Path $Root "detections") "sigma") "cloud"
$fixtureRoot = Join-Path (Join-Path $Root "tests") "fixtures"
# The only intentional validator exclusion is the escaped wildcard: '\*' is a
# literal principal, not a Sigma wildcard. ATT&CK tags must be valid.
$checkOut = & $Sigma check --fail-on-error --fail-on-issues -x escaped_wildcard $ruleRoot 2>&1
$checkCode = $LASTEXITCODE
$checkOut | ForEach-Object { "$_" }
$checkText = ($checkOut | ForEach-Object { "$_" }) -join "`n"
$checkSummary = [regex]::Match($checkText, 'Found (\d+) errors, (\d+) condition errors and (\d+) issues')
if ($checkCode -ne 0 -or -not $checkSummary.Success -or
    [int]$checkSummary.Groups[1].Value -ne 0 -or
    [int]$checkSummary.Groups[2].Value -ne 0 -or
    [int]$checkSummary.Groups[3].Value -ne 0) {
  Write-Output "FAIL sigma check (exit=$checkCode)"
  $fail++
}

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
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public-aws-array.json"; expect = $true; note = "public AWS principal array synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy.json"; expect = $false; note = "trail policy negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public-failed.json"; expect = $false; note = "failed public policy negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-deny-wildcard.json"; expect = $false; note = "Deny + wildcard negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-public.json"; expect = $true; note = "public ACL synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-public-rw.json"; expect = $true; note = "public-read-write ACL synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-authenticated-read.json"; expect = $true; note = "authenticated-read ACL synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-private.json"; expect = $false; note = "private ACL negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-xml-allusers.json"; expect = $true; note = "ACL XML AllUsers synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-acl-xml-authusers.json"; expect = $true; note = "ACL XML AuthenticatedUsers array synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "delete-public-access-block.json"; expect = $true; note = "DeleteBucketPublicAccessBlock synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "delete-bucket-public-access-block-real.json"; expect = $true; note = "DeleteBucketPublicAccessBlock real" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-public-access-block-disabled.json"; expect = $true; note = "public access block disabled synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-public-access-block-disabled-real.json"; expect = $true; note = "public access block disabled real" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-public-access-block-enabled.json"; expect = $false; note = "public access block enabled negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-public-access-block-error.json"; expect = $false; note = "failed public access block negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-public-string.json"; expect = $true; note = "raw JSON string public policy synthetic" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-deny-string.json"; expect = $false; note = "raw JSON string Deny negative" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-private-allow-string.json"; expect = $false; note = "private Allow raw string negative (no literal *)" },
  @{ rule = "aws_s3_bucket_policy_public.yml"; events = "put-bucket-policy-private-allow-action-star-string.json"; expect = $false; note = "private Allow raw string with Action=* negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-inline-admin.json"; expect = $true; note = "inline admin PutUserPolicy synthetic" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-role-policy-inline-iam-admin.json"; expect = $true; note = "inline iam:* PutRolePolicy synthetic" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "create-policy-version-admin.json"; expect = $true; note = "CreatePolicyVersion admin synthetic" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-read-only.json"; expect = $false; note = "read-only policy negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-deny-admin.json"; expect = $false; note = "Deny admin negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-failed.json"; expect = $false; note = "failed inline policy negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-inline-admin-reordered.json"; expect = $true; note = "Action/Resource before Effect + Resource array positive" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-deny-admin-reordered.json"; expect = $false; note = "reordered Deny + Resource array negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "create-policy-admin.json"; expect = $true; note = "CreatePolicy admin synthetic" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "create-policy-read-only.json"; expect = $false; note = "CreatePolicy read-only negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-notaction.json"; expect = $true; note = "NotAction admin synthetic" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-no-management.json"; expect = $true; note = "management events disabled synthetic" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-read-only.json"; expect = $true; note = "read-only selector synthetic" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-full.json"; expect = $false; note = "full management selector negative" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-failed.json"; expect = $false; note = "failed selector change negative" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-basic-exclude-kms.json"; expect = $true; note = "basic ExcludeManagementEventSources kms synthetic" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-advanced-readonly.json"; expect = $true; note = "advancedEventSelectors readOnly=true synthetic" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-advanced-exclude-kms.json"; expect = $true; note = "advancedEventSelectors eventSource notEquals synthetic" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-advanced-full.json"; expect = $false; note = "advancedEventSelectors all Management negative" },
  @{ rule = "aws_cloudtrail_trail_weakened.yml"; events = "update-trail-real.json"; expect = $true; note = "UpdateTrail weakened real (isMultiRegionTrail=false)" },
  @{ rule = "aws_cloudtrail_trail_weakened.yml"; events = "update-trail.json"; expect = $true; note = "UpdateTrail weakened synthetic" },
  @{ rule = "aws_cloudtrail_trail_weakened.yml"; events = "update-trail-failed.json"; expect = $false; note = "failed UpdateTrail negative" },
  @{ rule = "aws_cloudtrail_trail_weakened.yml"; events = "update-trail-sns-only.json"; expect = $false; note = "UpdateTrail snsTopicName-only negative" },
  @{ rule = "aws_root_account_activity.yml"; events = "attach-user-policy.json"; expect = $true; note = "root activity real" },
  @{ rule = "aws_root_account_activity.yml"; events = "root-console-login-real.json"; expect = $true; note = "root ConsoleLogin real (us-west-2)" },
  @{ rule = "aws_root_account_activity.yml"; events = "root-console-login.json"; expect = $true; note = "root ConsoleLogin synthetic" },
  @{ rule = "aws_root_account_activity.yml"; events = "root-create-access-key.json"; expect = $true; note = "root CreateAccessKey synthetic" },
  @{ rule = "aws_root_account_activity.yml"; events = "root-aws-service-event.json"; expect = $false; note = "root AwsServiceEvent negative" },
  @{ rule = "aws_root_account_activity.yml"; events = "root-invoked-by-service.json"; expect = $false; note = "root invokedBy service negative" },
  @{ rule = "aws_root_account_activity.yml"; events = "attach-group-policy.json"; expect = $false; note = "IAMUser AttachGroupPolicy negative" },
  @{ rule = "aws_root_account_activity.yml"; events = "put-user-policy-read-only.json"; expect = $false; note = "IAMUser PutUserPolicy negative" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-real.json"; expect = $true; note = "no MFA real" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "root-console-login-real.json"; expect = $false; note = "root ConsoleLogin MFA=Yes real negative" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-no-mfa.json"; expect = $true; note = "no MFA synthetic" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-mfa.json"; expect = $false; note = "MFA negative" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-failed.json"; expect = $false; note = "failed login negative" },
  @{ rule = "aws_console_login_no_mfa.yml"; events = "console-login-sso-assumedrole.json"; expect = $false; note = "federated AssumedRole SSO negative" },
  @{ rule = "aws_iam_inline_admin_policy.yml"; events = "put-user-policy-inline-admin-real.json"; expect = $true; note = "PutUserPolicy inline admin real" },
  @{ rule = "aws_cloudtrail_event_selectors_modified.yml"; events = "put-event-selectors-readonly-real.json"; expect = $true; note = "PutEventSelectors ReadOnly real" }
)

$pass = 0
foreach ($c in $cases) {
  $rule = Join-Path $ruleRoot $c.rule
  $ev = Join-Path $fixtureRoot $c.events
  $out = & $Sigma match $rule --events $ev --product aws --service cloudtrail 2>&1
  $code = $LASTEXITCODE
  $text = $out -join " "
  $m = [regex]::Match($text, '(\d+) match(?:es)? of (\d+) rule')
  $count = if ($m.Success) { [int]$m.Groups[1].Value } else { -1 }
  $valid = ($code -eq 0 -and $m.Success)
  $ok = ($valid -and (($count -ge 1) -eq $c.expect))
  if ($ok) { $pass++ } else { $fail++ }
  $detail = if (-not $valid) { "sigma match invalid (exit=$code, parsed=$($m.Success))" } else { "matches=$count expected=$($c.expect)" }
  "{0} {1} vs {2}: {3} ({4})" -f ($(if($ok){"PASS"}else{"FAIL"})), $c.rule, $c.events, $detail, $c.note
}

Write-Output "== summary =="
Write-Output "cases=$($cases.Count) pass=$pass failures=$fail"
exit $fail
