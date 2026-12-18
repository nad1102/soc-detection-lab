param(
  [string]$Elastic = $(if ($env:ELK_URL) { $env:ELK_URL } else { "http://localhost:9200" }),
  [string]$User = $env:ELK_USER,
  [string]$Password = $env:ELK_PASSWORD,
  [string]$CredFile,
  [string]$Root = (Split-Path -Parent $PSScriptRoot),
  [string]$Sigma = $env:SIGMA_CLI
)

if (-not $Sigma) { $Sigma = "sigma" }
$ErrorActionPreference = "Stop"

if ((-not $User -or -not $Password) -and $CredFile) {
  if (Test-Path $CredFile) {
    $inElk = $false
    foreach ($line in Get-Content $CredFile) {
      $t = $line.Trim()
      if ($t -match '^\[(.+)\]$') { $inElk = ($matches[1] -match 'ELK - Elasticsearch'); continue }
      if ($inElk -and $t -match '^user\s*[:=]\s*(.+)$') { $User = $matches[1].Trim() }
      if ($inElk -and $t -match '^password\s*[:=]\s*(.+)$') { $Password = $matches[1].Trim() }
    }
  }
}
if (-not $User -or -not $Password) {
  throw "Set ELK_USER/ELK_PASSWORD (or pass -CredFile) and ELK_URL if the lab is not localhost."
}

$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${User}:${Password}"))
$headers = @{ Authorization = "Basic $auth" }
$ruleRoot = Join-Path (Join-Path $Root "detections") "sigma\cloud"
$fixtureRoot = Join-Path (Join-Path $Root "tests") "fixtures"
$pass = 0
$fail = 0

function Add-Result {
  param([string]$Name, [bool]$Ok, [string]$Detail)
  if ($Ok) { $script:pass++ } else { $script:fail++ }
  "{0} {1}: {2}" -f ($(if ($Ok) { "PASS" } else { "FAIL" })), $Name, $Detail
}

# Load mappings from cloudtrail-aws index template and ensure policyDocument=keyword, bucketPolicy=flattened.
$tplResp = Invoke-RestMethod -Uri "$Elastic/_index_template/cloudtrail-aws" -Headers $headers
$tplMappings = $tplResp.index_templates[0].index_template.template.mappings
$mappingsJson = $tplMappings | ConvertTo-Json -Depth 30
$mappingsObj = $mappingsJson | ConvertFrom-Json
if (-not $mappingsObj.properties) { $mappingsObj | Add-Member -NotePropertyName "properties" -NotePropertyValue ([pscustomobject]@{}) -Force }
if (-not $mappingsObj.properties.requestParameters) {
  $mappingsObj.properties | Add-Member -NotePropertyName "requestParameters" -NotePropertyValue ([pscustomobject]@{ properties = [pscustomobject]@{} }) -Force
}
if (-not $mappingsObj.properties.requestParameters.properties) {
  $mappingsObj.properties.requestParameters | Add-Member -NotePropertyName "properties" -NotePropertyValue ([pscustomobject]@{}) -Force
}
$mappingsObj.properties.requestParameters.properties | Add-Member -NotePropertyName "bucketPolicy" -NotePropertyValue @{ type = "flattened" } -Force
$mappingsObj.properties.requestParameters.properties | Add-Member -NotePropertyName "policyDocument" -NotePropertyValue @{ type = "keyword"; ignore_above = 32766 } -Force
# Mirrors cloud-aws/scripts/05-ingest-elk.ps1: wildcard on ARN requires keyword; dynamic text mapping splits on ':' and '/'
$mappingsObj.properties.requestParameters.properties | Add-Member -NotePropertyName "policyArn" -NotePropertyValue @{ type = "keyword"; ignore_above = 2048 } -Force
$eventSelectorProps = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
$eventSelectorProps["includeManagementEvents"] = @{ type = "boolean" }
$eventSelectorProps["IncludeManagementEvents"] = @{ type = "boolean" }
$eventSelectorProps["readWriteType"] = @{ type = "keyword" }
$eventSelectorProps["ReadWriteType"] = @{ type = "keyword" }
$eventSelectorProps["excludeManagementEventSources"] = @{ type = "keyword" }
$eventSelectorProps["ExcludeManagementEventSources"] = @{ type = "keyword" }
$mappingsObj.properties.requestParameters.properties | Add-Member -NotePropertyName "eventSelectors" -NotePropertyValue @{
  properties = $eventSelectorProps
} -Force
$mappingsObj.properties.requestParameters.properties | Add-Member -NotePropertyName "PublicAccessBlockConfiguration" -NotePropertyValue @{
  properties = @{
    BlockPublicAcls       = @{ type = "boolean" }
    IgnorePublicAcls      = @{ type = "boolean" }
    BlockPublicPolicy     = @{ type = "boolean" }
    RestrictPublicBuckets = @{ type = "boolean" }
  }
} -Force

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

$luceneQueries = @{}
foreach ($ruleName in ($cases | ForEach-Object { $_.rule } | Sort-Object -Unique)) {
  $rulePath = Join-Path $ruleRoot $ruleName
  $prevPref = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $qLines = & $Sigma convert -t lucene --without-pipeline $rulePath 2>$null
  $code = $LASTEXITCODE
  $ErrorActionPreference = $prevPref
  if ($code -ne 0 -or -not $qLines) { throw "sigma convert lucene failed for $ruleName" }
  $luceneQueries[$ruleName] = ($qLines -join " ").Trim()
}

$indexSettingsJson = (@{
  settings = @{ number_of_replicas = 0 }
  mappings = $mappingsObj
} | ConvertTo-Json -Depth 30 -Compress)

try {
  $n = 0
  foreach ($c in $cases) {
    $n++
    $idx = "soclab-cloud-$n"
    try { Invoke-RestMethod -Uri "$Elastic/$idx" -Method Delete -Headers $headers | Out-Null } catch {}
    Invoke-RestMethod -Uri "$Elastic/$idx" -Method Put -Headers $headers `
      -ContentType "application/json" -Body $indexSettingsJson | Out-Null

    $evPath = Join-Path $fixtureRoot $c.events
    $rawLines = @(Get-Content $evPath | Where-Object { $_.Trim() -ne "" })
    $bulk = New-Object System.Text.StringBuilder
    foreach ($line in $rawLines) {
      $normalized = $line
      try {
        $obj = $line | ConvertFrom-Json
        $rp = $obj.PSObject.Properties["requestParameters"]
        if ($rp -and $rp.Value) {
          $bp = $rp.Value.PSObject.Properties["bucketPolicy"]
          if ($bp -and $bp.Value -is [string] -and $bp.Value.Trim().StartsWith("{")) {
            $rp.Value.bucketPolicy = $bp.Value | ConvertFrom-Json
            $normalized = $obj | ConvertTo-Json -Compress -Depth 40
          }
        }
      } catch {}
      [void]$bulk.AppendLine('{"index":{"_index":"' + $idx + '"}}')
      [void]$bulk.AppendLine($normalized)
    }
    $bulkResp = Invoke-RestMethod -Uri "$Elastic/_bulk?refresh=true" -Method Post -Headers $headers `
      -ContentType "application/x-ndjson" -Body $bulk.ToString()
    if ($bulkResp.errors) { throw "bulk ingest failed for $($c.events)" }

    $q = $luceneQueries[$c.rule]
    $searchBody = @{
      query = @{
        query_string = @{
          query = $q
          allow_leading_wildcard = $true
        }
      }
    } | ConvertTo-Json -Depth 6 -Compress
    $countResp = Invoke-RestMethod -Uri "$Elastic/$idx/_count" -Method Post -Headers $headers `
      -ContentType "application/json" -Body $searchBody
    $hits = [int]$countResp.count
    $ok = (($hits -ge 1) -eq $c.expect)
    Add-Result "$($c.rule) vs $($c.events)" $ok "hits=$hits expected=$($c.expect) ($($c.note))"
  }
}
finally {
  try {
    $indices = Invoke-RestMethod -Uri "$Elastic/_cat/indices/soclab-cloud-*?h=index&format=json" -Headers $headers
    foreach ($i in $indices) {
      Invoke-RestMethod -Uri "$Elastic/$($i.index)" -Method Delete -Headers $headers | Out-Null
      Write-Output "deleted $($i.index)"
    }
  } catch {
    Write-Output "no temporary soclab-cloud-* indices to delete"
  }
  try {
    $remaining = Invoke-RestMethod -Uri "$Elastic/_cat/indices/soclab-cloud-*?h=index&format=json" -Headers $headers
    Write-Output "cleanup check: remaining=$(@($remaining).Count)"
  } catch {
    Write-Output "cleanup check: remaining=0"
  }
}

Write-Output "== summary =="
Write-Output "cases=$($pass + $fail) pass=$pass failures=$fail"
exit $fail
