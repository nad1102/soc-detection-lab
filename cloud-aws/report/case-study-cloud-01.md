# Case study: a CloudTrail detection lab that survives real data

> **2026-12-18 update:** The initial 2026-12-08 phase described below (8 rules, 51 tests) was later expanded to **10 CloudTrail Sigma rules and 76/76 Sigma + ELK temp-index tests**, with all 10 rules validated against real AWS events/fixtures (including `aws_root_account_activity.yml`, `aws_cloudtrail_trail_weakened.yml`, real `PutUserPolicy`, real `PutEventSelectors` camelCase, and real `PutBucketPublicAccessBlock` / `DeleteBucketPublicAccessBlock`). See `../README.md` and `../coverage.md` for the current matrix.

## Context

I built a small AWS sandbox to practise detection engineering on real
CloudTrail management events, not just hand-written fixtures. The lab covered
identity, logging and S3 behaviours, and ended with eight Sigma rules, 51 test
cases and a separate Elastic index for replaying events that the original
ingest could not map.

## What I built

- Eight Sigma rules: ConsoleLogin without MFA, IAM access key created,
  AdministratorAccess attached, CloudTrail StopLogging/DeleteTrail, UpdateTrail,
  a public S3 bucket policy or ACL, inline/custom IAM admin policy, and weakened
  CloudTrail event selectors.
- 51 positive/negative tests; 51/51 pass.
- Five rules validated with real events: admin policy, access key, StopLogging,
  UpdateTrail, ConsoleLogin.
- Two rules validated with synthetic fixtures: IAM inline admin policy and
  CloudTrail event selectors.
- One rule validated with a real-event fixture and an exact ELK converted query:
  public S3 policy.
- Snapshot index: 85 unique CloudTrail documents. Fixed main index: 87 documents
  (85 reindexed + S3 replay + ConsoleLogin replay); validation index v2: 87
  documents. Aliases `cloudtrail-aws-main` and `cloudtrail-aws-current`; index
  template `cloudtrail-aws`.

## Problem 1: a Sigma wildcard that matched everything

The first S3 rule used:

```yaml
requestParameters.bucketPolicy.Statement.Principal: '*'
```

In Sigma, `*` is a wildcard, so the rule matched any principal -- including the
CloudTrail service principal used by the trail bucket itself. The local positive
fixture passed, which made the rule look correct.

I reproduced the false positive with `sigma match` against the trail-bucket
policy, then changed the rule to a literal escaped wildcard and required an
`Allow` effect:

```yaml
requestParameters.bucketPolicy.Statement.Effect: Allow
requestParameters.bucketPolicy.Statement.Principal: '\*'
```

I also split `PutBucketAcl` into its own selection with `public-read` /
`public-read-write` / `authenticated-read`, added an ACL XML grant-URI branch
(`AllUsers` / `AuthenticatedUsers`, object and array), a `Principal.AWS` branch
(including arrays), `DeleteBucketPublicAccessBlock`, a disabled
`PutBucketPublicAccessBlock` (`PublicAccessBlockConfiguration` PascalCase), and a raw JSON-string policy branch. Failed API
calls are filtered with `errorCode|exists: true`; `Deny` statements and failed
calls have explicit negative tests, together with the CloudTrail
service-principal policy.

## Problem 2: a polymorphic field that disappeared on ingest

The original Elastic index dropped `requestParameters.bucketPolicy` because the
field appeared as both an object and a string. The event was still searchable by
`eventID`, but the rule query could not use the policy body.

I created `cloudtrail-aws-2026.12-v2` with `bucketPolicy` mapped as `flattened`,
reindexed the 85 documents, and replayed the real public-policy fixture. I then
ran the exact `sigma convert -t lucene --without-pipeline` query: it returned 1
match; the query combining public principal with the CloudTrail service
principal returned 0. A later full fixture set (20 S3 cases: 11 positive,
9 negative, including a private raw-string Allow policy with no literal `*`
and a private raw-string policy with `"Action":"*"`) returns 11 positives and
0 negative matches with the expanded query.
`05-ingest-elk.ps1` also
normalizes a raw-string `bucketPolicy` to an object before indexing, because
`flattened` rejects a string value.

This is the part I would highlight in an interview: a rule that converts is not
a rule that works. The mapping and the negative test are part of the detection.

The raw-string branch uses a Principal-adjacent regex, so a private policy with
`"Action":"*"` or `"Resource":"*"` no longer creates a false positive. It is
covered by `put-bucket-policy-private-allow-action-star-string.json` and was
verified in both Sigma and Elasticsearch 8.17 `flattened`.

**Known limitation:** Elasticsearch `flattened` does not preserve nested boundaries
between elements of the `Statement` array. A policy that mixes a private `Allow`
statement with a `Deny` statement carrying `Principal: "*"` can therefore
cross-match in `sigma match` on the parsed object **and** in the `flattened`
query — not only in the raw-string branch. Triage such mixed policies before
suppressing. Account-level `PutPublicAccessBlock` /
`DeletePublicAccessBlock` (`s3control.amazonaws.com`) and object-level
`PutObjectAcl` are out of scope for this rule. `PutInsightSelectors` with an
empty `insightSelectors` array is also out of scope. Terraform is validated only
(`fmt -check`, `init -backend=false`, `validate`); no `apply` was run. Splunk SPL
is conversion-only because Docker was not running.

## Problem 3: ConsoleLogin appeared in the trail home region

The no-MFA rule was initially pending because I looked for `ConsoleLogin` in
`us-east-1`. The rule itself is region-agnostic; the event appeared in
`ap-southeast-2`, the trail home region. I captured the redacted event, indexed
it into v2, and confirmed the query returned 1 match. The temporary user was
deleted afterwards. The synthetic `console-login-no-mfa.json` fixture uses
`us-east-1`, so both regions are covered.

## Result

- 8 rules, 51/51 tests, 0 test failures.
- 5 real-event rules, 1 real-event replay.
- S3 public query: 1 real match; full S3 fixture set 11 positives / 9 negatives
  (0 negative matches), including a private raw-string Allow policy.
- ConsoleLogin no-MFA query: 1 match.
- Evidence: redacted NDJSON, SHA256 manifest, Kibana screenshots for the v2
  public match, the negative query and the ConsoleLogin match.

## What I would do next

- Add data events (S3 object-level, Lambda) only if the cost is justified.
- Move the v2 mapping into a reusable ingest pipeline instead of a one-off index.
- Add a small ATT&CK coverage view and a rule-retirement policy.
- Add a triage note for mixed Allow + Deny policies across both the parsed object
  and `flattened`; add account-level PublicAccessBlock and `PutObjectAcl` rules.
