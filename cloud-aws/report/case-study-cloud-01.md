# Case study: a CloudTrail detection lab that survives real data

## Context

I built a small AWS sandbox to practise detection engineering on real
CloudTrail management events, not just hand-written fixtures. The lab covered
identity, logging and S3 behaviours, and ended with six Sigma rules, 29 test
cases and a separate Elastic index for replaying events that the original
ingest could not map.

## What I built

- Six Sigma rules: ConsoleLogin without MFA, IAM access key created,
  AdministratorAccess attached, CloudTrail StopLogging/DeleteTrail, UpdateTrail,
  and a public S3 bucket policy or ACL.
- 29 positive/negative tests; 29/29 pass.
- Five rules validated with real events: admin policy, access key, StopLogging,
  UpdateTrail, ConsoleLogin.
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
`public-read-write` / `authenticated-read`, added a `Principal.AWS` branch
(including arrays), and filtered failed API calls with
`errorCode|exists: true`. A `Deny` statement with a wildcard principal (for
example TLS enforcement) now has an explicit negative test, together with the
CloudTrail service-principal policy.

## Problem 2: a polymorphic field that disappeared on ingest

The original Elastic index dropped `requestParameters.bucketPolicy` because the
field appeared as both an object and a string. The event was still searchable by
`eventID`, but the rule query could not use the policy body.

I created `cloudtrail-aws-2026.12-v2` with `bucketPolicy` mapped as `flattened`,
reindexed the 85 documents, and replayed the real public-policy fixture. I then
ran the exact `sigma convert -t lucene --without-pipeline` query: it returned 1
match; the query combining public principal with the CloudTrail service
principal returned 0.

This is the part I would highlight in an interview: a rule that converts is not
a rule that works. The mapping and the negative test are part of the detection.

## Problem 3: ConsoleLogin was in the wrong region

The no-MFA rule was initially pending because `ConsoleLogin` was not in
`us-east-1`.
After a real console login with a temporary IAM user, the event appeared in
`ap-southeast-2`, the trail home region. I captured the redacted event, indexed
it into v2, and confirmed the query returned 1 match. The temporary user was
deleted afterwards.

## Result

- 6 rules, 29/29 tests, 0 test failures.
- 5 real-event rules, 1 real-event replay.
- S3 public query: 1 match; CloudTrail service-principal negative: 0.
- ConsoleLogin no-MFA query: 1 match.
- Evidence: redacted NDJSON, SHA256 manifest, Kibana screenshots for the v2
  public match, the negative query and the ConsoleLogin match.

## What I would do next

- Add data events (S3 object-level, Lambda) only if the cost is justified.
- Move the v2 mapping into a reusable ingest pipeline instead of a one-off index.
- Add a small ATT&CK coverage view and a rule-retirement policy.
- Parse ACL XML `AccessControlPolicy` grant URIs and
  `PutBucketPublicAccessBlock` events in the S3 rule.
