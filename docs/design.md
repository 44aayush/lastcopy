# lastcopy: design

Date: 2026-12-28. Status: accepted (the owner delegated all decisions).

## The question

If one credential in your AWS estate were stolen, could whoever holds it erase a data store **and every backup of it**?

Ransomware crews delete backups before they announce themselves. Small clinics, schools, charities and local councils are often the ones that cannot recover. Most scanners check settings one at a time ("is versioning on?"). lastcopy joins IAM permissions, role chains, encryption keys, resource policies and immutability locks, and reports who can destroy what. It then proposes fixes and re-runs the analysis with each fix applied, so every suggestion shows its effect.

## Goals

- Give one verdict per data store, with the evidence chain that led to it.
- Never report "survives" when the tool is unsure. Uncertainty is shown as uncertainty.
- Analysis is offline and uses only the Python standard library. Only collection needs boto3 and credentials.
- Collection is read-only and never reads object, table or database contents.

## Non-goals (v1)

Aurora clusters, EFS, FSx, Redshift; other clouds; applying fixes; data-plane database access (SQL DROP); anonymous/public access; session policies; the account root user.

## Approaches considered

1. **Checklist scanner** (one rule per setting). Easy, but Prowler and others do it well and it cannot answer the question above.
2. **Live penetration simulation** using the IAM policy simulator API. Accurate for single actions, but needs credentials for every run, is slow, and cannot test hypothetical fixes.
3. **Offline graph analysis over a snapshot** (chosen). Deterministic, testable, safe to run anywhere, and a fix can be simulated by editing the snapshot. The cost is maintaining our own policy evaluator, which must be conservative.

## Modules

| File | Responsibility |
| --- | --- |
| `src/lastcopy/model.py` | Dataclasses, snapshot parsing, validation, merging |
| `src/lastcopy/iam.py` | Policy evaluation, three-valued |
| `src/lastcopy/reach.py` | Which principals one stolen credential can become |
| `src/lastcopy/engine.py` | Copies, destruction routes, verdicts |
| `src/lastcopy/remedy.py` | Candidate fixes, each verified by re-analysis |
| `src/lastcopy/report.py` | Text, JSON and HTML output |
| `src/lastcopy/collect.py` | Read-only boto3 collector |
| `src/lastcopy/cli.py` | Command line |

## Snapshot format (schema_version 1)

```
{ "schema_version": 1, "collected_at": ISO-8601 UTC, "warnings": [str],
  "accounts": [ {
    "account_id": "111111111111", "name": str,
    "org_member": true | false | null,      // true = a member account that SCPs apply to
    "scps": null | [[policy, ...], ...],    // outer list = levels (root, OU, account); null = not collected
    "principals": [ { "arn", "type": "user"|"role", "name",
        "policies": [ {"name", "arn": str|null, "document": policy} ],   // inline, attached and group policies
        "boundary": policy|null, "trust": policy|null,
        "access_keys": int, "console_password": bool, "mfa": bool|null } ],
    "keys": [ { "arn", "manager": "CUSTOMER"|"AWS", "origin": "AWS_KMS"|"EXTERNAL"|..., "policy": policy|null } ],
    "vaults": [ { "arn", "name", "locked": bool, "lock_date": ISO|null, "min_retention_days": int|null, "policy": policy|null,
        "recovery_points": [ {"arn", "resource_arn", "created_at": ISO, "delete_at": ISO|null, "kms_key_arn": str|null} ] } ],
    "stores": [ STORE, ... ] } ] }

STORE is one of (all have "type", "arn", "name", "kms_key_arn": str|null):
  s3:       "versioning": "Enabled"|"Suspended"|"Off", "mfa_delete": bool,
            "object_lock": null | {"mode": "COMPLIANCE"|"GOVERNANCE", "days": int},
            "policy": policy|null, "replicates_to": [bucket arn]
  rds:      "deletion_protection": bool, "automated_backup_days": int, "automated_backup_arn": str|null,
            "snapshots": [ {"arn", "created_at", "kms_key_arn"} ]
  dynamodb: "deletion_protection": bool, "pitr": bool, "policy": policy|null,
            "backups": [ {"arn", "created_at"} ]
  ebs:      "snapshots": [ {"arn", "created_at", "kms_key_arn",
                            "lock": null | {"mode": "compliance"|"governance", "expires_at": ISO|null}} ]
```

Missing optional fields take the *least safe* default (no lock, no protection, no versioning). Malformed input raises `SnapshotError` with a path such as `accounts[0].stores[2].arn`. "Now" is always `collected_at`, so results are reproducible.

## Policy evaluation

`Access` is an ordered enum: `NO < MAYBE < YES`. MAYBE means "allowed only if a condition we cannot evaluate holds".

Statement matching:
- `Action`/`NotAction` match case-insensitively with `*` and `?`. `Resource`/`NotResource` match case-sensitively with `*` and `?`. No other character is special (`[` is literal).
- `${aws:username}` in a resource is replaced for users. A resource with any other policy variable matches as if the variable were `*`: an Allow through it is MAYBE, and a Deny through it is not relied on.
- An Allow with a `Condition` yields MAYBE. A Deny with a `Condition` is not relied on: it lowers YES to MAYBE and never gives NO. An unconditional matching Deny gives NO.
- Fields may be a string or a list; `Statement` may be an object or a list.
- When the target is itself a pattern (`bucket/*`, "all objects"), a statement may cover only part of it, for example `bucket/2024/*`. An Allow that overlaps the target without covering it is MAYBE (part of the data is exposed). A Deny is only relied on if it covers the whole target; a Deny with `NotResource` overlapping the target is not relied on.
- For "any resource will do" checks (`ec2:RunInstances`, `lambda:CreateFunction`, `lambda:InvokeFunction`, whose resource the attacker chooses), an overlapping Allow is as good as a covering one, and a partial Deny does not help.

Combining, for a principal acting on a resource in the same account:
1. Any unconditional explicit deny in identity policies, boundary, SCPs or the resource policy gives NO.
2. SCPs, if collected: every level must allow. `null` SCPs are treated as absent (this can only over-report).
3. A resource policy that allows the principal *by its own ARN or by `*`* grants access on its own, regardless of what the boundary implicitly denies.
4. Otherwise the identity policies must allow, and the boundary, if present, must allow.
5. A resource policy naming the account root (or bare account id) delegates to IAM: it grants nothing on its own.
6. KMS keys and role trust policies: identity policies only count if the key policy (or trust policy) delegates to the account root for that action. So the result is max(direct grant, min(identity side, delegation)), and a conditional delegation gives MAYBE. An unreadable key policy (`null`) is assumed to delegate; a missing trust policy allows nothing.
7. A Deny that names the account root in a resource policy applies to every principal of that account.

Across accounts: the identity side (identity, boundary, SCPs of the principal's account) **and** the resource policy must both allow. Naming the principal's account root counts as the resource side allowing it. Resources without resource policies are unreachable across accounts. SCPs of the resource's account do not apply to foreign principals.

**Editing the guard.** A principal who can rewrite a resource policy can remove its denials and grant itself access. For every resource with a policy, if the principal has `Put*Policy` access at level X, its access to any action on the resource is at least min(X, the result with the resource policy replaced by "allow this principal everything"). With only `Delete*Policy`, the replacement is "no policy". Actions: S3 `s3:PutBucketPolicy`/`s3:DeleteBucketPolicy`; KMS `kms:PutKeyPolicy`; vault `backup:PutBackupVaultAccessPolicy`/`backup:DeleteBackupVaultAccessPolicy`; DynamoDB `dynamodb:PutResourcePolicy`/`dynamodb:DeleteResourcePolicy`.

## Reach: what one credential can become

Every user and role in the snapshot is a starting credential, except service-linked roles (`:role/aws-service-role/`), which are ignored everywhere. From a start, reach is the widest path (maximise the weakest link) over nodes `(principal, elevated?)`:

- **Assume role**: `sts:AssumeRole` on B, with B's trust policy as the resource policy, using the same-account and cross-account rules above.
- **Take over a user** (same account): `iam:CreateAccessKey`, `iam:CreateLoginProfile` or `iam:UpdateLoginProfile` on user B.
- **Rewrite trust** (same account): `iam:UpdateAssumeRolePolicy` on role B.
- **Pass role** (same account): `iam:PassRole` on B, plus either `ec2:RunInstances` where B trusts `ec2.amazonaws.com`, or `lambda:CreateFunction` and `lambda:InvokeFunction` where B trusts `lambda.amazonaws.com`.
- **Self-elevation**: a reached principal X that can `iam:PutUserPolicy`/`iam:AttachUserPolicy` (users) or `iam:PutRolePolicy`/`iam:AttachRolePolicy` (roles) on a reached principal Y, or `iam:CreatePolicyVersion` on a customer-managed policy attached to Y (never on `arn:aws:iam::aws:policy/`), makes Y *elevated*: Y gains allow-everything on the identity side. Y's boundary, SCPs and explicit denies still apply.

Each reached node keeps its path as human-readable steps for the evidence.

## Destruction routes

Two speeds: **fast** (can complete within 48 hours, including one-day lifecycle expiry) and **slow** (forced to wait: KMS deletion's 7 to 30 day window, or a lock shorter than `min_lock_days`, default 14). For every copy and credential we compute `fast` and `eventual` access; `eventual >= fast` always. "A or B" is max, "A and B" is min. Each action may use any principal the credential reaches.

**Live data**
- s3: any of `s3:DeleteObject`, `s3:PutObject`, `s3:DeleteObjectVersion` (on `bucket/*`), `s3:PutLifecycleConfiguration` (on the bucket).
- rds: `rds:DeleteDBInstance`, and `rds:ModifyDBInstance` if deletion protection is on.
- dynamodb: `dynamodb:DeleteTable` (and `dynamodb:UpdateTable` if protected), or any of `dynamodb:DeleteItem`, `dynamodb:PutItem`, `dynamodb:UpdateItem`, `dynamodb:BatchWriteItem`.
- ebs: `ec2:DeleteVolume`.

**Copies**
- *S3 versions* (only if versioning is Enabled): `s3:DeleteObjectVersion` or `s3:PutLifecycleConfiguration`. With MFA delete, lifecycle is unavailable and `s3:DeleteObjectVersion` is capped at MAYBE. With Object Lock COMPLIANCE nobody can delete; if `days < min_lock_days` the route is slow. With GOVERNANCE, `s3:DeleteObjectVersion` **and** `s3:BypassGovernanceRetention` (both on `bucket/*`) are needed, or the slow route if `days < min_lock_days`; lifecycle does not remove locked versions.
- *S3 replica*: the S3-versions rule applied to the destination bucket and its key. A destination outside the snapshot is an *unverified* copy: reported, but never counted as surviving.
- *RDS automated backups* (`automated_backup_days > 0`): `rds:ModifyDBInstance` (retention 0), or the live delete route, or `rds:DeleteDBInstanceAutomatedBackup`. *Snapshots*: `rds:DeleteDBSnapshot` on the snapshot.
- *DynamoDB PITR*: `dynamodb:UpdateContinuousBackups`. (Deleting the table does not help an attacker: AWS keeps a 35-day system backup.) *Backups*: `dynamodb:DeleteBackup` on the backup.
- *EBS snapshots*: `ec2:DeleteSnapshot`; governance lock also needs `ec2:UnlockSnapshot`; compliance lock blocks everyone, or is slow if it expires within `min_lock_days`. No expiry date on a lock means treat it as expiring now.
- *AWS Backup recovery points* (matched by `resource_arn`, in any account): `backup:DeleteRecoveryPoint` or `backup:UpdateRecoveryPointLifecycle` on the recovery point, guarded by the vault policy. Locked with no `lock_date`, or one still in the future: also needs `backup:DeleteBackupVaultLockConfiguration` on the vault. Locked with `lock_date` in the past: nobody; slow if total retention (`delete_at - created_at`) is under `min_lock_days`.

**Encryption keys** (live data and every copy). Losing the key loses the data, *even if it is locked*. If the KMS key is customer-managed: `kms:ScheduleKeyDeletion` is a slow route; for `origin: EXTERNAL`, `kms:DeleteImportedKeyMaterial` is a fast one. AWS-managed keys cannot be deleted. A key ARN missing from the snapshot gives a slow MAYBE. Disabling a key is reversible and is not counted.

DynamoDB backups inherit the table's key. RDS automated backups use the instance's key.

## Verdicts

For a credential and store: `fast` = min over live data and all verified copies; `eventual` likewise. The store takes the worst credential:

| Verdict | Condition | Meaning |
| --- | --- | --- |
| `erasable` | some credential has fast = YES | one stolen credential ends it |
| `conditional` | else, some fast = MAYBE | same, if conditions we cannot evaluate hold |
| `delayed` | else, some eventual >= MAYBE | possible, but there is a window of days to notice |
| `survives` | none | no single credential can destroy every copy |

A surviving store has a basis: `immutable` (some copy that no credential can destroy even eventually) or `permissions` (only the split of permissions protects it). A store with no verified copies is flagged `no_backup`. An account with data stores but no principals gets a snapshot warning, because its verdicts mean nothing. A surviving copy whose newest recovery date is over 35 days old adds a note.

## Fixes

Candidates: compliance-lock an existing vault that holds recovery points; versioning plus Object Lock COMPLIANCE 30 days on an S3 bucket; add a daily backup into a new compliance-locked vault (for rds and ebs the recovery point keeps the source key; for s3 and dynamodb it uses an AWS-managed key); an SCP denying `kms:ScheduleKeyDeletion` and `kms:DeleteImportedKeyMaterial` (only for `org_member: true`). Choose greedily by total severity removed (erasable 3, conditional 2, delayed 1, survives 0), re-analysing after each choice, until nothing improves. Every fix carries commands to review and a caution, because compliance locks cannot be undone. Where a key risk remains and SCPs are not available, advise an alert on `ScheduleKeyDeletion`.

## Known limits

- An SCP does not bind the management account, and nothing but immutability binds the account root user.
- Object Lock default retention covers only objects written after it was set. Existing objects need S3 Batch Operations.
- We assume that setting RDS backup retention to 0 deletes existing automated backups.
- A snapshot describes one moment.
