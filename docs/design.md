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
| `src/lastcopy/org.py` | Which accounts can administer others through AWS Organizations |
| `src/lastcopy/reach.py` | Which principals one stolen credential can become |
| `src/lastcopy/engine.py` | Copies, destruction routes, verdicts |
| `src/lastcopy/remedy.py` | Candidate fixes, each verified by re-analysis |
| `src/lastcopy/report.py` | Text, JSON and HTML output |
| `src/lastcopy/collect.py` | Read-only boto3 collector |
| `src/lastcopy/private_file.py`, `windows_file.py` | Output files only the current user can read |
| `src/lastcopy/cli.py` | Command line |

## Snapshot format (schema_version 1)

```
{ "schema_version": 1, "collected_at": ISO-8601 UTC, "warnings": [str],
  "regions": [str],                         // regions that were scanned
  "accounts": [ {
    "account_id": "111111111111", "name": str,
    "org_member": true | false | null,      // true = a member account that SCPs apply to
    "management_account_id": str | null,    // the organisation's management account, if known
    "scps": null | [[policy, ...], ...],    // outer list = levels (root, OU, account); null = not collected
    "delegated_admin_for": [service] | null, // services this account administers for its organisation; null = unknown
    "org_services": null | {                 // only the management account and delegated administrators can read this
        "trusted": [service] | null, "delegated_admins": {account_id: [service]} | null },
    "principals": [ { "arn", "type": "user"|"role", "name",
        "policies": [ {"name", "arn": str|null, "document": policy} ],   // inline, attached and group policies
        "groups": [group arn] | null,        // users only; null = not collected
        "boundary": policy|null, "boundary_arn": str|null, "trust": policy|null,
        "access_keys": int, "console_password": bool, "mfa": bool|null } ],
    "keys": [ { "arn", "manager": "CUSTOMER"|"AWS", "origin": "AWS_KMS"|"EXTERNAL"|..., "policy": policy|null } ],
    "vaults": [ { "arn", "name", "locked": bool, "lock_date": ISO|null, "min_retention_days": int|null, "policy": policy|null,
        "recovery_points": [ {"arn", "resource_arn", "created_at": ISO, "delete_at": ISO|null, "kms_key_arn": str|null} ] } ],
    "stores": [ STORE, ... ] } ] }

STORE is one of (all have "type", "arn", "name", "kms_key_arn": str|null):
  s3:       "region": str|null, "versioning": "Enabled"|"Suspended"|"Off", "mfa_delete": bool,
            "object_lock": null | {"mode": "COMPLIANCE"|"GOVERNANCE", "days": int, "all_locked_until": ISO|null},
            "policy": policy|null, "replicates_to": [ {"arn", "complete": bool} ]
  rds:      "deletion_protection": bool, "automated_backup_days": int, "automated_backup_arn": str|null,
            "snapshots": [ {"arn", "created_at", "kms_key_arn"} ]
  dynamodb: "deletion_protection": bool, "pitr": bool, "pitr_days": int, "policy": policy|null,
            "backups": [ {"arn", "created_at"} ]
  ebs:      "snapshots": [ {"arn", "created_at", "kms_key_arn",
                            "lock": null | {"mode": "compliance"|"governance", "expires_at": ISO|null}} ]
```

Two fields hold facts the collector cannot see and never sets; an operator who has checked them (for example with S3 Inventory) may add them by hand: `object_lock.all_locked_until` (every object version is locked at least until then) and `replicates_to[].complete` (objects older than the replication rule were copied too).

Rejected with `SnapshotError`: duplicate account ids; ARNs outside the commercial partition (`arn:aws:`); a policy whose statements are not objects, or whose Action, Resource or Principal values are not strings or lists of strings; a policy document over 256 KB when serialised; an empty SCP level; an account that has stores, vaults or keys but no principals (its verdicts would mean nothing); dates that cannot be represented in UTC.

Missing optional fields take the *least safe* default (no lock, no protection, no versioning, `complete` false). Malformed input raises `SnapshotError` with a path such as `accounts[0].stores[2].arn`. "Now" is always `collected_at`, so results are reproducible. Merging several files uses the latest `collected_at`; a vault lock that was still pending when its own file was collected, but whose date has passed by the merged time, does not count as final (its `lock_date` is dropped), and files collected more than a day apart produce a warning.

## Policy evaluation

`Access` is an ordered enum: `NO < MAYBE < YES`. MAYBE means "allowed only if a condition we cannot evaluate holds".

Statement matching:
- `Action`/`NotAction` match case-insensitively with `*` and `?`. `Resource`/`NotResource` match case-sensitively with `*` and `?`. No other character is special (`[` is literal).
- `${aws:username}` in a resource is replaced for users. A resource with any other policy variable matches as if the variable were `*`: an Allow through it is MAYBE, and a Deny through it is not relied on.
- Conditions any caller can satisfy at will are ignored: a Deny that applies only when `aws:SecureTransport` is false or `s3:TlsVersion` is too low is no obstacle, and an Allow that requires `aws:SecureTransport` true is unconditional. This only applies when those are the statement's only conditions.
- An Allow with any other `Condition` yields MAYBE. A Deny with a `Condition` is not relied on: it lowers YES to MAYBE and never gives NO. An unconditional matching Deny gives NO.
- Fields may be a string or a list; `Statement` may be an object or a list.
- When the target is itself a pattern (`bucket/*`, "all objects"), a statement may cover only part of it, for example `bucket/2024/*`. An Allow that overlaps the target without covering it is MAYBE (part of the data is exposed). A Deny is only relied on if it covers the whole target; a Deny with `NotResource` overlapping the target is not relied on.
- For "any resource will do" checks (`ec2:RunInstances`, `lambda:CreateFunction`, `lambda:InvokeFunction`, whose resource the attacker chooses), an overlapping Allow is as good as a covering one, and a partial Deny does not help.

A principal in a resource policy given as an assumed-role session (`arn:aws:sts::A:assumed-role/R/session`) counts as role R.

Combining, for a principal acting on a resource in the same account:
1. Any unconditional explicit deny in identity policies, boundary, SCPs or the resource policy gives NO.
2. SCPs, if collected: every level must allow. `null` SCPs are treated as absent (this can only over-report).
3. A resource policy that allows the principal grants access on its own. If it names a user's ARN, a role session or `*`, what the boundary implicitly denies does not matter. If it names a *role's ARN*, the boundary must allow the action too. This also holds for key policies and role trust policies.
4. Otherwise the identity policies must allow, and the boundary, if present, must allow.
5. A resource policy naming the account root (or bare account id) delegates to IAM: it grants nothing on its own.
6. KMS keys and role trust policies: identity policies only count if the key policy (or trust policy) delegates to the account root for that action. So the result is max(direct grant, min(identity side, delegation)), and a conditional delegation gives MAYBE. A key policy given as `null` is unknown: the result is max(identity side, MAYBE). A missing trust policy allows nothing.
7. A Deny that names the account root in a resource policy applies to every principal of that account.

Across accounts: the identity side (identity, boundary, SCPs of the principal's account) **and** the resource policy must both allow. Naming the principal's account root counts as the resource side allowing it. Resources without resource policies are unreachable across accounts. SCPs of the resource's account do not apply to foreign principals. `kms:ScheduleKeyDeletion`, `kms:DeleteImportedKeyMaterial` and `kms:PutKeyPolicy` cannot be used across accounts at all, and neither can any vault action we care about.

Policies that exist but could not be read are stored by the collector as a document that allows everyone everything under an unknown condition, so they evaluate to MAYBE. `null` means "there is no policy" (except for keys, above).

**Editing the guard.** A principal who can rewrite a resource policy can remove its denials and grant access to anyone. If any principal X that the credential reaches has `Put*Policy` access at level L on the resource:
- *S3 actions and DynamoDB item actions*: the credential's access is at least L, whatever else X or its SCPs deny, because X can grant an outside account that the attacker owns, and SCPs do not bind outside principals.
- *KMS keys and vaults* (no outside access for the actions we care about): at least min(L, the best result over every reached principal with the policy replaced by "allow everyone everything"). The attacker can name a role session in the new policy, so no boundary limits this.
With only `Delete*Policy`, the replacement is "no policy". Actions: S3 `s3:PutBucketPolicy`/`s3:DeleteBucketPolicy`; KMS `kms:PutKeyPolicy`; vault `backup:PutBackupVaultAccessPolicy`/`backup:DeleteBackupVaultAccessPolicy`; DynamoDB `dynamodb:PutResourcePolicy`/`dynamodb:DeleteResourcePolicy`. The evidence must name the policy edit as a step.

## Reach: what one credential can become

Every user and role in the snapshot is a starting credential, except service-linked roles (`:role/aws-service-role/`), which are ignored everywhere, and roles whose trust policy names *only* AWS control-plane services that run no customer code (`backup`, `dlm`, `config`, `cloudtrail`, `monitoring.rds`, `vpc-flow-logs`, `s3`, `events`, `scheduler`, `application-autoscaling`, `autoscaling`, `support`, `trustedadvisor`, all `.amazonaws.com`). Nobody holds those credentials, but such roles can still be reached. From a start, reach is the widest path (maximise the weakest link) over principals:

- **Assume role**: `sts:AssumeRole` on B, with B's trust policy as the resource policy.
- **Take over a user** (same account): `iam:CreateAccessKey`, `iam:CreateLoginProfile` or `iam:UpdateLoginProfile` on user B.
- **Rewrite trust** (same account): `iam:UpdateAssumeRolePolicy` on role B.
- **Pass role** (same account): `iam:PassRole` on B, B trusts the service, and all of the service's actions are allowed: `ec2` RunInstances; `lambda` CreateFunction + InvokeFunction; `cloudformation` CreateStack; `ecs-tasks` ecs:RegisterTaskDefinition + ecs:RunTask; `glue` CreateJob + StartJobRun; `codebuild` CreateProject + StartBuild; `sagemaker` CreateNotebookInstance; `states` CreateStateMachine + StartExecution; `ssm` StartAutomationExecution; `scheduler` CreateSchedule; `events` PutRule + PutTargets.
- **Hijack running code** (same account, always MAYBE, because we do not know which role the target uses): `lambda:UpdateFunctionCode` reaches roles trusting `lambda`; `ssm:SendCommand` or `ssm:StartSession` roles trusting `ec2`; `ecs:ExecuteCommand` roles trusting `ecs-tasks`; `cloudformation:UpdateStack`, `glue:UpdateJob` and `codebuild:UpdateProject` roles trusting those services.
- **Change permissions.** Each principal Y (same account) has three independent flags that any reached principal X can set, whether or not Y itself is reached yet; they take effect when Y is reached. Flags combine, and setting one can enable the next.
  - *elevated* (allow-everything on the identity side): `iam:PutUserPolicy`/`iam:AttachUserPolicy` or `iam:PutRolePolicy`/`iam:AttachRolePolicy` on Y; `iam:PutGroupPolicy`/`iam:AttachGroupPolicy` on a group of Y (MAYBE at best if `groups` is null); `iam:AddUserToGroup` together with `iam:PutGroupPolicy`/`iam:AttachGroupPolicy` on any group, for a user Y; `iam:CreatePolicyVersion` on a customer-managed policy attached to Y. `iam:SetDefaultPolicyVersion` on such a policy, and `iam:AddUserToGroup` alone, give MAYBE.
  - *denies removed* (Y's identity-side denies no longer count): `iam:DetachUserPolicy` + `iam:DeleteUserPolicy` or the role equivalents on Y, where `iam:PutUserPolicy`/`iam:PutRolePolicy`/`iam:PutGroupPolicy` also count for inline policies because they can overwrite them (one of the two suffices when every policy with a matching Deny is of that kind; a group's Deny needs `iam:RemoveUserFromGroup` or the group equivalents), or `iam:CreatePolicyVersion` on every managed policy holding the Deny. If the kind is unclear, MAYBE.
  - *boundary removed*: `iam:DeleteUserPermissionsBoundary`/`iam:DeleteRolePermissionsBoundary` or `iam:PutUserPermissionsBoundary`/`iam:PutRolePermissionsBoundary` on Y, or `iam:CreatePolicyVersion` on `boundary_arn` (`iam:SetDefaultPolicyVersion` there gives MAYBE; also MAYBE when `boundary_arn` is null).
- **Become account admin**: a synthetic principal per account ("a new admin in account A") with allow-everything, no boundary and no denies; only SCPs bind it. X gets there by creating it: `iam:CreateUser` + (`iam:AttachUserPolicy` or `iam:PutUserPolicy`) + (`iam:CreateAccessKey` or `iam:CreateLoginProfile`), or `iam:CreateRole` + (`iam:AttachRolePolicy` or `iam:PutRolePolicy`), all as any-resource checks; or by being a principal with all three flags set. Its identifier must not be a possible ARN, so that no real user can collide with it.
- **Take over member accounts**, from the management account (M) or a delegated administrator for the service (D). If we do not know whether an account is M or D, or whether two accounts share an organisation, the route is capped at MAYBE. Accounts known to be in different organisations, or in none, are never linked.
  - *StackSets, service-managed*: `cloudformation:CreateStackSet` + `cloudformation:CreateStackInstances` makes X the synthetic admin of every member account, never of M. The stack runs with full permissions, but the member's SCPs bind the admin it creates. If trusted access is off, X must be in M and also have `cloudformation:ActivateOrganizationsAccess` (MAYBE without `organizations:EnableAWSServiceAccess`); if that setting is unknown, MAYBE. `cloudformation:UpdateStackSet` alone gives MAYBE.
  - *StackSets, self-managed*: `iam:PassRole` on a role trusting `cloudformation`, with the same two actions, or with `cloudformation:UpdateStackSet` for MAYBE. The execution roles in other accounts follow from that role's own `sts:AssumeRole`.
  - *Registering an administrator*: `organizations:RegisterDelegatedAdministrator` in M gives the synthetic admin of every member account at MAYBE. The attacker can register an account they already control, or invite one of their own.
  - *Identity Center assignment*: `sso:CreateAccountAssignment` on the account, a permission set and the instance gives the synthetic admin of that account at MAYBE, because the attacker also needs a directory user to sign in as. D cannot do this for M.
  - *Identity Center users and groups*: `identitystore:CreateGroupMembership`, `sso-directory:AddMemberToGroup` or `sso-directory:UpdatePassword` gives every `AWSReservedSSO_` role at MAYBE, also in M.
  - *Permission sets*: `sso:ProvisionPermissionSet` with an action that changes a permission set's policies or boundary sets the matching flag (elevated, denies removed, boundary removed) on `AWSReservedSSO_` roles. A policy limited to some permission sets gives MAYBE, because the snapshot does not link sets to roles.
- **Lift SCPs**: if the credential reaches a principal in the management account of an organisation with `organizations:DetachPolicy` or `organizations:UpdatePolicy` at level L, its reach is recomputed with the SCPs of that organisation's member accounts ignored, capped at L, and merged in. If the credential reaches `organizations:LeaveOrganization` in a member account, that account's SCPs are ignored at MAYBE. Lifting one account's SCPs can expose the next lift, so repeat until nothing changes. Lifting never reduces reach, so one growing set of lifted accounts is enough: first all lifts at YES, then all at MAYBE.

Where a store's verdict depends on an SCP and the management account is not in the snapshot, add a note saying so. A store that survives by permissions alone also gets a note naming the management account and delegated administrators that are not in the snapshot, or saying that they, or its membership of an organisation, are unknown. Where files disagree about delegated administrators or trusted access, the claim of more power counts.

The collector treats an account as an ordinary member (`delegated_admin_for: []`) when AWS answers `ListDelegatedAdministrators` with "You don't have permissions to access this resource". A missing IAM permission is worded differently ("is not authorized to perform") and leaves the field null. The live check pins this wording.

Each reached node keeps its path as human-readable steps for the evidence. If the snapshot has more than one account, names in evidence include the account id.

## Destruction routes

Two speeds: **fast** (can complete within 48 hours, including one-day lifecycle expiry) and **slow** (forced to wait: KMS deletion's 7 to 30 day window, or protection that ends in more than 48 hours but less than `min_lock_days`, default 14). Protection is always measured by the time *remaining* at `collected_at`, never by total length; one with no known end date counts as ending now. For every copy and credential we compute `fast` and `eventual` access; `eventual >= fast` always. "A or B" is max, "A and B" is min. Each action may use any principal the credential reaches.

**Live data**
- s3: any of `s3:DeleteObject`, `s3:PutObject`, `s3:DeleteObjectVersion` (on `bucket/*`), `s3:PutLifecycleConfiguration` (on the bucket).
- rds: `rds:DeleteDBInstance`, and `rds:ModifyDBInstance` if deletion protection is on.
- dynamodb: `dynamodb:DeleteTable` (and `dynamodb:UpdateTable` if protected), or any of `dynamodb:DeleteItem`, `dynamodb:PutItem`, `dynamodb:UpdateItem`, `dynamodb:BatchWriteItem`, `dynamodb:PartiQLDelete`, `dynamodb:PartiQLUpdate`, `dynamodb:PartiQLInsert`.
- ebs: `ec2:DeleteVolume`; `ec2:TerminateInstances` (any resource) is capped at MAYBE, because the volume may be set to be deleted with its instance.

**Copies**
- *S3 versions* (only if versioning is Enabled): `s3:DeleteObjectVersion` or `s3:PutLifecycleConfiguration`. With MFA delete, lifecycle is unavailable and `s3:DeleteObjectVersion` is capped at MAYBE. **Object Lock default retention protects each version only for a period after it was written**, so older versions may already be unlocked: without `all_locked_until`, both routes stay fast but are capped at MAYBE. With `all_locked_until`, they are blocked until then (fast, slow or NO by the time remaining). In GOVERNANCE mode, `s3:DeleteObjectVersion` **and** `s3:BypassGovernanceRetention` is always a fast route at full strength.
- *S3 replica*: the S3-versions rule applied to the destination bucket and its key. Replication skips objects that existed before the rule, so unless `complete` is true every credential has at least a fast MAYBE. A destination outside the snapshot is an *unverified* copy: reported, but never counted as surviving.
- *RDS automated backups* (`automated_backup_days > 0`): `rds:ModifyDBInstance` (retention 0), or the live delete route, or `rds:DeleteDBInstanceAutomatedBackup`. *Snapshots*: `rds:DeleteDBSnapshot` on the snapshot. Automated snapshots (`:snapshot:rds:`) are part of the automated backups, not separate copies.
- *DynamoDB PITR*: `dynamodb:UpdateContinuousBackups`. (Deleting the table does not help an attacker: AWS keeps a 35-day system backup.) The window also slides: once live data is damaged, good data ages out of PITR after `pitr_days` (default 35; missing means 1) with no further permission: fast within 48 hours, slow within `min_lock_days`. *Backups*: `dynamodb:DeleteBackup` on the backup.
- *EBS snapshots*: `ec2:DeleteSnapshot`; governance lock also needs `ec2:UnlockSnapshot` or `ec2:LockSnapshot` (which can shorten it to one day); once a lock (either mode) ends, `ec2:DeleteSnapshot` alone suffices, fast or slow by the time remaining. EBS snapshot ARNs have an empty account field (`arn:aws:ec2:REGION::snapshot/ID`). Any RDS, DynamoDB or EBS copy whose ARN is also a recovery point is only counted as the recovery point.
- *AWS Backup recovery points* (matched by `resource_arn`, in any account): `backup:DeleteRecoveryPoint` or `backup:UpdateRecoveryPointLifecycle` on the recovery point, guarded by the vault policy. Locked with no `lock_date`, or one still in the future: also needs `backup:DeleteBackupVaultLockConfiguration` on the vault. Locked with `lock_date` in the past: nobody. In every vault, locked or not, a recovery point also *expires by itself* at `delete_at`, a route that needs no permission: fast if that is within 48 hours or already past, slow if within `min_lock_days`.

**Encryption keys** (live data and every copy). Losing the key loses the data, *even if it is locked*. If the KMS key is customer-managed: `kms:ScheduleKeyDeletion` is a slow route; for `origin: EXTERNAL`, `kms:DeleteImportedKeyMaterial` is a fast one. AWS-managed keys (including any `alias/aws/...`) cannot be deleted. A key ARN missing from the snapshot gives a slow MAYBE. Disabling a key is reversible and is not counted.

DynamoDB backups inherit the table's key. RDS automated backups use the instance's key.

## Verdicts

For a credential and store: `fast` = min over live data and all verified copies; `eventual` likewise. The store takes the worst credential:

| Verdict | Condition | Meaning |
| --- | --- | --- |
| `erasable` | some credential has fast = YES | one stolen credential ends it |
| `conditional` | else, some fast = MAYBE | same, if conditions we cannot evaluate hold |
| `delayed` | else, some eventual >= MAYBE | possible, but there is a window of days to notice |
| `survives` | none | no single credential can destroy every copy |

A surviving store has a basis, decided from locks alone and never from policies, because any policy can be changed by someone. It is `immutable` if some surviving copy has a compliance-type lock in force for at least `min_lock_days` more, does not expire within that time, and has no key or an AWS-managed key. Otherwise it is `permissions`: only permissions, resource policies or SCPs protect it.

A copy whose creation date is known and more than 35 days before `collected_at` is *stale*: every credential has at least a fast MAYBE on it, explained as "too old to stand in for today's data". So a store whose only good copy is stale is at best `conditional`. A store with no verified copies is flagged `no_backup`.

## Fixes

A fix must never leave anyone worse off, and its text must say what the improvement depends on. Kinds, cheapest first:

1. **Lock an existing vault** that holds recovery points, in compliance mode with a 3-day grace period. Never add a minimum retention to an existing vault: AWS would then reject every backup job with a shorter retention, permanently. If the vault already has one (a governance lock), pass the same value, because the command replaces the whole lock configuration, and say that a maximum retention is not recorded. If a compliance lock is already pending and takes effect within 7 days, print no command, only the date: setting it again would restart the grace period. The first command lists the vault's recovery points, because the lock also applies to points the snapshot does not hold, and points without an expiry date can then never be deleted, or stop costing money, while the account exists. Name any such points that are known.
2. **Deny key deletion by SCP**, only for `org_member: true` accounts where a store that does not survive uses a customer-managed key. The policy holds only a Deny statement (`kms:ScheduleKeyDeletion`, `kms:DeleteImportedKeyMaterial`, `organizations:LeaveOrganization`); an Allow statement would cancel an existing allow-list at that level. It is simulated by adding the statement to the account's last SCP level (or, if SCPs were not collected, to a full-access level). One fix covers all affected accounts of an organisation: create the policy once, attach it to each. It must be run from the management account, with SCPs enabled.
3. **Back up daily into a new compliance-locked vault**, kept 35 days, minimum retention 30 days: one vault per account and region for all stores it would help. For rds and ebs the recovery point keeps the source key; for s3 and dynamodb it uses an AWS-managed key. S3 versioning must be on first. A bucket's region is its `region` field, else the only entry of `regions`, else the placeholder `<REGION>`, with a separate vault for each such bucket. The backup role needs `AWSBackupServiceRolePolicyForBackup`, and for buckets `AWSBackupServiceRolePolicyForS3Backup`.

Fixes 1 and 3 protect nothing until the grace period has passed, and fix 3 not until the first backup has completed; until then an attacker can still remove the lock. Within a kind, choose by total severity removed (erasable 3, conditional 2, delayed 1, survives 0). Start again from the cheapest kind after each choice, until nothing improves. S3 Object Lock is not offered, because default retention alone cannot protect older objects. Where a key risk remains and SCPs are not available, advise an alert on `ScheduleKeyDeletion`.

Planning must stay fast: a fix only affects the stores it touches, so re-analyse only those and reuse the rest. The result must equal a full re-analysis.

## Known limits

- An SCP does not bind the management account. It does bind the root user of member accounts, but root credentials are otherwise not analysed.
- A compliance lock can be removed during its grace period. After that only closing the AWS account defeats it: AWS deletes the contents of closed accounts after 90 days, locked or not, and reopening the account within that time saves them. A credential in the management account can close member accounts.
- Only the commercial AWS partition is supported.
- Object Lock default retention covers each object only for a period after it was written. The collector cannot see per-object retention, so such buckets are at best `conditional` unless the operator supplies `all_locked_until`.
- Pass-role and code-hijack routes cover the services listed above, not every AWS service.
- Central root access (`sts:AssumeRoot` from the management account or an IAM delegated administrator) is not modelled.
- We assume that setting RDS backup retention to 0 deletes existing automated backups.
- A snapshot describes one moment, and only the regions listed in it.
- The tool cannot show that a backup restores. Test restores regularly.
