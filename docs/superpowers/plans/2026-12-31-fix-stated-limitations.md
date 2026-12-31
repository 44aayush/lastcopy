# Fix the stated limitations: implementation plan

**Goal:** remove the known wrong answers and unsupported claims in lastcopy 0.1.0.

**Spec:** [docs/design.md](../../design.md), changed by the tasks below. **Stack:** Python 3.11+, standard library only for analysis, boto3 for collection.

## Constraints

- Never report `survives` when unsure. Unknown facts give MAYBE, so `conditional`.
- Collection stays read-only. Every new API call is added to `collect.POLICY`.
- New snapshot fields are optional, and a missing field takes the least safe meaning.
- `remedy._clone_snapshot_for_trial` and `model.merge_snapshots` copy accounts field by field: new fields must be added to both.

## Decisions

| Limitation | Decision |
| --- | --- |
| PyPI name belongs to someone else | Hints name `boto3`, never `lastcopy`. README warns about the other package. A test scans source and README. |
| Boundaries ignored for roles | A resource, key or trust policy naming a role's ARN is capped by the role's boundary. User ARNs, role sessions and `*` are not ([AWS rule](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)). An attacker who rewrites a policy can name a session, so that route is not capped. |
| 914-line function | Split `_ReachGraph._build_node_edges` by route, with no change in behaviour, before adding routes. Proved against the old file on random estates. |
| StackSets, Identity Center missing | New cross-account edges from the management account and delegated administrators. |
| Windows | One module creates owner-only files on every system. On Windows the access list is set when the file is created. |
| Never run live | A read-only live check that also compares our evaluator with AWS's policy simulator. Needs the owner's credentials to run. |

## Tasks

- [x] 1. Install hint (`__init__.BOTO3_HINT`, cli, collect, README).
- [x] 2. Boundary rule (`iam._principal_matches`, `engine._allow_all_policy`).
- [x] 3. Split `_build_node_edges` (`reach.py` only). Step texts and edge order stay identical.
- [x] 4. `private_file.py`: `create_private(path) -> int`, `replace_private(path, text, errors)`. Used by cli and collect. Windows job in CI.
- [x] 5. Organisation routes: model fields, collector, `reach.py` edges, report wording, note when the management account is missing.
- [x] 6. Live check in `tests/live/`, skipped unless a profile is named.
- [x] 7. README and design.md say what is now true. Independent review, then full test run.

## Organisation routes (task 5)

Snapshot fields, per account:

- `delegated_admin_for`: list of service principals this account administers for its organisation, or null (unknown).
- `org_services`: null, or `{"trusted": [service] | null, "delegated_admins": {account_id: [service]} | null}`. Only the management account and delegated administrators can read it.

An actor X counts as an administrator of service S for target account T when X's account is the management account of T's organisation (YES), or is a delegated administrator for S (YES if known, MAYBE if unknown, NO if known not to be). Accounts known to be in different organisations, or in none, are never linked. An unknown organisation gives MAYBE.

| Route | Needs | Reaches | Level |
| --- | --- | --- | --- |
| StackSets, service-managed | `cloudformation:CreateStackSet` + `CreateStackInstances` | new admin in every member account | YES if trusted access is on, else MAYBE unless X can also turn it on |
| StackSets, existing set | `cloudformation:UpdateStackSet` | same | MAYBE |
| StackSets, self-managed | the same actions + `iam:PassRole` on a role trusting CloudFormation | that role, then the roles it can assume | YES (create), MAYBE (update) |
| Registering a delegated administrator | `organizations:RegisterDelegatedAdministrator` in the management account | new admin in every member account | MAYBE |
| Identity Center assignment | `sso:CreateAccountAssignment` on the account | new admin in that account | MAYBE: needs a directory user the attacker can sign in as |
| Identity Center users and groups | `identitystore:CreateGroupMembership`, `sso-directory:AddMemberToGroup` or `sso-directory:UpdatePassword` | every `AWSReservedSSO_` role | MAYBE |
| Permission set edit | `sso:ProvisionPermissionSet` + a policy action | elevates, removes denies or boundary on `AWSReservedSSO_` roles | as evaluated |

StackSets with service-managed permissions never deploy to the management account. A delegated administrator cannot edit or assign permission sets in the management account, but can change group membership that grants access there.

## Review focus

1. Two member accounts collected without the management account: admin in one must not leave the other's unlocked backups at `survives`.
2. Old snapshots without the new fields still load.
3. Accounts in no organisation, or in different ones, are not linked.
4. Output to an existing file, `/dev/null`, `NUL` and a redirected `/dev/stdout` keep working.
5. A member account's SCPs still limit an admin created there through StackSets.
