# lastcopy

If one credential in your AWS accounts were stolen, could whoever holds it erase a data store **and every backup of it**?

Ransomware crews go for the backups first. Small clinics, schools, charities and councils are often the ones that cannot recover, and "backups are on" does not answer the question. lastcopy does: it reads your permissions, role chains, encryption keys and backup locks, works out who can destroy what, and shows the path an attacker would take. Then it suggests fixes and re-runs the analysis with each one applied, so you see what it would change.

It only reads. It never changes anything in AWS, and it never reads the contents of your files, tables or databases.

## Try it in one minute

lastcopy is not on PyPI. **The PyPI package called `lastcopy` is an unrelated tool by someone else**, so do not install it by name with pip, pipx or uvx. Clone this repository instead.

You need Python 3.11 or later and [uv](https://docs.astral.sh/uv/). From this directory:

```sh
uv run lastcopy demo
uv run lastcopy demo --format html -o report.html
```

The demo is a fictional clinic whose backups all look fine at first glance. Part of its output:

```text
3 of 5 data stores can be erased, backups included, with one stolen credential, and 1 more might be
The access key of ci-deploy is enough: whoever holds it can erase appointments, patient-records and website-assets, with every backup.
Summary: 3 erasable, 0 conditional, 1 delayed, 1 store survives

* patient-records [rds, account 111111111111]: ERASABLE
  One stolen credential can erase this and every backup.
  Credentials that can erase it: 3 credentials
  Path:
    1. Start with the access key of ci-deploy
    2. ci-deploy (111111111111) switches into role ops-role (111111111111)
  Then, for each copy:
    * live data (Ongoing): Turn off deletion protection and delete the database, now
    * RDS automated backups (7d) (Ongoing): Set retention to 0 days, now
    * RDS snapshot × 2 (20 Dec to 27 Dec 2026): Delete directly, now
    * AWS Backup (clinic-vault) (27 Dec 2026): Delete directly, now
  Other credentials that can do the same: ops-role and sso-admin
...

1. Compliance-lock backup vault clinic-vault in us-east-1
  Effect: patient-records: erasable → survives
  Why: Existing recovery points in an unlocked vault can be deleted by privileged credentials; locking the vault makes them immutable after the grace period.
  Commands:
    aws backup list-recovery-points-by-backup-vault --region us-east-1 --backup-vault-name clinic-vault
    aws backup put-backup-vault-lock-configuration --region us-east-1 --backup-vault-name clinic-vault --changeable-for-days 3
...
```

`uv run lastcopy demo --fixed` shows the same clinic after the fixes.

## Use it on your own account

1. Print the read-only IAM policy the collector needs, and attach it to the user or role you will run it with:

   ```sh
   uv run lastcopy collector-policy > lastcopy-readonly.json
   ```

2. Collect a snapshot. Name **every region you use**: data in other regions is not seen.

   ```sh
   uv run --extra aws lastcopy collect --region us-east-1 --region eu-west-1 -o prod.snapshot.json
   ```

3. Analyse it. This step is offline and needs no AWS access:

   ```sh
   uv run lastcopy analyze prod.snapshot.json --format html -o report.html
   ```

If your backups live in a second account, collect that one too, on the same day, and pass both files. Only then can lastcopy follow roles that cross between them:

```sh
uv run lastcopy analyze prod.snapshot.json backup.snapshot.json
```

**Snapshot files are sensitive.** They hold no data and no secrets, but they are a map of your permissions. They are written so that only you can read them. On Windows, administrators and the system can read them too, and the protection needs a drive with file permissions, such as NTFS: a FAT or exFAT USB stick has none. Do not commit or share them.

## Reading the verdicts

| Verdict | Meaning |
| --- | --- |
| `erasable` | One stolen credential can erase the data and every backup within 48 hours |
| `conditional` | The same, if something lastcopy cannot check turns out to be true |
| `delayed` | Possible, but the attacker has to wait days, so you have a chance to notice |
| `survives` | No single credential can erase every copy |

For stores that survive, the report says why. "Locked" means a real lock holds that no credential can lift. "Protected by permissions only" is weaker: a policy change could undo it.

When lastcopy is unsure, it does not say `survives`, with one exception: credentials in an account you did not collect. If a store is protected only by permissions or a service control policy and the organisation's management account is not in the snapshot, it says `survives` and adds a note. Three common causes of `conditional` have a remedy:

- **Organisation administrators.** lastcopy may not know whether an account is a delegated administrator for StackSets or Identity Center. Collect the management account too, with the current collector policy. If you know the answer, set `"delegated_admin_for"` on the account in the snapshot: `[]` means none.

- **S3 Object Lock.** A default retention rule protects each object only for a while after it was written, and lastcopy cannot see how old your objects are. If you have checked (for example with S3 Inventory), add `"all_locked_until": "<date>"` to the bucket's `object_lock` in the snapshot.
- **S3 replication.** It skips objects that existed before the rule. If you have copied those too, set `"complete": true` on the entry in `replicates_to`.

## Before you apply a fix

Read the caution printed with it. The suggested vault locks have a grace period of 3 days. During those days you can still remove the lock, and so can an attacker. After that nobody can, including you and AWS Support, and you pay for the storage until each backup expires. A backup with no expiry date is then kept for good. Try it on a test vault first.

The "after" verdict assumes the fix is fully in place: the grace period is over and the first new backup has completed. Collect a new snapshot then, and check.

## Use it in CI

```sh
uv run lastcopy analyze prod.snapshot.json --fail-on erasable
```

This exits with 1 if any store is `erasable`. `conditional` and `delayed` work the same way and include everything worse. Input errors exit with 2, and so does a snapshot with no data stores in it. If the collector lost access to only some services, the check can still pass: the missing parts appear as warnings on stderr, so read those too.

## What it does not tell you

- **Whether your backups restore.** Only a test restore shows that.
- **Anything about the root user.** Root can undo almost everything except a compliance lock. Protect it with MFA and do not use it.
- **Account closure.** Closing an AWS account defeats every lock in it: AWS deletes the contents after 90 days. The root user can close an account, and so can an administrator of your organisation's management account. AWS Support can reopen it within those 90 days, so act on any closure notice at once.
- **Services it does not know:** Aurora, EFS, FSx, Redshift, and other clouds. Aurora databases produce a warning.
- **Damage from inside a database** (SQL `DROP`), public buckets, or session policies.
- **Every way to gain privileges.** It covers the common ones, including takeover of member accounts through CloudFormation StackSets and IAM Identity Center. They are listed in [docs/design.md](docs/design.md). It does not cover every AWS service, nor central root access (`sts:AssumeRoot`).
- **Accounts you did not collect.** An administrator of your organisation's management account, or of an account it has delegated to, can take over member accounts. If those accounts are not in the snapshot, stores protected only by permissions get a note saying so.
- **GovCloud and China regions.**
- **Service control policies**, unless the collector is allowed to read them. Without them it may report more risk than there is.
- **Changes since the snapshot.** It describes one moment.

It assumes that setting RDS backup retention to 0 deletes the existing automated backups.

**How far it has been tested:** lastcopy was written and reviewed by AI models. The analysis has an extensive test suite, its path-finding was compared with a second implementation on thousands of random setups (both share the same IAM policy evaluator), and it went through three adversarial reviews. No human security expert has audited it. The collector has been tested against a simulated AWS (moto) and AWS's published API definitions. **It has not yet been run against a live account.** One thing to confirm there: how AWS words its refusal to an account that is not an organisation administrator, because the collector relies on it. A read-only live check is included, see [Development](#development). Check the first report you get against what you know about your own setup.

## How it decides

lastcopy has its own IAM policy evaluator with three answers (no, maybe, yes) and never treats "maybe" as safe. It follows each credential through the roles it can assume and the permissions it could grant itself, then checks each copy of each data store, including the encryption key it depends on: a locked backup is useless once its key is gone. The full rules are in [docs/design.md](docs/design.md).

## Development

```sh
uv run --with pytest python -m pytest -q                                      # without AWS libraries
uv run --with pytest --with 'moto[all]' --with boto3 python -m pytest -q      # everything
```

To check lastcopy against a real account, use a profile that has the policy from `lastcopy collector-policy` plus `iam:SimulatePrincipalPolicy`:

```sh
LASTCOPY_LIVE_PROFILE=my-profile LASTCOPY_LIVE_REGIONS=eu-west-1 \
  uv run --with pytest --with boto3 python -m pytest tests/live -v -s
```

It only reads, and stores nothing. It checks that the collector makes no call outside its published policy, that nothing was refused, and that lastcopy's policy evaluator agrees with AWS's own policy simulator. The simulator comparison leaves out resource policies.

CI also scans every commit's file changes for secrets with [gitleaks](https://github.com/gitleaks/gitleaks). To run the same scan before you push, install gitleaks and run:

```sh
gitleaks git --redact --log-opts="--full-history --all -m" .
```

MIT licence. To report a security problem, see [SECURITY.md](SECURITY.md).
