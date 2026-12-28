# lastcopy

If one credential in your AWS estate were stolen, could whoever holds it erase a data store **and every backup of it**?

Most scanners check settings one at a time ("is versioning on?"). lastcopy joins IAM identity policies, permission boundaries, service control policies (SCPs), role assumption and elevation chains, KMS key policies, resource policies, and immutability locks into an offline graph. It reports a single verdict per data store with the evidence chain that led to it, then proposes candidate fixes and re-runs the analysis on each fix so you see its verified effect.

It is built for teams operating AWS accounts who need to know whether their backups actually survive a compromised credential, including clinics, schools, charities, local councils, and lean engineering teams.

## Try it in one minute

lastcopy runs from a source checkout (it is not published on PyPI). Requires Python 3.11+ and `uv`. From the project directory (the one containing `pyproject.toml`), run:

```sh
uv run lastcopy demo
```

To generate a self-contained HTML report:

```sh
uv run lastcopy demo --format html -o report.html
```

Sample output:

<!-- DEMO OUTPUT -->

## Use on your own account

Analysis runs offline using only the Python standard library. Only the collector needs AWS credentials and `boto3`.

1. Print the read-only IAM policy required by the collector and attach it to the role or user you will collect with:

```sh
uv run lastcopy collector-policy > lastcopy-readonly.json
```

2. Collect a snapshot (written with mode `0600`). Pass `--region` once or repeatedly; if omitted, the AWS session default region is used:

```sh
uv run --extra aws lastcopy collect --region us-east-1 --region us-west-2 -o prod.snapshot.json
```

3. Analyze the snapshot offline:

```sh
uv run lastcopy analyze prod.snapshot.json
```

4. Analyze several accounts together to follow cross-account role assumptions, cross-account S3 replication, and cross-account AWS Backup vaults:

```sh
uv run lastcopy analyze prod.snapshot.json backups.snapshot.json
```

## Reading the verdicts

For each data store, lastcopy evaluates the worst case across every non-service-linked IAM user and role in the snapshot:

| Verdict | Condition | Meaning |
| --- | --- | --- |
| `erasable` | Some credential has fast = YES | One stolen credential can erase live data and every verified backup within 48 hours |
| `conditional` | Otherwise, some fast = MAYBE | Same, if an IAM condition or partial resource scope we cannot statically evaluate holds |
| `delayed` | Otherwise, some eventual >= MAYBE | Destruction is possible, but forced to wait days (e.g. KMS deletion window or short lock) |
| `survives` | Otherwise | No single credential can destroy every copy |

A surviving store reports a basis:

- `immutable`: at least one verified copy cannot be destroyed by any credential even eventually.
- `permissions`: no single credential can reach and delete all copies, though no copy is immutable.

A store with no verified backup copies is flagged `no_backup`.

## How it decides

lastcopy uses a three-valued policy evaluator (`NO < MAYBE < YES`) and a widest-path reachability graph over IAM principals (covering `sts:AssumeRole`, user takeover, trust policy rewriting, `iam:PassRole` via EC2 or Lambda, and self-elevation, plus rewriting bucket, key, vault, or table policies when `Put*Policy` or `Delete*Policy` is allowed). For each store, it evaluates destruction routes for live data, every verified backup copy, and their KMS encryption keys. Candidate fixes are re-evaluated against the modified snapshot before being recommended. See [docs/design.md](docs/design.md) for the full model and rules.

## Use in CI

Use `--fail-on` to fail a CI check when any store meets or exceeds a severity threshold:

```sh
uv run lastcopy analyze prod.snapshot.json --fail-on erasable
```

Supported thresholds are `erasable`, `conditional`, and `delayed` (each fails on its own level and anything worse).

## What it does not cover

- **Unsupported services in v1**: Aurora clusters (cluster member RDS instances are skipped with a warning), EFS, FSx, Redshift, and other clouds.
- **Commercial AWS partition only**: only the commercial AWS partition (`arn:aws:`) is supported in v1 (AWS GovCloud and China partitions are rejected).
- **No automated remediation or data-plane checks**: lastcopy does not apply fixes, does not test SQL `DROP` or data-plane database credentials, and does not read object, item, or database contents.
- **Out-of-scope IAM features**: anonymous/public access, session policies, and the account root user.
- **Management accounts and root users**: an SCP does not bind the AWS Organizations management account, and nothing except immutability (Object Lock compliance mode, locked EBS snapshots, locked AWS Backup vaults past their lock date) binds the account root user.
- **Object Lock scope**: S3 Object Lock default retention applies only to objects written after it was enabled; existing objects require S3 Batch Operations.
- **RDS automated backups**: setting automated backup retention to 0 is assumed to remove existing automated backups.
- **Missing SCPs**: if Organizations calls are denied, `scps` is recorded as `null` and verdicts may over-report risk.
- **Point in time**: a snapshot describes the account configuration at the moment it was collected.

## Snapshot files are sensitive

Snapshot JSON files contain your IAM users, roles, inline and managed policies, trust relationships, KMS key policies, and data store inventory. `lastcopy collect` creates snapshot files with permissions `0600`. Do not commit snapshots to git or attach them to public issues.

## Development

Run the offline test suite (without `boto3` or `moto`):

```sh
uv run --with pytest python -m pytest -q
```

Run the full test suite including the AWS collector tests:

```sh
uv run --with pytest --with 'moto[all]' --with boto3 python -m pytest -q
```
