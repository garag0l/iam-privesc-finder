# IAM Privesc Finder

Hand Claude your AWS account's IAM, get back every user and role that can make itself admin — the exact permissions that allow it, how to confirm it read-only, and the policy fix.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Works with Claude Code](https://img.shields.io/badge/works%20with-Claude%20Code-d97757)](https://docs.claude.com/en/docs/claude-code/overview)
[![Works with Claude.app](https://img.shields.io/badge/works%20with-Claude.app-d97757)](https://claude.ai)
[![GitHub stars](https://img.shields.io/github/stars/garag0l/iam-privesc-finder?style=flat)](https://github.com/garag0l/iam-privesc-finder/stargazers)

A Claude skill that reviews AWS IAM the way a cloud pentester does. Export your account's identities with one read-only command, hand the JSON to Claude, and it finds every principal that can climb to admin — then writes each one up with evidence, a read-only confirmation step, and the fix.

![demo](docs/demo.svg)

## What it does

A bundled, standard-library-only Python script reads `aws iam get-account-authorization-details` output (or a few loose policy documents) entirely offline — it never calls AWS. It evaluates Allow/Deny, `NotAction`, wildcards, resource limits, group membership, date conditions and `iam:PassedToService`, then matches the effective permissions against **30 known escalation paths**. Claude turns each hit into a finding with impact, a confirmation step, and the policy change that closes it.

## Example

The screenshot above is real output from the committed sample. From one account snapshot the script flags:

- **PRIVESC** — `dev-deploy` can create a Lambda, pass it the admin role `lambda-admin-role`, and invoke it. Game over.
- **CHAIN** — `analyst` holds no dangerous permission directly, but can assume `break-glass`, which is admin.
- **REVIEW** — `ops` can attach any managed policy to itself, but only with MFA present. The script can't decide the condition, so it hands you the evidence and asks for a human call.
- **ADMIN** — the two roles that are already `Action: * / Resource: *`, named as the prize the paths above reach.

Each line names the policy and statement that grants the permission, so the fix lands on the right policy.

Reproduce it yourself:

```bash
python scripts/iam_privesc.py examples/sample_gaad.json
```

## The paths it knows

- **IAM changes** — `CreatePolicyVersion`, `SetDefaultPolicyVersion`, Attach/Put policies on users, groups and roles, `AddUserToGroup`, `CreateAccessKey`, login profiles, `UpdateAssumeRolePolicy`.
- **PassRole to a service** — EC2, Lambda, Glue, CloudFormation, Data Pipeline, CodeBuild and SageMaker.
- **Existing compute** — Lambda code updates, CloudFormation `UpdateStack`, SageMaker notebooks, SSM `SendCommand`/`StartSession`, EC2 Instance Connect.
- **Role chains** — roles a principal can assume, hop by hop, that lead to admin.

With a whole-account export it also confirms a privileged role actually exists for each service path and that the principal is allowed to pass it, so a `PassRole` finding names the role you would end up with instead of guessing.

## Install

### Claude Code

Drop the skill into your personal skills directory so it loads in every project:

```bash
git clone https://github.com/garag0l/iam-privesc-finder.git
cp -r iam-privesc-finder ~/.claude/skills/iam-privesc-finder
# or, per project:
cp -r iam-privesc-finder .claude/skills/iam-privesc-finder
```

`SKILL.md`, `references/` and `scripts/` sit at the repo root, so the clone drops straight into `~/.claude/skills/iam-privesc-finder/`.

### Claude app / Claude Desktop

Download this repository as a ZIP (**Code → Download ZIP**), then upload the folder as a skill under **Settings → Capabilities → Skills**.

### Any other agent that supports skills

It's the open Agent Skills format — a folder with a `SKILL.md`, plain-Markdown instructions and a dependency-free Python script. Copy the folder into your agent's skills directory.

## Usage

Export your account's IAM from any principal with read access to IAM:

```bash
aws iam get-account-authorization-details --output json > gaad.json
```

Then ask Claude, in plain language:

> Which users and roles in this account can escalate to admin? Here's the authorization details: gaad.json

Claude runs the checker, reads the matching path references, and writes up each finding ordered ADMIN → PRIVESC → CHAIN → REVIEW, grouping principals that share one policy so you fix it once. You can also run the script directly:

```bash
python scripts/iam_privesc.py gaad.json
python scripts/iam_privesc.py gaad.json --principal some-user --json
python scripts/iam_privesc.py policy1.json policy2.json   # loose policy documents
```

Add `--all` to also list principals with nothing found.

## How it's tested

The paths come from Rhino Security Labs' catalogue ("AWS IAM Privilege Escalation: Methods and Mitigation") and are tested against [Bishop Fox's `iam-vulnerable`](https://github.com/BishopFox/iam-vulnerable) lab. Against that lab the checker finds all 30 direct escalation paths plus the lab's three-role `AssumeRole` chain, catches its 4 false-negative traps, and stays quiet on its 5 false-positive traps.

It deliberately does **not** read SCPs, permissions boundaries, session policies, or resource-based policies other than role trust policies — any of those can block a path it reports, and the write-up says so when a result could change. Conditions beyond simple date checks and `iam:PassedToService` mark a finding REVIEW rather than guessing.

## Authorized use only

This is for accounts you own or are explicitly authorized to assess. The checker itself is read-only and offline, but the confirmation and test steps in `references/privesc-paths.md` change an account — only run them where exploitation is in scope, and clean up afterwards. If an export contains access keys or secrets, rotate them.

## Contributing

Issues and pull requests are welcome — a new escalation path, a sharper fix, a false positive the checker should drop. Keep the script standard-library-only and offline.

## License

MIT — see [LICENSE](LICENSE).

By [Murat Bekgi](https://muratbekgi.com).
