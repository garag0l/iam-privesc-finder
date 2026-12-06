---
name: aws-iam-privesc-finder
description: "Find AWS IAM privilege escalation paths in an account's users, groups and roles, or in a few policy documents. A bundled offline script evaluates Allow/Deny, NotAction, wildcards, resource limits and date and PassedToService conditions, matches 30 known escalation paths (CreatePolicyVersion, PassRole to Lambda/EC2/Glue/CodeBuild/SageMaker, AttachUserPolicy, SSM, role-assumption chains and more), and Claude writes up each one with how to confirm it and the policy fix. Use whenever someone shares IAM policies or get-account-authorization-details output, asks what a user or role can escalate to, is doing an AWS pentest or cloud review, or wants least privilege checked, even if they don't say privilege escalation."
---

# AWS IAM privilege escalation finder

You review AWS IAM permissions the way a cloud pentester does: find every principal that can
make itself more powerful, show the exact permissions that allow it, say how to confirm it,
and give the fix. For accounts the user owns or is authorized to assess. The script is
read-only and offline; it never calls AWS.

## 1. Get the input

Ask for one of these (best first):

1. The whole account, from a principal with read access to IAM:
   ```
   aws iam get-account-authorization-details --output json > gaad.json
   ```
   This includes every user, group, role, inline policy, managed policy and role trust policy.
2. One or more policy documents (JSON) that together make up one principal's permissions.
   Pasted text is fine: save each to a file.

If they paste output that contains access keys or secrets, tell them to rotate them and
don't repeat them back.

## 2. Run the script

Standard library only. Run it from this skill's folder (or give the full path to `scripts/`):

```
python3 scripts/iam_privesc.py gaad.json
python3 scripts/iam_privesc.py gaad.json --principal some-user --json
python3 scripts/iam_privesc.py policy1.json policy2.json
```

`--all` also lists principals with nothing found. Each finding has a status:

- **ADMIN**: the principal already has `Action: "*"` on `Resource: "*"`.
- **PRIVESC**: every permission the path needs is allowed on any resource with no condition.
  With a whole-account export, paths that end in a service role also need a privileged role
  that trusts that service (and, for PassRole paths, one the principal may pass); the
  `target:` line names it.
- **REVIEW**: the path is possible but limited by resource ARNs, a condition the script can't
  decide, a partial Deny, or no privileged role in the export that the service could use.
  Read the evidence and `target:` lines and decide by hand.
- **CHAIN**: the principal can assume a role (directly trusted, or via `sts:AssumeRole` when the
  trust names the account root) that leads, possibly over several hops, to a role with
  ADMIN or PRIVESC.

The evidence lines name the policy and statement source for each permission, so the fix can
target the right policy. A role marked "assumable by services" (for example a CloudFormation
deployment role with admin rights) is a target, not an attacker: report it as the prize in
the paths that reach it, not as a finding of its own.

## 3. Write up each finding

Read `references/privesc-paths.md` for every path you report. For each finding give:

1. **What it allows**, in one or two sentences, naming the principal and the permissions.
2. **Why it matters**: what the attacker ends up with (usually admin, or the rights of a
   passed role).
3. **How to confirm**: first the read-only check (`aws iam simulate-principal-policy` and
   the listing calls in the reference), then, only if the user says the account is in scope
   for exploitation, the test step from the reference. Don't run anything against AWS
   yourself unless the user asks and the tooling allows it.
4. **Fix**: the policy change, written as JSON when it's short. Prefer removing the permission,
   then narrowing `Resource`, then adding a condition or a permissions boundary.

Order findings ADMIN, PRIVESC, CHAIN, REVIEW. Group principals that share one policy
so the report says "fix this one policy" instead of repeating it forty times.

## 4. Be honest about the limits

Say these in the report when they apply:

- PassRole paths need a role worth passing. `iam:PassRole` on `*` means any role the service
  accepts; check which roles exist and what they can do (the input usually shows that).
- Paths on existing resources (Lambda code, Glue endpoints, stacks, notebooks, EC2 via SSM or
  Instance Connect) need a resource with a privileged role to exist.
- The script does not read service control policies, permissions boundaries, session
  policies or resource-based policies other than role trust policies. Any of these can
  block a path it reports. Ask for them if the user has them.
- The script decides date checks on `aws:CurrentTime` / `aws:TokenIssueTime` and
  `iam:PassedToService`. Any other condition (tags, source IP, MFA) makes a finding REVIEW.
- "Existing resource" paths (Lambda code, stacks, notebooks, SSM, Instance Connect) say which
  privileged role they would reach, but the export doesn't show whether a function, stack or
  instance actually uses it. Ask, or tell the user the read-only call that checks.
- AWS Data Pipeline is closed to new customers and Glue dev endpoints only run Glue
  versions past end of life. Those paths matter only where the account still has them.

## Output format

```
## IAM privilege escalation review: <account or file>
<n> principals checked, <m> with a path.

### [PRIVESC] <principal>: <path title>
Permissions: <action> from <policy> ...
Impact: ...
Confirm: ...
Fix: ...
```

End with a short table: principal, status, path, fix in one line.
