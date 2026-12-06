# IAM privilege escalation paths

Each entry: what the permissions let an attacker do, how to confirm it without changing
anything, the test step for an engagement where exploitation is in scope, and the fix.
Path IDs match the script output. Most of these were first catalogued by Rhino Security Labs
("AWS IAM Privilege Escalation: Methods and Mitigation") and are deployed as a test lab by
Bishop Fox's iam-vulnerable, which this skill is tested against.

Only test accounts you own or are authorized to test. The test steps change the account;
clean up afterwards and record what you changed.

## Confirming without changing anything

For any finding, the IAM policy simulator evaluates the principal's identity-based policies
without making the calls:

```
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::111122223333:user/alice \
  --action-names iam:CreatePolicyVersion iam:PassRole lambda:CreateFunction \
  --resource-arns "*"
```

`EvalDecision: allowed` for every action confirms the permission side. Then confirm the
target exists (a policy to edit, a role worth passing, a function or instance with a role)
with the read-only listing calls named under each path. SCPs, permissions boundaries and
resource policies can still block the call; the script does not read them, so check them too.

Finding a role worth passing:

```
aws iam list-roles --query "Roles[].[RoleName,Arn]" --output text
aws iam list-attached-role-policies --role-name <role>
aws iam get-role --role-name <role> --query "Role.AssumeRolePolicyDocument"
```

A PassRole path needs a role whose trust policy lets that service assume it
(for example `lambda.amazonaws.com`) and that has more rights than the attacker.

---

## IAM policy and identity changes

### iam-CreatePolicyVersion
**What:** create a new version of a customer managed policy attached to the attacker and set
it as default with `--set-as-default`. That flag needs no separate `iam:SetDefaultPolicyVersion`.
**Confirm:** `aws iam list-attached-user-policies --user-name <you>` (and group/role equivalents),
then check `Resource` covers one of those policy ARNs.
**Test:** `aws iam create-policy-version --policy-arn <arn> --policy-document file://admin.json --set-as-default`
(a policy can hold 5 versions; delete an old non-default one if it's full).
**Fix:** remove `iam:CreatePolicyVersion` from non-admin principals, or limit `Resource` to
policies that are not attached to the principal itself.

### iam-SetDefaultPolicyVersion
**What:** switch an attached managed policy back to an older version that grants more.
**Confirm:** `aws iam list-policy-versions --policy-arn <arn>` and read each with
`get-policy-version`. No older, broader version means no path today.
**Test:** `aws iam set-default-policy-version --policy-arn <arn> --version-id v2`
**Fix:** remove the permission; delete old policy versions you don't need.

### iam-CreateAccessKey
**What:** create access keys for another, more privileged user. A user can have 2 keys.
**Confirm:** `aws iam list-users`, `aws iam list-access-keys --user-name <target>`.
**Test:** `aws iam create-access-key --user-name <target>`
**Fix:** limit `Resource` to `arn:aws:iam::<acct>:user/${aws:username}` so users only manage
their own keys.

### iam-CreateLoginProfile
**What:** give a console password to a privileged user that has none, then sign in as them.
**Confirm:** `aws iam get-login-profile --user-name <target>` returns NoSuchEntity for users
without one.
**Test:** `aws iam create-login-profile --user-name <target> --password '<strong>' --no-password-reset-required`
**Fix:** limit to `${aws:username}`, require MFA for console sign-in.

### iam-UpdateLoginProfile
**What:** change the console password of a user that already has one.
**Test:** `aws iam update-login-profile --user-name <target> --password '<strong>'`
**Fix:** as above.

### iam-AttachUserPolicy / iam-AttachGroupPolicy / iam-AttachRolePolicy
**What:** attach any managed policy, including the AWS managed `AdministratorAccess`, to
yourself, a group you're in, or a role you can assume.
**Test:** `aws iam attach-user-policy --user-name <you> --policy-arn arn:aws:iam::aws:policy/AdministratorAccess`
**Fix:** remove the permission, or add a condition on `iam:PolicyARN` listing the only
policies that may be attached, and use a permissions boundary for delegated admins.

### iam-PutUserPolicy / iam-PutGroupPolicy / iam-PutRolePolicy
**What:** write an inline policy granting `*` on `*` to yourself, your group or an
assumable role.
**Test:** `aws iam put-user-policy --user-name <you> --policy-name t --policy-document file://admin.json`
**Fix:** remove the permission; delegated admins get a permissions boundary.

### iam-AddUserToGroup
**What:** add yourself to an admin or otherwise stronger group.
**Confirm:** `aws iam list-groups` and `list-attached-group-policies` for each.
**Test:** `aws iam add-user-to-group --group-name <group> --user-name <you>`
**Fix:** remove the permission or limit `Resource` to specific low-privilege groups.

### iam-UpdateAssumeRolePolicy
**What:** rewrite a privileged role's trust policy to trust you, then assume it.
Needs `sts:AssumeRole` too, unless the new trust names your user ARN directly (a trust
policy naming a principal in the same account grants it on its own).
**Test:** `aws iam update-assume-role-policy --role-name <role> --policy-document file://trust.json`
then `aws sts assume-role --role-arn <arn> --role-session-name t`
**Fix:** remove `iam:UpdateAssumeRolePolicy` from everyone but admins.

## Passing a role to a service (iam:PassRole)

`iam:PassRole` lets a principal hand a role to a service. With a service that runs code, the
code runs with that role's rights. Limit PassRole with `Resource` set to the exact role ARNs
and a condition on `iam:PassedToService`.

### ec2-PassRole-RunInstances
**What:** launch an instance with a privileged instance profile, then read the role's
credentials from the instance metadata service.
**Confirm:** `aws iam list-instance-profiles`.
**Test:** `aws ec2 run-instances --image-id <ami> --instance-type t3.micro --iam-instance-profile Name=<profile> --key-name <key>`
then on the instance, request an IMDSv2 token and read
`/latest/meta-data/iam/security-credentials/<role>`.
**Fix:** limit PassRole to specific instance roles with `iam:PassedToService: ec2.amazonaws.com`.
GuardDuty can flag instance credentials used outside EC2.

### lambda-PassRole-Invoke / lambda-PassRole-EventSource
**What:** create a function with a privileged role and run it, either by invoking it or by
wiring it to an event source (for example a DynamoDB stream) with
`lambda:CreateEventSourceMapping`.
**Test:** `aws lambda create-function --function-name t --runtime python3.12 --role <arn> --handler index.handler --zip-file fileb://f.zip`
then `aws lambda invoke --function-name t out.json`
**Fix:** limit PassRole to the function roles a team owns.

### lambda-UpdateFunctionCode
**What:** replace the code of an existing function whose role is privileged.
**Confirm:** `aws lambda list-functions --query "Functions[].[FunctionName,Role]"`.
**Test:** `aws lambda update-function-code --function-name <fn> --zip-file fileb://f.zip`
**Fix:** limit `Resource` to the functions the principal owns; use code signing for Lambda.

### glue-PassRole-CreateDevEndpoint / glue-UpdateDevEndpoint
**What:** create a Glue development endpoint with a privileged role and SSH in, or add your
SSH key to an existing one. Dev endpoints only run Glue 0.9 and 1.0, which AWS's version
support policy lists as end of life from 1 April 2026, so this path matters mainly in
accounts that still have endpoints.
**Confirm:** `aws glue get-dev-endpoints`.
**Fix:** remove the permissions; delete old dev endpoints.

### cloudformation-PassRole-CreateStack
**What:** create a stack that runs as a privileged service role (`--role-arn`); the template
can create an admin user or role.
**Fix:** limit PassRole to deployment roles with `iam:PassedToService: cloudformation.amazonaws.com`,
and limit what those roles can do. A deployment role with AdministratorAccess makes anyone who
can create stacks with it an admin, whatever the PassRole condition says.

### cloudformation-UpdateStack
**What:** update an existing stack that has a privileged service role. The update runs as that
role without the attacker needing PassRole.
**Confirm:** `aws cloudformation describe-stacks --query "Stacks[].[StackName,RoleARN]"`.
**Fix:** limit `cloudformation:UpdateStack` to the stacks a team owns.

### datapipeline-PassRole-CreatePipeline
**What:** create a pipeline that runs shell commands as a privileged role. AWS Data Pipeline is
no longer available to new customers; this matters in accounts that already use it.
**Fix:** remove the permissions.

### codebuild-PassRole-CreateProject
**What:** create a CodeBuild project with a privileged service role; the buildspec runs with
its rights.
**Test:** `aws codebuild create-project ... --service-role <arn>` then `aws codebuild start-build --project-name t`
**Fix:** limit PassRole with `iam:PassedToService: codebuild.amazonaws.com` and specific roles.

### sagemaker-PassRole-CreateNotebook / sagemaker-CreatePresignedNotebookUrl
**What:** create a notebook instance with a privileged role and open it through a presigned
URL, or open an existing notebook. The notebook's terminal has the role's credentials.
**Confirm:** `aws sagemaker list-notebook-instances`.
**Test:** `aws sagemaker create-presigned-notebook-instance-url --notebook-instance-name <nb>`
**Fix:** limit both actions to the notebooks a team owns.

### sagemaker-PassRole-CreateProcessingJob / sagemaker-PassRole-CreateTrainingJob
**What:** run a processing or training job with a privileged role and your own container or
script.
**Fix:** limit PassRole with `iam:PassedToService: sagemaker.amazonaws.com`.

## Getting onto existing compute

### ssm-SendCommand / ssm-StartSession
**What:** run commands on, or open a shell on, managed EC2 instances and read their role's
credentials from instance metadata.
**Confirm:** `aws ssm describe-instance-information`, then the instance profile of each.
**Test:** `aws ssm send-command --instance-ids <id> --document-name AWS-RunShellScript --parameters commands=id`
**Fix:** limit by instance tag (`ssm:resourceTag/...`) and document; log sessions.

### ec2-InstanceConnect
**What:** push a temporary SSH public key (valid for 60 seconds) to an instance, then SSH in
and read its role credentials.
**Test:** `aws ec2-instance-connect send-ssh-public-key --instance-id <id> --instance-os-user ec2-user --ssh-public-key file://key.pub`
**Fix:** limit by instance tag and `ec2:osuser`.

## Role chains (CHAIN)

A principal can assume role B if B's trust policy names the principal's ARN, or names the
account root and the principal has `sts:AssumeRole` on B. The script follows these hops and
reports the shortest chain to a role that is ADMIN or has a PRIVESC path.
**Test:** `aws sts assume-role --role-arn <B> --role-session-name t`, then repeat for each hop.
**Fix:** trust specific principal ARNs instead of the account root, and limit `sts:AssumeRole`
in identity policies to named roles.

## Admin policy (admin.json) used in the test steps

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
```
