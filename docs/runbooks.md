# Incident Response Runbooks

Every alert names a rule ID. Find it below and work through the four phases:
**Triage → Contain → Eradicate → Recover**. Record what you find in a ticket or notes file;
the timeline you build is the deliverable of an investigation.

Useful command for pulling the raw evidence (replace values):

```bash
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=StopLogging \
  --start-time 2026-11-26T00:00:00Z --max-results 20
```

To see everything one identity did:

```bash
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=Username,AttributeValue=<user-or-role-session> \
  --max-results 50 --query 'Events[].[EventTime,EventName,EventSource]' --output table
```

---

## CDL-001 · CloudTrail tampering (T1562.008)

**Why it matters:** attackers blind the defenders before doing anything noisy. Treat as a
precursor: something else is probably about to happen, or already did.

- **Triage:** Who called it (`userIdentity`)? From which IP and user agent? Is that identity
  expected to manage trails? Was this our trail or a different one?
- **Contain:** Confirm logging is back on: `aws cloudtrail get-trail-status --name <trail>`
  (`IsLogging: true`). If the caller is not a known admin, deactivate their access keys or
  revoke role sessions.
- **Eradicate:** Pull every event from that identity for the previous 24 hours. Look for
  CDL-002 to CDL-008 activity in the same window.
- **Recover:** Validate log integrity: `aws cloudtrail validate-logs --trail-arn <arn>
  --start-time <time>`. Note the logging gap in your timeline.

## CDL-002 · Access key created for another user (T1098.001)

**Why it matters:** a second long-lived key on someone else's account is quiet persistence.
The real owner never notices.

- **Triage:** Did the target user's owner request it? Is the caller an admin who does this
  for a living, or an unusual identity?
- **Contain:** The Lambda sets the key to `Inactive` unless the user is protected. Confirm:
  `aws iam list-access-keys --user-name <user>`.
- **Eradicate:** Delete the key. Check whether the key was used before it was disabled:
  `aws iam get-access-key-last-used --access-key-id <key>`.
- **Recover:** Rotate any credentials the caller could have touched. Review who holds
  `iam:CreateAccessKey`.

## CDL-003 · New IAM user (T1136.003)

- **Triage:** Is there a change request? Does the name look like a real person or service, or
  is it mimicking one (`backup-svc`, `admin2`)?
- **Contain:** If unapproved, attach an explicit deny-all policy before deleting so nothing
  can use it while you investigate.
- **Eradicate:** Delete keys, login profile, policies, then the user.
- **Recover:** Most environments should use SSO/roles, not new IAM users. Note it as a
  control gap.

## CDL-004 · Privileged policy attached (T1098.003)

- **Triage:** Which policy, to which principal? Admin rights granted outside change windows
  are high-confidence malicious.
- **Contain:** Detach the policy: `aws iam detach-user-policy --user-name <u> --policy-arn <p>`.
- **Eradicate:** Review what the principal did after the attach timestamp.
- **Recover:** Consider an SCP or permissions boundary that blocks attaching
  `AdministratorAccess` except by a break-glass role.

## CDL-005 · Console password for another user (T1098)

- **Triage:** Same questions as CDL-002, but for interactive access.
- **Contain:** `aws iam delete-login-profile --user-name <user>`.
- **Eradicate:** Look for `ConsoleLogin` events for that user after the profile was created.
- **Recover:** Require MFA for console access via an IAM policy condition.

## CDL-006 · Security group open to the internet (T1562.007)

- **Triage:** Which port? 22/3389/database ports to `0.0.0.0/0` are critical. Is anything
  actually running behind that group (`aws ec2 describe-network-interfaces
  --filters Name=group-id,Values=<sg>`)?
- **Contain:** The Lambda revokes the world-open rule. Confirm with `describe-security-groups`.
- **Eradicate:** If an instance was exposed, check its auth logs for logins during the window.
- **Recover:** Replace direct SSH with SSM Session Manager or a bastion with a fixed IP.

## CDL-007 / CDL-008 · S3 exposure (T1530 / T1537)

- **Triage:** Which bucket, and what's in it? Which principal was granted access (external
  account ID, or `*`)?
- **Contain:** `aws s3api delete-bucket-policy --bucket <b>` and re-enable Block Public Access:
  `aws s3api put-public-access-block --bucket <b> --public-access-block-configuration
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`.
- **Eradicate:** Turn on S3 data events or server access logs (if not already) to see whether
  objects were read during the exposure window. Note that without data events you cannot
  prove a negative. Say so in the report.
- **Recover:** Turn on account-level Block Public Access.

## CDL-009 / CDL-010 · Root login / login without MFA (T1078.004)

- **Triage:** Was it you? Check the source IP against your own. Unknown IP + no MFA = assume
  credential compromise.
- **Contain:** Reset the password, enable MFA, and deactivate the user's access keys. If the
  attacker reached a role from that login, use **Revoke active sessions** on the role in the
  IAM console.
- **Eradicate:** Review everything the identity did after login.
- **Recover:** Enforce MFA. Root should have MFA and no access keys at all.
