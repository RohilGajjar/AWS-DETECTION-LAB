# Cloud Detection Lab: Detection-as-Code on AWS

A serverless detection and response pipeline for an AWS account. Real attacker techniques
are simulated with [Stratus Red Team](https://stratus-red-team.cloud), detected from
CloudTrail in near real time, mapped to MITRE ATT&CK, contained automatically, and alerted
by email. Everything is defined in Terraform and runs inside the AWS Free Tier.

## Architecture

```
 Attacker (Stratus Red Team)
          │  AWS API calls
          ▼
 ┌─────────────────┐     ┌──────────────────────┐     ┌───────────────────────┐
 │   CloudTrail    │────▶│ EventBridge rules (5)│────▶│ Lambda: detector.py   │
 │ multi-region,   │     │ coarse event filters │     │ • 10 detections       │
 │ log validation  │     └──────────────────────┘     │ • ATT&CK mapping      │
 └────────┬────────┘                                  │ • auto-containment    │
          │ archive                                   └─────┬───────────┬─────┘
          ▼                                                 │           │
 ┌─────────────────┐                                        ▼           ▼
 │ S3 (encrypted,  │                              SNS ─▶ email    Remediation API
 │ 14-day expiry)  │                                              (StartLogging,
 └─────────────────┘                                               UpdateAccessKey,
                                                                    RevokeSGIngress)
```

## Detection coverage

| Rule | Detection | MITRE ATT&CK | Auto-response | Stratus technique |
|---|---|---|---|---|
| CDL-001 | CloudTrail stopped / deleted / modified | T1562.008 | Restart logging (StopLogging) | `aws.defense-evasion.cloudtrail-stop`, `-delete`, `-event-selectors` |
| CDL-002 | Access key created for another user | T1098.001 | Deactivate key | `aws.persistence.iam-backdoor-user` |
| CDL-003 | New IAM user | T1136.003 | — | `aws.persistence.iam-create-admin-user` |
| CDL-004 | Admin policy attached | T1098.003 | — | `aws.persistence.iam-create-admin-user` |
| CDL-005 | Console password for another user | T1098 | — | `aws.persistence.iam-create-user-login-profile` |
| CDL-006 | Security group open to 0.0.0.0/0 | T1562.007 | Revoke rule | `aws.exfiltration.ec2-security-group-open-port-22-ingress` |
| CDL-007 | S3 Block Public Access removed | T1530 | — | manual test |
| CDL-008 | Bucket policy grants external/public access | T1537 | — | `aws.exfiltration.s3-backdoor-bucket-policy` |
| CDL-009 | Root console login | T1078.004 | — | manual test |
| CDL-010 | Console login without MFA | T1078.004 | — | `aws.initial-access.console-login-without-mfa` |

Response playbooks for every rule: [`docs/runbooks.md`](docs/runbooks.md).

## Results

Fill this in as you test. Detection latency = alert email time minus detonation time.

| Stratus technique | Detected? | Rule | Latency | Auto-response worked? | Notes |
|---|---|---|---|---|---|
| cloudtrail-stop | | CDL-001 | | | |
| cloudtrail-delete | | CDL-001 | | | |
| cloudtrail-event-selectors | | CDL-001 | | | |
| iam-backdoor-user | | CDL-002 | | | |
| iam-create-admin-user | | CDL-003/004 | | | |
| iam-create-user-login-profile | | CDL-005 | | | |
| ec2-security-group-open-port-22-ingress | | CDL-006 | | | |
| s3-backdoor-bucket-policy | | CDL-008 | | | |
| console-login-without-mfa | | CDL-010 | | | |

## Deploy

Prerequisites: an AWS account with an admin IAM user (not root), AWS CLI v2, Terraform ≥ 1.5,
Python 3.10+.

```bash
python -m unittest discover -s tests -v        # 14 offline tests, no AWS needed

cd terraform
cp terraform.tfvars.example terraform.tfvars   # set alert_email and protected_users
terraform init
terraform plan
terraform apply
# Confirm the SNS subscription email before testing.
```

Test:

```bash
./scripts/smoke_test.sh all                    # quick pipeline check
./scripts/run_stratus.sh                       # full attack simulation
```

Tear down:

```bash
stratus cleanup --all
cd terraform && terraform destroy
```

## Cost

Designed for $0: CloudTrail's first trail of management events is free, and Lambda, SNS,
and EventBridge usage here is a tiny fraction of their free allowances. S3 holds a few MB of
logs that expire after 14 days. Stratus techniques were chosen to avoid EC2 instances, NAT
gateways and EKS. Run `stratus cleanup` after every detonation.

## Design decisions and limitations

- **Why not GuardDuty?** GuardDuty is the right answer in production. Building detections by
  hand shows what it does underneath, and it's free.
- **Coarse filter, precise logic.** EventBridge patterns forward candidate events; Python
  decides. This keeps the rules readable and testable offline.
- **Region:** IAM and other global-service events reach EventBridge only in `us-east-1`, so
  the stack is deployed there. Attacks in other regions are logged by the multi-region trail
  but not alerted on. A production version would forward events from every region to a
  central bus.
- **Latency:** CloudTrail-to-EventBridge delivery usually takes a few minutes, so this is
  near-real-time, not real-time.
- **Self-lockout guard:** keys created for users in `protected_users` raise an alert but are
  never auto-disabled. That is also a blind spot an attacker could abuse.
- **Logging gap:** while a trail is stopped, events are not delivered. CDL-001 restarts
  logging automatically, but the gap remains and is noted in the runbook.
- **No data events:** S3 object reads aren't logged (that would cost money), so CDL-008 can't
  prove whether data was actually taken.

## Repo layout

```
terraform/   CloudTrail, S3, SNS, Lambda, EventBridge, IAM
lambda/      detector.py - detections, ATT&CK mapping, containment, alerting
tests/       offline unit tests with sample CloudTrail events
scripts/     smoke tests and Stratus Red Team runner
docs/        incident response runbooks
```
