"""
Cloud Detection Lab - detection and response Lambda.

Receives CloudTrail events from EventBridge, decides whether the event is
suspicious, maps it to MITRE ATT&CK, optionally contains the threat, and
publishes an alert to SNS.

Environment variables
---------------------
SNS_TOPIC_ARN     Topic that receives alerts (required)
AUTO_REMEDIATE    "true" to run containment actions, anything else = alert only
PROTECTED_USERS   Comma-separated IAM user names whose access keys are never
                  auto-disabled (your own admin user, so you don't lock yourself out)
ACCOUNT_ID        This AWS account ID (used to spot cross-account bucket policies)
"""

import json
import logging
import os

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
ADMIN_POLICY_MARKERS = ("AdministratorAccess", "IAMFullAccess", "PowerUserAccess")

_clients = {}


def client(name):
    """Lazily create boto3 clients so unit tests can swap them out."""
    if name not in _clients:
        _clients[name] = boto3.client(name)
    return _clients[name]


def env_flag(name):
    return os.environ.get(name, "").strip().lower() == "true"


def protected_users():
    raw = os.environ.get("PROTECTED_USERS", "")
    return {u.strip() for u in raw.split(",") if u.strip()}


# --------------------------------------------------------------------------
# Helpers for reading CloudTrail records
# --------------------------------------------------------------------------

def actor(detail):
    """Return a short, human-readable description of who made the call."""
    ident = detail.get("userIdentity", {}) or {}
    kind = ident.get("type", "Unknown")
    if kind == "Root":
        return "ROOT"
    if kind == "IAMUser":
        return ident.get("userName", ident.get("arn", "unknown-user"))
    if kind == "AssumedRole":
        return ident.get("arn", "unknown-role")
    return ident.get("arn", kind)


def actor_username(detail):
    ident = detail.get("userIdentity", {}) or {}
    if ident.get("type") == "IAMUser":
        return ident.get("userName")
    return None


def finding(rule_id, title, severity, mitre, description, remediation=None):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "mitre": mitre,
        "description": description,
        "remediation": remediation,  # (callable, human-readable label) or None
    }


# --------------------------------------------------------------------------
# Detections - each returns a finding dict or None
# --------------------------------------------------------------------------

def detect_cloudtrail_tampering(detail):
    name = detail.get("eventName")
    if name not in {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}:
        return None
    params = detail.get("requestParameters") or {}
    trail = params.get("name") or params.get("trailName") or "unknown"

    remediation = None
    if name == "StopLogging":
        def _restart():
            client("cloudtrail").start_logging(Name=trail)
            return f"Restarted logging on trail '{trail}'"
        remediation = (_restart, "StartLogging on the affected trail")

    return finding(
        "CDL-001",
        f"CloudTrail tampering: {name}",
        "HIGH",
        "T1562.008 Impair Defenses: Disable or Modify Cloud Logs",
        f"{actor(detail)} called {name} on trail '{trail}'.",
        remediation,
    )


def detect_access_key_for_other_user(detail):
    if detail.get("eventName") != "CreateAccessKey":
        return None
    target = (detail.get("requestParameters") or {}).get("userName")
    caller = actor_username(detail)
    # A user creating their own key is normal; creating one for someone else
    # is a classic persistence move (backdooring another identity).
    if not target or target == caller:
        return None

    key = ((detail.get("responseElements") or {}).get("accessKey") or {}).get("accessKeyId")
    remediation = None
    if key and target not in protected_users():
        def _disable():
            client("iam").update_access_key(UserName=target, AccessKeyId=key, Status="Inactive")
            return f"Deactivated access key {key} on user '{target}'"
        remediation = (_disable, "Deactivate the new access key")

    return finding(
        "CDL-002",
        "Access key created for a different IAM user",
        "HIGH",
        "T1098.001 Account Manipulation: Additional Cloud Credentials",
        f"{actor(detail)} created access key {key or '?'} for user '{target}'.",
        remediation,
    )


def detect_new_iam_user(detail):
    if detail.get("eventName") != "CreateUser":
        return None
    target = (detail.get("requestParameters") or {}).get("userName", "unknown")
    return finding(
        "CDL-003",
        "New IAM user created",
        "MEDIUM",
        "T1136.003 Create Account: Cloud Account",
        f"{actor(detail)} created IAM user '{target}'.",
    )


def detect_admin_policy_attach(detail):
    name = detail.get("eventName")
    if name not in {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"}:
        return None
    params = detail.get("requestParameters") or {}
    policy = params.get("policyArn", "")
    if not any(marker in policy for marker in ADMIN_POLICY_MARKERS):
        return None
    principal = params.get("userName") or params.get("roleName") or params.get("groupName") or "unknown"
    return finding(
        "CDL-004",
        "Privileged policy attached",
        "HIGH",
        "T1098.003 Account Manipulation: Additional Cloud Roles",
        f"{actor(detail)} attached {policy} to '{principal}' via {name}.",
    )


def detect_login_profile_for_other_user(detail):
    if detail.get("eventName") != "CreateLoginProfile":
        return None
    target = (detail.get("requestParameters") or {}).get("userName")
    if not target or target == actor_username(detail):
        return None
    return finding(
        "CDL-005",
        "Console password created for a different IAM user",
        "HIGH",
        "T1098 Account Manipulation",
        f"{actor(detail)} gave user '{target}' a console password.",
    )


def _open_rule_ids(detail):
    """Security-group rule IDs that were just opened to the whole internet."""
    items = (((detail.get("responseElements") or {}).get("securityGroupRuleSet") or {}).get("items")) or []
    ids = []
    for rule in items:
        if rule.get("cidrIpv4") in OPEN_CIDRS or rule.get("cidrIpv6") in OPEN_CIDRS:
            if rule.get("securityGroupRuleId"):
                ids.append(rule["securityGroupRuleId"])
    return ids


def detect_open_security_group(detail):
    if detail.get("eventName") != "AuthorizeSecurityGroupIngress":
        return None
    params = detail.get("requestParameters") or {}
    blob = json.dumps(params)
    if not any(cidr in blob for cidr in OPEN_CIDRS):
        return None

    group = params.get("groupId", "unknown")
    rule_ids = _open_rule_ids(detail)
    remediation = None
    if rule_ids and group != "unknown":
        def _revoke():
            client("ec2").revoke_security_group_ingress(GroupId=group, SecurityGroupRuleIds=rule_ids)
            return f"Revoked {len(rule_ids)} world-open rule(s) on {group}"
        remediation = (_revoke, "Revoke the world-open ingress rule(s)")

    return finding(
        "CDL-006",
        "Security group opened to the internet",
        "HIGH",
        "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall",
        f"{actor(detail)} allowed ingress from 0.0.0.0/0 or ::/0 on {group}.",
        remediation,
    )


def _policy_principals(policy):
    """Yield every principal string from an S3 bucket policy document."""
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except json.JSONDecodeError:
            return
    for stmt in (policy or {}).get("Statement", []) or []:
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        if principal == "*":
            yield "*"
        elif isinstance(principal, dict):
            for value in principal.values():
                values = value if isinstance(value, list) else [value]
                for v in values:
                    yield str(v)


def detect_bucket_exposure(detail):
    name = detail.get("eventName")
    params = detail.get("requestParameters") or {}
    bucket = params.get("bucketName", "unknown")

    if name == "DeleteBucketPublicAccessBlock":
        return finding(
            "CDL-007",
            "S3 Block Public Access removed",
            "MEDIUM",
            "T1530 Data from Cloud Storage",
            f"{actor(detail)} removed Block Public Access from bucket '{bucket}'.",
        )

    if name != "PutBucketPolicy":
        return None

    own = os.environ.get("ACCOUNT_ID", "")
    risky = []
    for p in _policy_principals(params.get("bucketPolicy")):
        if p == "*":
            risky.append("everyone (*)")
        elif own and own not in p:
            risky.append(p)
    if not risky:
        return None

    return finding(
        "CDL-008",
        "S3 bucket shared outside the account",
        "HIGH",
        "T1537 Transfer Data to Cloud Account",
        f"{actor(detail)} set a policy on '{bucket}' granting access to: {', '.join(risky)}.",
    )


def detect_console_login(detail):
    if detail.get("eventName") != "ConsoleLogin":
        return None
    if ((detail.get("responseElements") or {}).get("ConsoleLogin")) != "Success":
        return None
    who = actor(detail)
    mfa = (detail.get("additionalEventData") or {}).get("MFAUsed", "Unknown")
    if who == "ROOT":
        return finding(
            "CDL-009",
            "Root user console login",
            "HIGH" if mfa != "Yes" else "MEDIUM",
            "T1078.004 Valid Accounts: Cloud Accounts",
            f"Root signed in to the console from {detail.get('sourceIPAddress')} (MFA: {mfa}).",
        )
    if mfa == "No":
        return finding(
            "CDL-010",
            "Console login without MFA",
            "MEDIUM",
            "T1078.004 Valid Accounts: Cloud Accounts",
            f"{who} signed in from {detail.get('sourceIPAddress')} without MFA.",
        )
    return None


DETECTIONS = [
    detect_cloudtrail_tampering,
    detect_access_key_for_other_user,
    detect_new_iam_user,
    detect_admin_policy_attach,
    detect_login_profile_for_other_user,
    detect_open_security_group,
    detect_bucket_exposure,
    detect_console_login,
]


# --------------------------------------------------------------------------
# Alerting
# --------------------------------------------------------------------------

def format_alert(f, detail, action_taken):
    lines = [
        f"[{f['severity']}] {f['title']}  ({f['rule_id']})",
        "",
        f"What happened : {f['description']}",
        f"MITRE ATT&CK  : {f['mitre']}",
        f"Event         : {detail.get('eventSource')} / {detail.get('eventName')}",
        f"Time (UTC)    : {detail.get('eventTime')}",
        f"Region        : {detail.get('awsRegion')}",
        f"Source IP     : {detail.get('sourceIPAddress')}",
        f"User agent    : {detail.get('userAgent')}",
        f"Event ID      : {detail.get('eventID')}",
        "",
        f"Response      : {action_taken}",
        "",
        "Next step: follow the runbook for this rule ID in docs/runbooks.md",
    ]
    return "\n".join(lines)


def publish(subject, message):
    topic = os.environ.get("SNS_TOPIC_ARN")
    if not topic:
        logger.warning("SNS_TOPIC_ARN not set; alert only logged")
        return
    client("sns").publish(TopicArn=topic, Subject=subject[:100], Message=message)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def evaluate(detail):
    """Run every detection; return the list of findings (pure, no side effects)."""
    results = []
    for rule in DETECTIONS:
        try:
            f = rule(detail)
        except Exception:  # one broken rule must not hide the others
            logger.exception("Detection %s failed", rule.__name__)
            continue
        if f:
            results.append(f)
    return results


def handler(event, context):
    detail = event.get("detail") or {}
    findings = evaluate(detail)

    if not findings:
        logger.info(json.dumps({"result": "no_match", "eventName": detail.get("eventName")}))
        return {"findings": 0}

    failed_call = detail.get("errorCode")
    for f in findings:
        if failed_call:
            # The API call was denied, so nothing changed - lower severity, no containment.
            f["severity"] = "LOW"
            action = f"None - the call failed ({failed_call}). Investigate the attempt."
        elif f["remediation"] and env_flag("AUTO_REMEDIATE"):
            fn, label = f["remediation"]
            try:
                action = fn()
            except Exception as exc:
                logger.exception("Remediation failed")
                action = f"Auto-remediation FAILED ({label}): {exc}"
        elif f["remediation"]:
            action = f"Alert only (AUTO_REMEDIATE off). Suggested: {f['remediation'][1]}"
        else:
            action = "Alert only - manual triage required."

        message = format_alert(f, detail, action)
        logger.info(json.dumps({
            "result": "finding",
            "rule_id": f["rule_id"],
            "severity": f["severity"],
            "mitre": f["mitre"],
            "eventID": detail.get("eventID"),
            "action": action,
        }))
        publish(f"[{f['severity']}] {f['title']}", message)

    return {"findings": len(findings)}
