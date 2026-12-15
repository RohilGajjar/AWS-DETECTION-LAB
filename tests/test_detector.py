"""
Offline unit tests for the detection Lambda.

Run from the repo root:
    python -m unittest discover -s tests -v

No AWS account or credentials are needed: boto3 clients are replaced with
fakes that record the calls the Lambda would have made.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

import detector  # noqa: E402

ACCOUNT = "111122223333"


class FakeClient:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def _record(**kwargs):
            self.calls.append((name, kwargs))
            return {}
        return _record


def admin_identity(name="omen-admin"):
    return {"type": "IAMUser", "userName": name,
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}"}


def event(detail):
    base = {
        "eventTime": "2026-11-26T20:00:00Z",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.10",
        "userAgent": "stratus-red-team",
        "eventID": "test-event",
        "userIdentity": admin_identity(),
    }
    base.update(detail)
    return {"detail-type": "AWS API Call via CloudTrail", "detail": base}


class DetectorTests(unittest.TestCase):
    def setUp(self):
        self.fakes = {n: FakeClient() for n in ("sns", "iam", "ec2", "cloudtrail")}
        detector._clients.clear()
        detector._clients.update(self.fakes)
        os.environ.update({
            "SNS_TOPIC_ARN": f"arn:aws:sns:us-east-1:{ACCOUNT}:alerts",
            "AUTO_REMEDIATE": "true",
            "PROTECTED_USERS": "omen-admin",
            "ACCOUNT_ID": ACCOUNT,
        })

    def published(self):
        return [c for c in self.fakes["sns"].calls if c[0] == "publish"]

    # -- CloudTrail tampering ------------------------------------------------
    def test_stop_logging_is_detected_and_restarted(self):
        result = detector.handler(event({
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "requestParameters": {"name": "stratus-trail"},
        }), None)
        self.assertEqual(result["findings"], 1)
        self.assertIn(("start_logging", {"Name": "stratus-trail"}), self.fakes["cloudtrail"].calls)
        self.assertIn("T1562.008", self.published()[0][1]["Message"])

    def test_remediation_skipped_when_disabled(self):
        os.environ["AUTO_REMEDIATE"] = "false"
        detector.handler(event({
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "requestParameters": {"name": "t"},
        }), None)
        self.assertEqual(self.fakes["cloudtrail"].calls, [])
        self.assertIn("AUTO_REMEDIATE off", self.published()[0][1]["Message"])

    # -- IAM persistence -----------------------------------------------------
    def test_access_key_for_other_user_is_disabled(self):
        detector.handler(event({
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "requestParameters": {"userName": "victim"},
            "responseElements": {"accessKey": {"accessKeyId": "AKIATEST", "userName": "victim"}},
        }), None)
        self.assertIn(("update_access_key",
                       {"UserName": "victim", "AccessKeyId": "AKIATEST", "Status": "Inactive"}),
                      self.fakes["iam"].calls)

    def test_own_access_key_is_ignored(self):
        result = detector.handler(event({
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "requestParameters": {"userName": "omen-admin"},
            "responseElements": {"accessKey": {"accessKeyId": "AKIAOWN"}},
        }), None)
        self.assertEqual(result["findings"], 0)

    def test_protected_user_key_alerts_but_is_not_disabled(self):
        evt = event({
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "requestParameters": {"userName": "omen-admin"},
            "responseElements": {"accessKey": {"accessKeyId": "AKIAADMIN"}},
        })
        evt["detail"]["userIdentity"] = {"type": "Root", "arn": f"arn:aws:iam::{ACCOUNT}:root"}
        result = detector.handler(evt, None)
        self.assertEqual(result["findings"], 1)
        self.assertEqual(self.fakes["iam"].calls, [])

    def test_admin_policy_attach(self):
        result = detector.handler(event({
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachUserPolicy",
            "requestParameters": {"userName": "evil",
                                  "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        }), None)
        self.assertEqual(result["findings"], 1)
        self.assertIn("T1098.003", self.published()[0][1]["Message"])

    def test_non_admin_policy_ignored(self):
        result = detector.handler(event({
            "eventSource": "iam.amazonaws.com",
            "eventName": "AttachUserPolicy",
            "requestParameters": {"userName": "dev",
                                  "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
        }), None)
        self.assertEqual(result["findings"], 0)

    # -- Network ---------------------------------------------------------------
    def test_world_open_security_group_is_revoked(self):
        detector.handler(event({
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-123",
                "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                                             "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]},
            },
            "responseElements": {"_return": True, "securityGroupRuleSet": {"items": [
                {"securityGroupRuleId": "sgr-open", "cidrIpv4": "0.0.0.0/0"},
            ]}},
        }), None)
        self.assertIn(("revoke_security_group_ingress",
                       {"GroupId": "sg-123", "SecurityGroupRuleIds": ["sgr-open"]}),
                      self.fakes["ec2"].calls)

    def test_private_cidr_ignored(self):
        result = detector.handler(event({
            "eventSource": "ec2.amazonaws.com",
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {"groupId": "sg-1", "ipPermissions": {"items": [
                {"ipRanges": {"items": [{"cidrIp": "10.0.0.0/16"}]}}]}},
        }), None)
        self.assertEqual(result["findings"], 0)

    # -- S3 --------------------------------------------------------------------
    def test_cross_account_bucket_policy(self):
        result = detector.handler(event({
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutBucketPolicy",
            "requestParameters": {"bucketName": "data", "bucketPolicy": {
                "Statement": [{"Effect": "Allow",
                               "Principal": {"AWS": "arn:aws:iam::193672423079:root"},
                               "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data/*"}]}},
        }), None)
        self.assertEqual(result["findings"], 1)
        self.assertIn("193672423079", self.published()[0][1]["Message"])

    def test_same_account_bucket_policy_ignored(self):
        result = detector.handler(event({
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutBucketPolicy",
            "requestParameters": {"bucketName": "logs", "bucketPolicy": {
                "Statement": [{"Effect": "Allow",
                               "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}}]}},
        }), None)
        self.assertEqual(result["findings"], 0)

    # -- Sign-in ---------------------------------------------------------------
    def test_console_login_without_mfa(self):
        evt = event({
            "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin",
            "responseElements": {"ConsoleLogin": "Success"},
            "additionalEventData": {"MFAUsed": "No"},
        })
        evt["detail-type"] = "AWS Console Sign In via CloudTrail"
        self.assertEqual(detector.handler(evt, None)["findings"], 1)

    def test_failed_call_is_low_and_not_remediated(self):
        detector.handler(event({
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "errorCode": "AccessDenied",
            "requestParameters": {"name": "t"},
        }), None)
        self.assertEqual(self.fakes["cloudtrail"].calls, [])
        self.assertTrue(self.published()[0][1]["Subject"].startswith("[LOW]"))

    def test_unrelated_event_is_ignored(self):
        result = detector.handler(event({"eventSource": "s3.amazonaws.com",
                                          "eventName": "ListBuckets"}), None)
        self.assertEqual(result["findings"], 0)


if __name__ == "__main__":
    unittest.main()
