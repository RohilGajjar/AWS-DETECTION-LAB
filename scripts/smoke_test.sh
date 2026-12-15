#!/usr/bin/env bash
# Manual smoke tests - run these BEFORE Stratus Red Team to prove the pipeline works.
# Each test creates a harmless resource, triggers a detection, then cleans up.
#
# Usage:  ./scripts/smoke_test.sh sg      # open a test security group to the world
#         ./scripts/smoke_test.sh key     # backdoor access key on a throwaway user
#         ./scripts/smoke_test.sh all
set -euo pipefail

export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
WAIT=90   # CloudTrail -> EventBridge usually takes 1-5 minutes
PREFIX="cdl-smoke"

say() { printf '\n==> %s\n' "$*"; }

test_sg() {
  local vpc sg
  vpc=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true \
        --query 'Vpcs[0].VpcId' --output text)
  [[ "$vpc" == "None" ]] && { echo "No default VPC in $AWS_REGION"; return 1; }

  sg=$(aws ec2 create-security-group --group-name "$PREFIX-sg-$RANDOM" \
        --description "CDL smoke test" --vpc-id "$vpc" --query GroupId --output text)
  say "Created $sg - opening port 22 to 0.0.0.0/0 (expect CDL-006 alert + auto-revoke)"
  aws ec2 authorize-security-group-ingress --group-id "$sg" \
      --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null

  say "Waiting ${WAIT}s for the event to flow through..."
  sleep "$WAIT"
  say "Ingress rules now on $sg (empty = auto-remediation worked):"
  aws ec2 describe-security-groups --group-ids "$sg" \
      --query 'SecurityGroups[0].IpPermissions' --output json

  aws ec2 delete-security-group --group-id "$sg"
  say "Deleted $sg"
}

test_key() {
  local user="$PREFIX-victim" key
  aws iam create-user --user-name "$user" >/dev/null
  key=$(aws iam create-access-key --user-name "$user" \
        --query AccessKey.AccessKeyId --output text)
  say "Created key $key for $user (expect CDL-003 + CDL-002 alerts, key set Inactive)"

  say "Waiting ${WAIT}s..."
  sleep "$WAIT"
  aws iam list-access-keys --user-name "$user" \
      --query 'AccessKeyMetadata[].[AccessKeyId,Status]' --output table

  aws iam delete-access-key --user-name "$user" --access-key-id "$key"
  aws iam delete-user --user-name "$user"
  say "Deleted $user"
}

case "${1:-all}" in
  sg)  test_sg ;;
  key) test_key ;;
  all) test_sg; test_key ;;
  *)   echo "usage: $0 [sg|key|all]"; exit 1 ;;
esac
