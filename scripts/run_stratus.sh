#!/usr/bin/env bash
# Detonate the Stratus Red Team techniques this lab detects, one at a time,
# then always clean up. Only API-level techniques are listed: none of them
# launch EC2 instances or EKS clusters, so they stay inside free usage.
#
# Usage:  ./scripts/run_stratus.sh                     # all techniques
#         ./scripts/run_stratus.sh aws.defense-evasion.cloudtrail-stop
set -uo pipefail

export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
WAIT=180

TECHNIQUES=(
  aws.defense-evasion.cloudtrail-stop          # CDL-001  T1562.008
  aws.defense-evasion.cloudtrail-delete        # CDL-001  T1562.008
  aws.defense-evasion.cloudtrail-event-selectors # CDL-001 T1562.008
  aws.persistence.iam-backdoor-user            # CDL-002  T1098.001
  aws.persistence.iam-create-admin-user        # CDL-003/004  T1136.003, T1098.003
  aws.persistence.iam-create-user-login-profile # CDL-005 T1098
  aws.exfiltration.ec2-security-group-open-port-22-ingress  # CDL-006 T1562.007
  aws.exfiltration.s3-backdoor-bucket-policy   # CDL-008  T1537
  aws.initial-access.console-login-without-mfa # CDL-010  T1078.004
)

if [[ $# -gt 0 ]]; then TECHNIQUES=("$@"); fi

for t in "${TECHNIQUES[@]}"; do
  echo
  echo "=================================================================="
  echo " $t"
  echo "=================================================================="
  start=$(date -u +%FT%TZ)

  if stratus detonate "$t"; then
    echo "Detonated at $start. Waiting ${WAIT}s for the alert..."
    sleep "$WAIT"
  else
    echo "!! detonation failed - see output above"
  fi

  stratus cleanup "$t" || echo "!! cleanup failed - run 'stratus cleanup $t' manually"
  echo "$t,$start" >> stratus_results.csv
done

echo
echo "Done. Check your inbox and CloudWatch Logs, then record results in README.md."
echo "Leftovers check:  stratus status"
