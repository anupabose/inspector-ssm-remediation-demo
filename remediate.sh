#!/bin/bash
# remediate.sh — Remediate Inspector findings for a single EC2 instance
# Usage: ./remediate.sh <instance-id> [severity] [reboot-option]
set -euo pipefail

INSTANCE_ID="${1:?Usage: $0 <instance-id> [CRITICAL|HIGH|MEDIUM|LOW|NONE] [RebootIfNeeded|NoReboot]}"
SEVERITY="${2:-CRITICAL}"
REBOOT="${3:-RebootIfNeeded}"
S3_BUCKET="${S3_BUCKET:?Set S3_BUCKET env var to your override list bucket name}"

echo "=== Inspector → SSM Remediation ==="
echo "Instance:  $INSTANCE_ID"
echo "Severity:  $SEVERITY"
echo "Reboot:    $REBOOT"
echo "S3 Bucket: $S3_BUCKET"
echo ""

# 1. Verify instance is SSM-managed
echo "[1/5] Checking SSM connectivity..."
SSM_STATUS=$(aws ssm describe-instance-information \
  --filters "Key=InstanceIds,Values=$INSTANCE_ID" \
  --query "InstanceInformationList[0].PingStatus" --output text 2>/dev/null || echo "None")

if [ "$SSM_STATUS" != "Online" ]; then
  echo "ERROR: Instance $INSTANCE_ID is not SSM-managed (status: $SSM_STATUS)"
  exit 1
fi
echo "  ✓ Instance is Online"

# 2. Pull Inspector findings
echo "[2/5] Pulling Inspector findings..."
FILTER="{
  \"resourceId\": [{\"comparison\": \"EQUALS\", \"value\": \"$INSTANCE_ID\"}],
  \"findingStatus\": [{\"comparison\": \"EQUALS\", \"value\": \"ACTIVE\"}],
  \"resourceType\": [{\"comparison\": \"EQUALS\", \"value\": \"AWS_EC2_INSTANCE\"}]"

if [ "$SEVERITY" != "NONE" ]; then
  FILTER="$FILTER, \"severity\": [{\"comparison\": \"EQUALS\", \"value\": \"$SEVERITY\"}]"
fi
FILTER="$FILTER}"

FINDINGS=$(aws inspector2 list-findings --filter-criteria "$FILTER" --output json)
FINDING_COUNT=$(echo "$FINDINGS" | python3 -c "import sys,json; print(len(json.load(sys.stdin).get('findings',[])))")

echo "  Found $FINDING_COUNT active findings"

if [ "$FINDING_COUNT" -eq 0 ]; then
  echo "No findings to remediate. Done."
  exit 0
fi

# 3. Extract vulnerable packages
echo "[3/5] Extracting vulnerable packages..."
PACKAGES=$(echo "$FINDINGS" | python3 -c "
import sys, json
findings = json.load(sys.stdin).get('findings', [])
pkgs = set()
for f in findings:
    for p in f.get('packageVulnerabilityDetails', {}).get('vulnerablePackages', []):
        if p.get('name'):
            pkgs.add(p['name'])
for p in sorted(pkgs):
    print(p)
")

PKG_COUNT=$(echo "$PACKAGES" | wc -l | tr -d ' ')
echo "  $PKG_COUNT unique packages to patch:"
echo "$PACKAGES" | sed 's/^/    - /'

# 4. Build override list and upload to S3
echo "[4/5] Building override list → S3..."
OVERRIDE_FILE="/tmp/override-${INSTANCE_ID}.yaml"
echo "patches:" > "$OVERRIDE_FILE"
echo "$PACKAGES" | while IFS= read -r pkg; do
  echo "  - id: '$pkg'" >> "$OVERRIDE_FILE"
done

S3_KEY="override-lists/${INSTANCE_ID}.yaml"
aws s3 cp "$OVERRIDE_FILE" "s3://${S3_BUCKET}/${S3_KEY}" --quiet
echo "  ✓ Uploaded to s3://${S3_BUCKET}/${S3_KEY}"

# 5. Execute SSM RunPatchBaseline
echo "[5/5] Executing AWS-RunPatchBaseline..."
CMD_OUTPUT=$(aws ssm send-command \
  --document-name "AWS-RunPatchBaseline" \
  --instance-ids "$INSTANCE_ID" \
  --parameters "{
    \"Operation\": [\"Install\"],
    \"InstallOverrideList\": [\"s3://${S3_BUCKET}/${S3_KEY}\"],
    \"RebootOption\": [\"$REBOOT\"]
  }" --output json)

CMD_ID=$(echo "$CMD_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['Command']['CommandId'])")
echo "  ✓ Command ID: $CMD_ID"

# Wait and poll status
echo ""
echo "Waiting for completion..."
for i in $(seq 1 20); do
  sleep 15
  STATUS=$(aws ssm list-command-invocations \
    --command-id "$CMD_ID" \
    --query "CommandInvocations[0].Status" --output text 2>/dev/null || echo "Pending")

  echo "  [$((i*15))s] Status: $STATUS"

  case "$STATUS" in
    Success)
      echo ""
      echo "=== Remediation Complete ==="
      echo "Patched $PKG_COUNT packages on $INSTANCE_ID"
      echo "Inspector will close findings after re-scan (may take a few minutes)"
      exit 0 ;;
    Failed|TimedOut|Cancelled)
      echo ""
      echo "=== Remediation Failed ==="
      aws ssm list-command-invocations --command-id "$CMD_ID" --details \
        --query "CommandInvocations[0].CommandPlugins[0].{Status:Status,Output:Output}" --output json
      exit 1 ;;
  esac
done

echo "Command still running after 5 minutes. Check SSM console for command: $CMD_ID"
