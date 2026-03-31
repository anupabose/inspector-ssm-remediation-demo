#!/bin/bash
# remediate_by_tag.sh — Remediate Inspector findings for all instances matching a tag
# Usage: ./remediate_by_tag.sh <tag-key> <tag-value> [severity] [reboot-option]
set -euo pipefail

TAG_KEY="${1:?Usage: $0 <tag-key> <tag-value> [CRITICAL|HIGH|MEDIUM|LOW|NONE] [RebootIfNeeded|NoReboot]}"
TAG_VALUE="${2:?Usage: $0 <tag-key> <tag-value> [severity] [reboot-option]}"
SEVERITY="${3:-CRITICAL}"
REBOOT="${4:-RebootIfNeeded}"
S3_BUCKET="${S3_BUCKET:?Set S3_BUCKET env var to your override list bucket name}"

echo "=== Fleet Remediation: Inspector → SSM ==="
echo "Tag:       $TAG_KEY=$TAG_VALUE"
echo "Severity:  $SEVERITY"
echo "Reboot:    $REBOOT"
echo ""

# 1. Find instances by tag
echo "[1/3] Finding instances with tag $TAG_KEY=$TAG_VALUE..."
INSTANCES=$(aws ec2 describe-instances \
  --filters "Name=tag:${TAG_KEY},Values=${TAG_VALUE}" "Name=instance-state-name,Values=running" \
  --query "Reservations[*].Instances[*].InstanceId" --output text)

if [ -z "$INSTANCES" ]; then
  echo "No running instances found with tag $TAG_KEY=$TAG_VALUE"
  exit 0
fi

INSTANCE_COUNT=$(echo "$INSTANCES" | wc -w | tr -d ' ')
echo "  Found $INSTANCE_COUNT instance(s): $INSTANCES"

# 2. Verify SSM connectivity
echo "[2/3] Checking SSM connectivity..."
MANAGED=$(aws ssm describe-instance-information \
  --filters "Key=InstanceIds,Values=$(echo $INSTANCES | tr ' ' ',')" \
  --query "InstanceInformationList[?PingStatus=='Online'].InstanceId" --output text)

if [ -z "$MANAGED" ]; then
  echo "ERROR: No instances are SSM-managed"
  exit 1
fi
echo "  SSM-managed: $MANAGED"

# 3. Process each instance
echo "[3/3] Processing instances..."
echo ""

COMMAND_IDS=""
for INSTANCE_ID in $MANAGED; do
  echo "--- $INSTANCE_ID ---"

  # Pull findings
  FILTER="{
    \"resourceId\": [{\"comparison\": \"EQUALS\", \"value\": \"$INSTANCE_ID\"}],
    \"findingStatus\": [{\"comparison\": \"EQUALS\", \"value\": \"ACTIVE\"}],
    \"resourceType\": [{\"comparison\": \"EQUALS\", \"value\": \"AWS_EC2_INSTANCE\"}]"
  if [ "$SEVERITY" != "NONE" ]; then
    FILTER="$FILTER, \"severity\": [{\"comparison\": \"EQUALS\", \"value\": \"$SEVERITY\"}]"
  fi
  FILTER="$FILTER}"

  PACKAGES=$(aws inspector2 list-findings --filter-criteria "$FILTER" \
    --query "findings[*].packageVulnerabilityDetails.vulnerablePackages[*].name" \
    --output text 2>/dev/null | tr '\t' '\n' | sort -u | grep -v '^$' || true)

  if [ -z "$PACKAGES" ]; then
    echo "  No vulnerable packages found, skipping"
    continue
  fi

  PKG_COUNT=$(echo "$PACKAGES" | wc -l | tr -d ' ')
  echo "  $PKG_COUNT packages to patch"

  # Build and upload override list
  OVERRIDE_FILE="/tmp/override-${INSTANCE_ID}.yaml"
  echo "patches:" > "$OVERRIDE_FILE"
  echo "$PACKAGES" | while IFS= read -r pkg; do
    echo "  - id: '$pkg'" >> "$OVERRIDE_FILE"
  done
  S3_KEY="override-lists/${INSTANCE_ID}.yaml"
  aws s3 cp "$OVERRIDE_FILE" "s3://${S3_BUCKET}/${S3_KEY}" --quiet

  # Execute patch
  CMD_OUTPUT=$(aws ssm send-command \
    --document-name "AWS-RunPatchBaseline" \
    --instance-ids "$INSTANCE_ID" \
    --parameters "{
      \"Operation\": [\"Install\"],
      \"InstallOverrideList\": [\"s3://${S3_BUCKET}/${S3_KEY}\"],
      \"RebootOption\": [\"$REBOOT\"]
    }" --output json)

  CMD_ID=$(echo "$CMD_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['Command']['CommandId'])")
  echo "  ✓ Command: $CMD_ID"
  COMMAND_IDS="$COMMAND_IDS $CMD_ID"
done

# Summary
echo ""
echo "=== Remediation Initiated ==="
echo "Monitor commands:"
for cid in $COMMAND_IDS; do
  echo "  aws ssm list-command-invocations --command-id $cid --query \"CommandInvocations[*].{Instance:InstanceId,Status:Status}\" --output table"
done
