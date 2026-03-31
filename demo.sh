#!/bin/bash
# demo.sh — Interactive walkthrough of Inspector → SSM remediation
set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-1}"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

pause() {
  echo ""
  echo -e "${YELLOW}Press Enter to continue...${NC}"
  read -r
}

header() {
  echo ""
  echo -e "${CYAN}════════════════════════════════════════════════════════════${NC}"
  echo -e "${CYAN}  $1${NC}"
  echo -e "${CYAN}════════════════════════════════════════════════════════════${NC}"
  echo ""
}

run_cmd() {
  echo -e "${GREEN}\$ $1${NC}"
  eval "$1"
  echo ""
}

header "Inspector + SSM Vulnerability Remediation Demo"
echo "This demo walks through:"
echo "  1. Checking prerequisites (SSM-managed instances, Inspector enabled)"
echo "  2. Pulling vulnerability findings from Inspector"
echo "  3. Building a patch override list from findings"
echo "  4. Executing remediation via SSM RunPatchBaseline"
echo "  5. Verifying remediation"
pause

# ─── Step 1: Prerequisites ───
header "Step 1: Verify Prerequisites"

echo "Checking SSM-managed instances..."
run_cmd "aws ssm describe-instance-information --query \"InstanceInformationList[*].[InstanceId,PingStatus,PlatformType,PlatformName]\" --output table --region $REGION"

echo "Checking Inspector status..."
run_cmd "aws inspector2 batch-get-account-status --query \"accounts[0].{AccountId:accountId,Ec2Status:resourceState.ec2.status}\" --output table --region $REGION"
pause

# ─── Step 2: Pull Findings ───
header "Step 2: Pull Vulnerability Findings from Inspector"

echo "Fetching active EC2 findings summary..."
run_cmd "aws inspector2 list-findings \
  --filter-criteria '{\"resourceType\":[{\"comparison\":\"EQUALS\",\"value\":\"AWS_EC2_INSTANCE\"}],\"findingStatus\":[{\"comparison\":\"EQUALS\",\"value\":\"ACTIVE\"}]}' \
  --query \"findings[0:5].{Title:title,Severity:severity,Instance:resources[0].id,Status:status}\" \
  --output table --region $REGION"

echo ""
echo "Findings count by severity..."
run_cmd "aws inspector2 list-finding-aggregations \
  --aggregation-type SEVERITY \
  --query \"responses[*].{Severity:severityCounts}\" \
  --output json --region $REGION 2>/dev/null || echo '(Use list-findings with severity filter to count per severity)'"
pause

# ─── Step 3: Drill into a specific instance ───
header "Step 3: Inspect Findings for a Specific Instance"

echo -e "${YELLOW}Enter an instance ID to inspect (or press Enter to use the first SSM-managed instance):${NC}"
read -r TARGET_INSTANCE

if [ -z "$TARGET_INSTANCE" ]; then
  TARGET_INSTANCE=$(aws ssm describe-instance-information \
    --query "InstanceInformationList[0].InstanceId" --output text --region "$REGION" 2>/dev/null)
  echo "Using: $TARGET_INSTANCE"
fi

if [ "$TARGET_INSTANCE" = "None" ] || [ -z "$TARGET_INSTANCE" ]; then
  echo -e "${RED}No SSM-managed instances found. Exiting.${NC}"
  exit 1
fi

echo ""
echo "Findings for $TARGET_INSTANCE:"
run_cmd "aws inspector2 list-findings \
  --filter-criteria '{\"resourceId\":[{\"comparison\":\"EQUALS\",\"value\":\"$TARGET_INSTANCE\"}],\"findingStatus\":[{\"comparison\":\"EQUALS\",\"value\":\"ACTIVE\"}]}' \
  --query \"findings[*].{CVE:packageVulnerabilityDetails.vulnerabilityId,Severity:severity,Packages:packageVulnerabilityDetails.vulnerablePackages[*].name}\" \
  --output json --region $REGION"
pause

# ─── Step 4: Extract packages and build override list ───
header "Step 4: Build Patch Override List"

echo "Extracting vulnerable package names..."
PACKAGES=$(aws inspector2 list-findings \
  --filter-criteria "{\"resourceId\":[{\"comparison\":\"EQUALS\",\"value\":\"$TARGET_INSTANCE\"}],\"findingStatus\":[{\"comparison\":\"EQUALS\",\"value\":\"ACTIVE\"}]}" \
  --query "findings[*].packageVulnerabilityDetails.vulnerablePackages[*].name" \
  --output text --region "$REGION" 2>/dev/null | tr '\t' '\n' | sort -u | grep -v '^$' || true)

if [ -z "$PACKAGES" ]; then
  echo -e "${RED}No vulnerable packages found for $TARGET_INSTANCE${NC}"
  echo "This could mean:"
  echo "  - Inspector hasn't completed scanning yet"
  echo "  - All findings are already closed"
  echo "  - The instance has no package vulnerabilities"
  exit 0
fi

PKG_COUNT=$(echo "$PACKAGES" | wc -l | tr -d ' ')
echo -e "${GREEN}Found $PKG_COUNT vulnerable packages:${NC}"
echo "$PACKAGES" | sed 's/^/  - /'

OVERRIDE_FILE="/tmp/override-${TARGET_INSTANCE}.yaml"
echo "patches:" > "$OVERRIDE_FILE"
echo "$PACKAGES" | while IFS= read -r pkg; do
  echo "  - id: '$pkg'" >> "$OVERRIDE_FILE"
done

echo ""
echo "Generated override list ($OVERRIDE_FILE):"
run_cmd "cat $OVERRIDE_FILE"
pause

# ─── Step 5: Execute remediation ───
header "Step 5: Execute Remediation"

echo -e "${YELLOW}Choose reboot option:${NC}"
echo "  1) RebootIfNeeded (recommended)"
echo "  2) NoReboot"
read -rp "Choice [1]: " REBOOT_CHOICE
REBOOT_OPTION="RebootIfNeeded"
[ "$REBOOT_CHOICE" = "2" ] && REBOOT_OPTION="NoReboot"

echo ""
echo -e "${YELLOW}Enter S3 bucket for override list (S3_BUCKET env var or type bucket name):${NC}"
BUCKET="${S3_BUCKET:-}"
if [ -z "$BUCKET" ]; then
  read -rp "Bucket name: " BUCKET
fi

if [ -z "$BUCKET" ]; then
  echo -e "${RED}No S3 bucket specified. Exiting.${NC}"
  exit 1
fi

S3_KEY="override-lists/${TARGET_INSTANCE}.yaml"
echo "Uploading override list to s3://${BUCKET}/${S3_KEY}..."
run_cmd "aws s3 cp $OVERRIDE_FILE s3://${BUCKET}/${S3_KEY} --region $REGION"

echo "Executing AWS-RunPatchBaseline..."
CMD_OUTPUT=$(aws ssm send-command \
  --document-name "AWS-RunPatchBaseline" \
  --instance-ids "$TARGET_INSTANCE" \
  --parameters "{\"Operation\":[\"Install\"],\"InstallOverrideList\":[\"s3://${BUCKET}/${S3_KEY}\"],\"RebootOption\":[\"$REBOOT_OPTION\"]}" \
  --output json --region "$REGION")

CMD_ID=$(echo "$CMD_OUTPUT" | python3 -c "import sys,json; print(json.load(sys.stdin)['Command']['CommandId'])")
echo -e "${GREEN}✓ Command initiated: $CMD_ID${NC}"
pause

# ─── Step 6: Monitor ───
header "Step 6: Monitor Remediation"

echo "Polling command status..."
for i in $(seq 1 12); do
  sleep 10
  STATUS=$(aws ssm list-command-invocations \
    --command-id "$CMD_ID" \
    --query "CommandInvocations[0].Status" --output text --region "$REGION" 2>/dev/null || echo "Pending")

  echo "  [$((i*10))s] Status: $STATUS"

  case "$STATUS" in
    Success)
      echo ""
      echo -e "${GREEN}=== Remediation Successful ===${NC}"
      echo "Patched $PKG_COUNT packages on $TARGET_INSTANCE"
      echo ""
      echo "Inspector will re-scan and close findings shortly."
      echo "Check with:"
      echo "  aws inspector2 list-findings --filter-criteria '{\"resourceId\":[{\"comparison\":\"EQUALS\",\"value\":\"$TARGET_INSTANCE\"}],\"findingStatus\":[{\"comparison\":\"EQUALS\",\"value\":\"CLOSED\"}]}' --query 'findings[*].{CVE:packageVulnerabilityDetails.vulnerabilityId,Status:status}' --output table"
      exit 0 ;;
    Failed|TimedOut|Cancelled)
      echo ""
      echo -e "${RED}=== Remediation Failed ===${NC}"
      run_cmd "aws ssm list-command-invocations --command-id $CMD_ID --details --query \"CommandInvocations[0].CommandPlugins[0].{Status:Status,Output:Output}\" --output json --region $REGION"
      exit 1 ;;
  esac
done

echo ""
echo "Command still running. Monitor with:"
echo "  aws ssm list-command-invocations --command-id $CMD_ID --details --output table --region $REGION"
