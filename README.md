# Inspector + Systems Manager Vulnerability Remediation

Automated vulnerability remediation using Amazon Inspector findings and AWS Systems Manager — no Security Hub required.

## Architecture

```
Amazon Inspector → Findings → Lambda / CLI Scripts → S3 (Override List) → SSM RunPatchBaseline → EC2
```

```
┌──────────────┐     ┌──────────────┐     ┌─────────┐     ┌─────────────────────┐     ┌─────┐
│   Inspector   │────▶│ Lambda / CLI │────▶│   S3    │────▶│ AWS-RunPatchBaseline │────▶│ EC2 │
│  (Findings)   │     │  (Extract &  │     │(Override│     │   (Install patches)  │     │     │
│               │     │  Build List) │     │  List)  │     │                     │     │     │
└──────────────┘     └──────────────┘     └─────────┘     └─────────────────────┘     └─────┘
                                                                                         │
                                                                                         ▼
                                                                              Inspector re-scans
                                                                              & closes findings
```

## Components

| File | Purpose |
|------|---------|
| `infra.yaml` | CloudFormation template — S3 bucket, Lambda, IAM roles, EventBridge rule |
| `demo.sh` | Interactive CLI walkthrough — step-by-step guided demo |
| `remediate.sh` | Single-instance remediation script |
| `remediate_by_tag.sh` | Tag-based fleet remediation script |

## Prerequisites

- AWS CLI configured with appropriate credentials
- Amazon Inspector enabled and scanning EC2 instances
- EC2 instances managed by Systems Manager (SSM Agent running, instance profile attached)
- EC2 instances tagged for targeting (e.g., `Environment=Test`)

## Quick Start

### Option 1: Interactive Demo

```bash
./demo.sh
```

Walks through each step interactively:
1. Verifies SSM-managed instances and Inspector status
2. Pulls active findings
3. Lets you pick an instance to inspect
4. Extracts vulnerable packages and builds override YAML
5. Uploads to S3 and executes `AWS-RunPatchBaseline`
6. Polls and shows completion status

### Option 2: Automated Infrastructure (CloudFormation)

```bash
aws cloudformation deploy \
  --template-file infra.yaml \
  --stack-name inspector-ssm-remediation \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TargetTagKey=Environment \
    TargetTagValue=Test \
    SeverityFilter=CRITICAL,HIGH
```

Deploys a Lambda you can invoke on-demand or trigger automatically via EventBridge when Inspector finds new CRITICAL/HIGH vulnerabilities.

```bash
# Manual invocation
aws lambda invoke \
  --function-name inspector-ssm-remediation \
  --payload '{"severity":"CRITICAL","tag_key":"Environment","tag_value":"Test","reboot":"RebootIfNeeded"}' \
  --cli-binary-format raw-in-base64-out \
  output.json
```

> The EventBridge rule is deployed **DISABLED** by default. Enable it when ready for auto-remediation.

### Option 3: CLI Scripts

```bash
export S3_BUCKET="inspector-remediation-overrides-<account-id>"

# Single instance
./remediate.sh i-0abc123def456 CRITICAL RebootIfNeeded

# All instances matching a tag
./remediate_by_tag.sh Environment Test CRITICAL NoReboot
```

## How It Works

1. **Pull findings** — Queries Inspector for active package vulnerability findings on EC2 instances
2. **Extract packages** — Parses `packageVulnerabilityDetails.vulnerablePackages` from each finding
3. **Build override list** — Creates a YAML file listing only the affected packages
4. **Upload to S3** — Stores the override list where SSM can access it
5. **Execute patching** — Runs `AWS-RunPatchBaseline` with the override list, patching only vulnerable packages
6. **Auto-close** — Inspector re-scans and closes remediated findings automatically

## Script Usage

### `remediate.sh`

```
Usage: ./remediate.sh <instance-id> [severity] [reboot-option]

  instance-id    EC2 instance ID (required)
  severity       CRITICAL | HIGH | MEDIUM | LOW | NONE (default: CRITICAL)
  reboot-option  RebootIfNeeded | NoReboot (default: RebootIfNeeded)

Environment:
  S3_BUCKET      S3 bucket name for override lists (required)
```

### `remediate_by_tag.sh`

```
Usage: ./remediate_by_tag.sh <tag-key> <tag-value> [severity] [reboot-option]

  tag-key        EC2 tag key (required)
  tag-value      EC2 tag value (required)
  severity       CRITICAL | HIGH | MEDIUM | LOW | NONE (default: CRITICAL)
  reboot-option  RebootIfNeeded | NoReboot (default: RebootIfNeeded)

Environment:
  S3_BUCKET      S3 bucket name for override lists (required)
```

## CloudFormation Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `SeverityFilter` | `CRITICAL,HIGH` | Comma-separated Inspector severities to remediate |
| `TargetTagKey` | `Environment` | Tag key for targeting EC2 instances |
| `TargetTagValue` | `Test` | Tag value for targeting EC2 instances |

## CloudFormation Resources Created

| Resource | Purpose |
|----------|---------|
| S3 Bucket | Stores patch override lists (7-day auto-cleanup) |
| Lambda Function | Pulls Inspector findings, builds override lists, triggers SSM |
| IAM Role | Lambda execution role with Inspector, SSM, EC2, S3 permissions |
| EventBridge Rule | Triggers Lambda on new Inspector findings (disabled by default) |

## Limitations

- Linux EC2 instances only
- Package Vulnerability findings only (not Network Reachability or ECR container images)
- Inspector re-scan may take minutes to close remediated findings
- Kernel patches require reboot to take effect — use `RebootIfNeeded`
- One tag key/value pair per execution

## Cleanup

```bash
# Delete CloudFormation stack
aws cloudformation delete-stack --stack-name inspector-ssm-remediation

# Empty and delete S3 bucket (if needed)
aws s3 rb s3://inspector-remediation-overrides-<account-id> --force
```

## References

- [Automate vulnerability management — Part 1 (Security Hub approach)](https://aws.amazon.com/blogs/mt/automate-vulnerability-management-and-remediation-in-aws-using-amazon-inspector-and-aws-systems-manager-part-1/)
- [Automate vulnerability management — Part 2 (Systems Manager approach)](https://aws.amazon.com/blogs/mt/automate-vulnerability-management-and-remediation-in-aws-using-amazon-inspector-and-aws-systems-manager-part-2/)
- [AWS-RunPatchBaseline documentation](https://docs.aws.amazon.com/systems-manager/latest/userguide/patch-manager-about-aws-runpatchbaseline.html)
- [Patch install override list](https://docs.aws.amazon.com/systems-manager/latest/userguide/override-list-scenario.html)

## License

MIT
