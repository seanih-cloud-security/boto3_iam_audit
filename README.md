# AWS IAM Auditing Script

This project is a security-focused AWS IAM auditing tool built with **Python and boto3** that analyzes **inline and managed IAM policies** across users, groups, and roles to identify **overly permissive configurations** and least-privilege violations.

The project integrates **Amazon Bedrock (Claude Haiku 3.5)** to generate and simplify security insights and remediation recommendations based on real IAM policy data.

The focus is on **policy content analysis**, not permission simulation or access graph resolution.

---

## Key Features

- Full coverage of IAM entities:
  - Users
  - Groups
  - Roles
- Supports **both policy types**:
  - Inline policies
  - Managed policies (with correct version resolution)
- Detects common security risks:
  - Wildcard actions (`"*"` or `service:*`)
  - Wildcard resources (`"*"` or overly broad ARNs)
  - High-risk services (IAM, KMS, STS, Organizations, S3)
  - Privilege escalation indicators
- AI-generated insights using **Claude Haiku 3.5 (Amazon Bedrock)**:
  - Risk summaries
  - Security observations
  - Least-privilege recommendations
- Low-cost and safe to run:
  - Uses **read-only IAM APIs**
  - No infrastructure changes
  - No persistent resources created

---

## Bedrock Integration

The tool serializes normalized IAM policy data and submits it to **Amazon Bedrock** using the **Claude Haiku 3.5** model.

The model is used to:

- Summarize risk patterns
- Highlight security concerns
- Suggest remediation strategies

AI output is advisory and meant to **augment** (not replace) real security judgment and discretion.

---

## Permissions Required

The script requires read-only IAM permissions, such as:

- `iam:List*`
- `iam:Get*`

Bedrock access is required for AI analysis.

No write, modify, or delete permissions are used.
