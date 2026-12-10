# Cloud perimeter defense automation standard

_Last updated: 2026-12-10_

## Purpose and scope

Only pre-approved network and endpoint access deploys automatically. Everything else is denied or held for review before it reaches the cloud environment. CI/CD is the intended deployment path, and Terraform modules carry the guardrails.

| Control | In scope | Automatic approval requires |
| --- | --- | --- |
| Security groups | Group and rule creation and changes | A pre-approved rule pattern on a low-risk port |
| VPC endpoint (VPCE) policies | Policy at endpoint creation and on later changes | A pre-approved policy locked to our Org ID or approved vendor Org IDs |

Other perimeter controls, such as network ACLs, web application firewalls and service control policies as a standalone program, are outside this standard.

**Principles**

- **Default deny:** access that is not explicitly pre-approved does not deploy automatically.
- **One path:** changes go through version control and the pipeline, not the console.
- **Guardrails in code:** accepted patterns are built into the Terraform modules.
- **Traceable exceptions:** each has an owner, a reason, an approver and an expiry date.

## Security group standard

A rule is approved only when it matches the catalog and complies with company standards and policy. Wiz enforces this, and anything that goes against company standard or policy is denied. A low-risk port with an unapproved source does not qualify.

### Pre-approved rule catalog

This is the proposed starting catalog. Security must confirm it before enforcement.

| ID | Direction | Port (TCP) | Permitted source or destination | Use |
| --- | --- | --- | --- | --- |
| SG-01 | Inbound | 443 | Approved internal CIDRs or prefix lists | Internal HTTPS |
| SG-02 | Inbound | 443 | Load balancer security group | Application tier |
| SG-03 | Inbound | 5432, 3306 | Application tier security group only | PostgreSQL, MySQL |
| SG-04 | Inbound | 443 | VPC or approved subnet CIDRs | Interface VPC endpoints |
| SG-05 | Outbound | 443 | VPC endpoint security group or AWS prefix list | AWS service access |
| SG-06 | Outbound | 5432, 3306 | Database tier security group only | Application to database |

### Review required

- Any port, protocol, source or destination that is not in the catalog
- Any inbound rule from the internet (`0.0.0.0/0` or `::/0`), including 443 on a public load balancer
- Port 80, including redirect listeners
- Database access from anything other than the application tier
- Broad internal ranges, port ranges, or cross-account and vendor security group references

### Denied

Any rule that goes against company standard or policy is denied through Wiz enforcement. This includes, at a minimum:

| Condition | Examples |
| --- | --- |
| All protocols or all ports | Protocol `-1`, range 0–65535 |
| Remote administration open to the internet | 22, 3389 |
| Legacy or cleartext services open to the internet | 21, 23 |
| File sharing open to the internet | 135, 139, 445, 2049 |
| Data stores open to the internet | 1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017 |
| Unrestricted outbound | All traffic to `0.0.0.0/0` or `::/0` |

Deny checks apply to port ranges too: a range that contains a denied port is denied. Administrative access should use AWS Systems Manager Session Manager instead of open SSH or RDP.

Every rule carries a description, owner and application tag. Rules are defined as individual resources, and groups have no inline rules.

## VPC endpoint policy standard

Every endpoint is created with an approved policy locked to trusted organizations. The default endpoint policy, which grants [full access](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html), is never accepted.

### Pre-approved policy patterns

| ID | Who can use the endpoint | What they can reach | Condition keys |
| --- | --- | --- | --- |
| VPCE-01 | Our organization | Our organization | `aws:PrincipalOrgID`, `aws:ResourceOrgID` |
| VPCE-02 | Our organization | Approved vendor organizations | Same keys, vendor Org ID listed as a resource |
| VPCE-03 | Approved vendor organization | Our organization only | Same keys, vendor Org ID listed as a principal |
| VPCE-04 | Narrowed to an OU | Narrowed to an OU | Adds `aws:PrincipalOrgPaths`, `aws:ResourceOrgPaths` |
| VPCE-05 | Narrowed to accounts | Narrowed to accounts | Adds `aws:PrincipalAccount`, `aws:ResourceAccount` |

OU and account conditions only narrow access. They are added to the organization conditions and never replace them. OU conditions use `ForAnyValue:StringLike` on the organization path. Vendor approval is recorded separately for resource access and principal access.

### Baseline policy

This is VPCE-01 combined with VPCE-02. The module generates it from the approved Org ID lists.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OrgPrincipalsToTrustedResources",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:PrincipalOrgID": "<our-org-id>",
          "aws:ResourceOrgID": ["<our-org-id>", "<approved-vendor-org-id>"]
        }
      }
    }
  ]
}
```

Vendor principal access (VPCE-03) is a separate statement. This prevents vendor credentials from reaching vendor resources through our network.

An endpoint policy sets the most that can pass through the endpoint. It does not grant permissions, so IAM and resource policies still apply.

### Review required

- An Org ID that is not on the approved vendor list
- A custom or hand-edited statement
- A service that [does not support endpoint policies](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html), or a non-AWS endpoint service, because both allow full access
- Access to AWS-owned resources that fall outside the organization conditions
- A service or action that does not supply the required condition keys

### Denied

- No policy, or the default full-access policy
- An `Allow` statement without both a principal and a resource boundary
- A wildcard Org ID, or `IfExists` operators that let a missing key pass
- `NotPrincipal`, `NotAction` or `NotResource` in an `Allow` statement

## Roles, monitoring and open decisions

| Role | Responsibility |
| --- | --- |
| Security | Owns this standard, the catalogs, approved lists and exceptions |
| Platform engineering | Owns the modules, pipeline and enforcement checks |
| Application teams | Request access, justify exceptions and remove unused rules |

**Open decisions**

- [ ] Confirm the security group catalog and permitted sources.
- [ ] Name the security approvers and the review turnaround target.
- [ ] Decide how to handle AWS-owned resources and AWS service principals in endpoint policies.
