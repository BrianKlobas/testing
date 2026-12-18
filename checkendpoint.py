#!/usr/bin/env python3

"""
AWS Organization - S3 VPC Endpoint Inventory

Features:
    - Discovers all AWS Organization roots and OUs (recursively).
    - Scans S3 VPC endpoints across configured regions.
    - Identifies Gateway and Interface endpoints.
    - Retrieves endpoint policies and flags wildcard (full access) policies.
    - Checks each account for a Route 53 Resolver FORWARD rule for
      s3.us-east-1.amazonaws.com (owned by or shared with the account) and
      separately verifies whether it is associated with at least one VPC.
    - Uses 50 concurrent account workers.
    - Uses default AWS credentials/profile.
    - Assumes OrganizationAccountAccessRole in member accounts.

Excel output (2 worksheets):
    - Summary   : headline counts, scenario totals, and OU-level breakdown.
    - Inventory : one row per account/region/endpoint, including regions
                  without S3 endpoints and account/region errors.

Requirements:
    pip install boto3 openpyxl
"""

import json
import os
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import boto3
from botocore.config import Config
from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

# ==========================================================
# CONFIGURATION
# ==========================================================

ROLE_NAME = "OrganizationAccountAccessRole"

REGIONS = [
    "us-east-1",
    "us-east-2",
    "ap-south-1",
    "ap-southeast-1",
    "us-west-2",
]

# Route 53 Resolver forwarding rule we are looking for.
TARGET_R53_DOMAIN = "s3.us-east-1.amazonaws.com"

MAX_WORKERS = 50

OUTPUT_DIR = "."

TIMESTAMP = datetime.now().strftime("%Y%m%d_%H%M%S")

PROFILE_NAME = os.environ.get("AWS_PROFILE") or "default"

OUTPUT_FILE = os.path.join(
    OUTPUT_DIR,
    f"aws_s3_vpc_endpoint_inventory_{PROFILE_NAME}_{TIMESTAMP}.xlsx",
)

AWS_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"})


# ==========================================================
# EXCEL STYLING
# ==========================================================

HEADER_FILL = PatternFill("solid", fgColor="1F4E78")
HEADER_FONT = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
SUBHEADER_FILL = PatternFill("solid", fgColor="D9EAF7")
SUCCESS_FILL = PatternFill("solid", fgColor="E2F0D9")
WARNING_FILL = PatternFill("solid", fgColor="FFF2CC")
ERROR_FILL = PatternFill("solid", fgColor="FCE4D6")

THIN_BORDER = Border(bottom=Side(style="thin", color="D9E1F2"))
BODY_FONT = Font(name="Calibri", size=10)
BOLD_FONT = Font(name="Calibri", size=10, bold=True)
POLICY_FONT = Font(name="Consolas", size=9)


# ==========================================================
# THREAD-SAFE COUNTERS
# ==========================================================

counter_lock = threading.Lock()

stats = {
    "accounts_discovered": 0,
    "accounts_processed": 0,
    "accounts_failed": 0,
    "endpoints_found": 0,
    "gateway_endpoints": 0,
    "interface_endpoints": 0,
    "regions_checked": 0,
    "errors": 0,
}


def increment_counter(name, amount=1):
    with counter_lock:
        stats[name] += amount


# ==========================================================
# BASE AWS SESSION (initialised in main)
# ==========================================================

BASE_SESSION = None
CALLER_ACCOUNT_ID = None


def init_aws():
    global BASE_SESSION, CALLER_ACCOUNT_ID

    BASE_SESSION = boto3.Session()
    sts = BASE_SESSION.client("sts", config=AWS_CONFIG)
    CALLER_ACCOUNT_ID = sts.get_caller_identity()["Account"]

    print("=" * 70)
    print("AWS S3 VPC ENDPOINT INVENTORY")
    print("=" * 70)
    print(f"Caller Account : {CALLER_ACCOUNT_ID}")
    print(f"Profile        : {PROFILE_NAME}")
    print(f"Regions        : {', '.join(REGIONS)}")
    print(f"R53 Rule Domain: {TARGET_R53_DOMAIN}")
    print(f"Workers        : {MAX_WORKERS}")
    print()


# ==========================================================
# ORGANIZATIONS PAGINATION
# ==========================================================

def get_all_pages(client, operation, result_key, **kwargs):
    paginator = client.get_paginator(operation)
    results = []
    for page in paginator.paginate(**kwargs):
        results.extend(page.get(result_key, []))
    return results


# ==========================================================
# ORGANIZATIONS DISCOVERY
# ==========================================================

def discover_organization():
    print("[ORG] Connecting to AWS Organizations...")
    org = BASE_SESSION.client("organizations", config=AWS_CONFIG)
    roots = get_all_pages(org, "list_roots", "Roots")

    if not roots:
        raise RuntimeError("No AWS Organization root found.")

    organization_data = []
    ou_registry = {}

    def walk_parent(parent_id, parent_path, parent_name, parent_type):
        ou_registry[parent_id] = {
            "ou_id": parent_id,
            "ou_name": parent_name,
            "ou_path": " / ".join(parent_path),
            "type": parent_type,
        }

        accounts = get_all_pages(
            org,
            "list_accounts_for_parent",
            "Accounts",
            ParentId=parent_id,
        )

        for account in accounts:
            if account.get("State") != "ACTIVE":
                continue

            organization_data.append({
                "account_id": account["Id"],
                "account_name": account["Name"],
                "email": account.get("Email", ""),
                "account_state": account.get("State", ""),
                "ou_id": parent_id,
                "ou_name": parent_name,
                "ou_path": " / ".join(parent_path),
            })

        child_ous = get_all_pages(
            org,
            "list_organizational_units_for_parent",
            "OrganizationalUnits",
            ParentId=parent_id,
        )

        for child in child_ous:
            child_path = parent_path + [child["Name"]]
            print(f"[ORG] Discovered OU: {' / '.join(child_path)}")
            walk_parent(child["Id"], child_path, child["Name"], "OU")

    for root in roots:
        print(f"[ORG] Discovered Root: {root['Name']}")
        walk_parent(root["Id"], [root["Name"]], root["Name"], "ROOT")

    increment_counter("accounts_discovered", len(organization_data))

    print()
    print(
        f"[ORG] Total OUs discovered: "
        f"{sum(1 for x in ou_registry.values() if x['type'] == 'OU')}"
    )
    print(f"[ORG] Active accounts discovered: {len(organization_data)}")

    return organization_data, ou_registry


# ==========================================================
# ACCOUNT SESSION / ROLE ASSUMPTION
# ==========================================================

def get_account_session(account_id):
    if account_id == CALLER_ACCOUNT_ID:
        return BASE_SESSION

    role_arn = f"arn:aws:iam::{account_id}:role/{ROLE_NAME}"
    sts = BASE_SESSION.client("sts", config=AWS_CONFIG)
    response = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="S3EndpointInventory",
        DurationSeconds=3600,
    )
    credentials = response["Credentials"]

    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )


# ==========================================================
# POLICY FORMATTING / WILDCARD DETECTION
# ==========================================================

def parse_policy(policy_document):
    if not policy_document:
        return None
    try:
        if isinstance(policy_document, str):
            return json.loads(policy_document)
        return policy_document
    except (ValueError, TypeError):
        return None


def format_policy(policy_document):
    if not policy_document:
        return ""
    parsed = parse_policy(policy_document)
    if parsed is None:
        return str(policy_document)
    return json.dumps(parsed, indent=2, sort_keys=True)


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def is_wildcard_policy(policy_document):
    """
    True when the policy contains an unconditional Allow statement that
    grants EVERYTHING to EVERYONE (Allow / Principal * / Action * or s3:* /
    Resource * with no Condition).
    """
    parsed = parse_policy(policy_document)
    if not isinstance(parsed, dict):
        return False

    for statement in _as_list(parsed.get("Statement")):
        if not isinstance(statement, dict):
            continue
        if statement.get("Effect") != "Allow":
            continue
        if statement.get("Condition"):
            continue

        principal = statement.get("Principal")
        if isinstance(principal, dict):
            principal = principal.get("AWS")
        if "*" not in _as_list(principal):
            continue

        actions = [str(a).lower() for a in _as_list(statement.get("Action"))]
        if not ({"*", "s3:*"} & set(actions)):
            continue

        if "*" not in _as_list(statement.get("Resource")):
            continue

        return True

    return False


# ==========================================================
# ROUTE 53 RESOLVER FORWARD RULE CHECK
# ==========================================================

def check_r53_forward_rule(session):
    """
    Checks whether a Resolver FORWARD rule for TARGET_R53_DOMAIN exists in
    any configured region AND whether it is associated with >= 1 VPC.

    Returns:
        (rule_exists, vpc_associated, details)
        - rule_exists    : "YES" | "NO" | "ERROR"
        - vpc_associated : "YES" | "NO" | "ERROR"
    """
    target = TARGET_R53_DOMAIN.rstrip(".").lower()

    found_rules = []
    associated_vpcs = []
    unassociated_rules = []
    errors = []

    for region in REGIONS:
        try:
            resolver = session.client(
                "route53resolver",
                region_name=region,
                config=AWS_CONFIG,
            )
            rules = get_all_pages(
                resolver,
                "list_resolver_rules",
                "ResolverRules",
            )

            for rule in rules:
                domain = rule.get("DomainName", "").rstrip(".").lower()
                if domain != target or rule.get("RuleType") != "FORWARD":
                    continue

                rule_id = rule.get("Id", "")
                share = rule.get("ShareStatus", "NOT_SHARED")
                label = (
                    f"{region}: {rule_id} "
                    f"({share}, owner {rule.get('OwnerId', '')})"
                )
                found_rules.append(label)

                try:
                    associations = get_all_pages(
                        resolver,
                        "list_resolver_rule_associations",
                        "ResolverRuleAssociations",
                        Filters=[{"Name": "ResolverRuleId", "Values": [rule_id]}],
                    )
                except Exception as exc:
                    errors.append(
                        f"{region}: association lookup for {rule_id} failed: {exc}"
                    )
                    continue

                vpcs = sorted({
                    a.get("VPCId", "")
                    for a in associations
                    if a.get("Status") == "COMPLETE" and a.get("VPCId")
                })

                if vpcs:
                    associated_vpcs.append(f"{label} -> VPC(s): {', '.join(vpcs)}")
                else:
                    unassociated_rules.append(f"{label} -> no VPC association")

        except Exception as exc:
            errors.append(f"{region}: {exc}")

    details = "; ".join(associated_vpcs + unassociated_rules + errors)

    if found_rules:
        rule_exists = "YES"
    elif errors:
        rule_exists = "ERROR"
    else:
        rule_exists = "NO"

    if associated_vpcs:
        vpc_associated = "YES"
    elif errors:
        vpc_associated = "ERROR"
    else:
        vpc_associated = "NO"

    return rule_exists, vpc_associated, details


# ==========================================================
# S3 VPC ENDPOINT DISCOVERY
# ==========================================================

def blank_row(account, region, present, service_name="", error=""):
    return {
        **account,
        "region": region,
        "endpoint_present": present,
        "endpoint_id": "",
        "endpoint_type": "",
        "endpoint_state": "",
        "vpc_id": "",
        "service_name": service_name,
        "private_dns_enabled": "",
        "subnet_ids": "",
        "route_table_ids": "",
        "wildcard_policy": "",
        "policy_status": "",
        "policy": "",
        "r53_rule_exists": "",
        "r53_vpc_associated": "",
        "r53_rule_details": "",
        "error": error,
    }


def inspect_region(session, account, region):
    rows = []
    increment_counter("regions_checked")
    service_name = f"com.amazonaws.{region}.s3"

    try:
        ec2 = session.client("ec2", region_name=region, config=AWS_CONFIG)
        endpoints = get_all_pages(
            ec2,
            "describe_vpc_endpoints",
            "VpcEndpoints",
            Filters=[{"Name": "service-name", "Values": [service_name]}],
        )

        if not endpoints:
            rows.append(blank_row(account, region, "NO", service_name))
            return rows

        for endpoint in endpoints:
            endpoint_type = endpoint.get("VpcEndpointType", "UNKNOWN")
            increment_counter("endpoints_found")
            if endpoint_type == "Gateway":
                increment_counter("gateway_endpoints")
            elif endpoint_type == "Interface":
                increment_counter("interface_endpoints")

            policy_document = endpoint.get("PolicyDocument")
            has_policy = bool(parse_policy(policy_document))
            wildcard = is_wildcard_policy(policy_document)

            if wildcard:
                policy_status = "OPEN (WILDCARD)"
            elif has_policy:
                policy_status = "RESTRICTED"
            else:
                policy_status = "NONE/EMPTY"

            row = blank_row(account, region, "YES")
            row.update({
                "endpoint_id": endpoint.get("VpcEndpointId", ""),
                "endpoint_type": endpoint_type,
                "endpoint_state": endpoint.get("State", ""),
                "vpc_id": endpoint.get("VpcId", ""),
                "service_name": endpoint.get("ServiceName", ""),
                "private_dns_enabled": endpoint.get("PrivateDnsEnabled", ""),
                "subnet_ids": ", ".join(endpoint.get("SubnetIds", [])),
                "route_table_ids": ", ".join(endpoint.get("RouteTableIds", [])),
                "wildcard_policy": "YES" if wildcard else "NO",
                "policy_status": policy_status,
                "policy": format_policy(policy_document),
            })
            rows.append(row)

        return rows

    except Exception as exc:
        increment_counter("errors")
        rows.append(blank_row(account, region, "ERROR", service_name, str(exc)))
        return rows


# ==========================================================
# PROCESS ONE ACCOUNT
# ==========================================================

def process_account(account):
    account_id = account["account_id"]
    print(f"[ACCOUNT] Processing {account['account_name']} ({account_id})")

    all_rows = []
    r53_exists = "ERROR"
    r53_vpc_assoc = "ERROR"
    r53_details = ""

    try:
        session = get_account_session(account_id)

        for region in REGIONS:
            all_rows.extend(inspect_region(session, account, region))

        r53_exists, r53_vpc_assoc, r53_details = check_r53_forward_rule(session)

        if "ERROR" in (r53_exists, r53_vpc_assoc):
            increment_counter("errors")

        increment_counter("accounts_processed")

    except Exception as exc:
        increment_counter("accounts_failed")
        increment_counter("errors")
        print(f"[ERROR] Account {account_id}: {exc}")

        r53_exists = "ERROR"
        r53_vpc_assoc = "ERROR"
        r53_details = "Account access failed"

        all_rows = [
            blank_row(
                account,
                region,
                "ERROR",
                error=f"Account access failed: {exc}",
            )
            for region in REGIONS
        ]

    for row in all_rows:
        row["r53_rule_exists"] = r53_exists
        row["r53_vpc_associated"] = r53_vpc_assoc
        row["r53_rule_details"] = r53_details

    return all_rows


# ==========================================================
# EXCEL CONFIGURATION
# ==========================================================

FIELDS = [
    ("OU Name", "ou_name", 24),
    ("OU Path", "ou_path", 42),
    ("Account Name", "account_name", 30),
    ("Account ID", "account_id", 18),
    ("Account Email", "email", 32),
    ("Account State", "account_state", 15),
    ("Region", "region", 18),
    (f"R53 Rule Exists ({TARGET_R53_DOMAIN})", "r53_rule_exists", 26),
    ("R53 Rule Associated to VPC", "r53_vpc_associated", 26),
    ("R53 Rule Details", "r53_rule_details", 45),
    ("S3 Endpoint Present", "endpoint_present", 20),
    ("VPC Endpoint ID", "endpoint_id", 25),
    ("Endpoint Type", "endpoint_type", 17),
    ("Endpoint State", "endpoint_state", 17),
    ("VPC ID", "vpc_id", 23),
    ("Service Name", "service_name", 35),
    ("Private DNS Enabled", "private_dns_enabled", 20),
    ("Subnet IDs", "subnet_ids", 35),
    ("Route Table IDs", "route_table_ids", 35),
    ("Wildcard Policy", "wildcard_policy", 17),
    ("Policy Classification", "policy_status", 22),
    ("Endpoint Policy", "policy", 75),
    ("Error", "error", 55),
]

COLUMNS = [f[0] for f in FIELDS]
IDX_R53_EXISTS = COLUMNS.index(FIELDS[7][0])
IDX_R53_ASSOC = COLUMNS.index(FIELDS[8][0])


# ==========================================================
# EXCEL WORKSHEET HELPERS
# ==========================================================

def style_header_row(ws, row_idx=1, height=32):
    for cell in ws[row_idx]:
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(
            horizontal="center",
            vertical="center",
            wrap_text=True,
        )
    ws.row_dimensions[row_idx].height = height


def style_inventory(ws):
    ws.freeze_panes = "A2"
    ws.sheet_view.showGridLines = False
    ws.auto_filter.ref = ws.dimensions

    style_header_row(ws, row_idx=1)

    for index, (_, _, width) in enumerate(FIELDS, start=1):
        ws.column_dimensions[get_column_letter(index)].width = width

    idx_present = COLUMNS.index("S3 Endpoint Present")
    idx_type = COLUMNS.index("Endpoint Type")
    idx_wild = COLUMNS.index("Wildcard Policy")
    idx_policy = COLUMNS.index("Endpoint Policy")
    idx_error = COLUMNS.index("Error")

    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.font = BODY_FONT
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=True)

        row[idx_policy].font = POLICY_FONT

        present = row[idx_present]
        if present.value == "YES":
            present.fill = SUCCESS_FILL
        elif present.value == "NO":
            present.fill = WARNING_FILL
        elif present.value == "ERROR":
            present.fill = ERROR_FILL

        if row[idx_type].value == "Gateway":
            row[idx_type].fill = SUCCESS_FILL
        elif row[idx_type].value == "Interface":
            row[idx_type].fill = SUBHEADER_FILL

        if row[idx_wild].value == "YES":
            row[idx_wild].fill = ERROR_FILL
        elif row[idx_wild].value == "NO":
            row[idx_wild].fill = SUCCESS_FILL

        for r53_cell in (row[IDX_R53_EXISTS], row[IDX_R53_ASSOC]):
            if r53_cell.value == "YES":
                r53_cell.fill = SUCCESS_FILL
            elif r53_cell.value == "NO":
                r53_cell.fill = WARNING_FILL
            elif r53_cell.value == "ERROR":
                r53_cell.fill = ERROR_FILL

        if row[idx_policy].value:
            ws.row_dimensions[row[0].row].height = 100
        elif row[idx_error].value:
            ws.row_dimensions[row[0].row].height = 45


# ==========================================================
# SUMMARY CALCULATION
# ==========================================================

def build_summary_metrics(all_rows, accounts):
    local_endpoints = [r for r in all_rows if r["endpoint_present"] == "YES"]
    open_endpoints = [r for r in local_endpoints if r["wildcard_policy"] == "YES"]
    restricted_endpoints = [
        r for r in local_endpoints if r["policy_status"] == "RESTRICTED"
    ]
    no_policy_endpoints = [
        r for r in local_endpoints if r["policy_status"] == "NONE/EMPTY"
    ]
    local_with_r53_assoc = [
        r for r in local_endpoints if r["r53_vpc_associated"] == "YES"
    ]

    accounts_with_endpoint = {r["account_id"] for r in local_endpoints}
    accounts_with_wildcard = {r["account_id"] for r in open_endpoints}
    accounts_with_local_and_r53_assoc = {
        r["account_id"] for r in local_with_r53_assoc
    }
    accounts_with_error = {
        r["account_id"] for r in all_rows if r["endpoint_present"] == "ERROR"
    }

    r53_exists_by_account = {}
    r53_assoc_by_account = {}
    for r in all_rows:
        r53_exists_by_account[r["account_id"]] = r["r53_rule_exists"]
        r53_assoc_by_account[r["account_id"]] = r["r53_vpc_associated"]

    r53_exists_yes = sum(1 for s in r53_exists_by_account.values() if s == "YES")
    r53_assoc_yes = sum(1 for s in r53_assoc_by_account.values() if s == "YES")
    r53_unassoc = sum(
        1
        for aid, exists in r53_exists_by_account.items()
        if exists == "YES" and r53_assoc_by_account.get(aid) != "YES"
    )
    r53_no = sum(1 for s in r53_exists_by_account.values() if s == "NO")
    r53_err = sum(
        1
        for aid in r53_exists_by_account
        if "ERROR" in (r53_exists_by_account[aid], r53_assoc_by_account.get(aid))
    )

    return [
        ("SCOPE", None, None),
        ("Active accounts discovered", len(accounts), ""),
        ("Accounts scanned without account-level failure", stats["accounts_processed"], ""),
        ("Accounts that failed (could not assume role)", stats["accounts_failed"], ""),
        ("Accounts with any account/region error", len(accounts_with_error), ""),
        ("Regions scanned", len(REGIONS), ", ".join(REGIONS)),
        ("LOCAL S3 VPC ENDPOINTS & SCENARIOS", None, None),
        ("Total local S3 VPC endpoints", len(local_endpoints), "Counted per endpoint across all regions"),
        ("Gateway endpoints", sum(1 for r in local_endpoints if r["endpoint_type"] == "Gateway"), ""),
        ("Interface endpoints", sum(1 for r in local_endpoints if r["endpoint_type"] == "Interface"), ""),
        ("Local endpoints / open (wildcard) policy", len(open_endpoints), "Allow / Principal * / Action * or s3:* / Resource *, no Condition"),
        ("Local endpoints / existing (restricted) policies", len(restricted_endpoints), "Non-empty policy document that is not wildcard"),
        ("Local endpoints / no policy document returned", len(no_policy_endpoints), ""),
        ("Local endpoints + R53 forwarding associated to VPC", len(local_with_r53_assoc), "Endpoint rows where R53 VPC association = YES"),
        ("Accounts with local endpoints + R53 forwarding associated to VPC", len(accounts_with_local_and_r53_assoc), "Distinct accounts"),
        ("Accounts containing a wildcard-policy VPC endpoint", len(accounts_with_wildcard), "Distinct accounts"),
        ("Accounts with S3 endpoints and NO wildcard policy", len(accounts_with_endpoint - accounts_with_wildcard), ""),
        (f"ROUTE 53 FORWARD RULE ({TARGET_R53_DOMAIN})", None, None),
        ("Accounts where the forwarding rule exists", r53_exists_yes, "Owned by or shared with account (regardless of VPC association)"),
        ("Accounts with the rule associated to >= 1 VPC", r53_assoc_yes, "COMPLETE VPC association present"),
        ("Accounts with the rule present but NOT associated to a VPC", r53_unassoc, ""),
        ("Accounts WITHOUT the forwarding rule", r53_no, ""),
        ("Accounts where R53 check errored", r53_err, ""),
    ]


def build_ou_breakdown_rows(all_rows, accounts):
    ou_accounts = defaultdict(set)
    for acc in accounts:
        ou_accounts[acc["ou_path"]].add(acc["account_id"])

    ou_local_ep = defaultdict(int)
    ou_open_ep = defaultdict(int)
    ou_restricted_ep = defaultdict(int)
    ou_local_r53_ep = defaultdict(int)
    ou_local_r53_accts = defaultdict(set)

    for row in all_rows:
        if row["endpoint_present"] != "YES":
            continue
        ou = row["ou_path"]
        ou_local_ep[ou] += 1
        if row["wildcard_policy"] == "YES":
            ou_open_ep[ou] += 1
        elif row["policy_status"] == "RESTRICTED":
            ou_restricted_ep[ou] += 1
        if row["r53_vpc_associated"] == "YES":
            ou_local_r53_ep[ou] += 1
            ou_local_r53_accts[ou].add(row["account_id"])

    all_ous = sorted(
        set(ou_accounts.keys())
        | set(ou_local_ep.keys())
        | set(ou_open_ep.keys())
        | set(ou_restricted_ep.keys())
        | set(ou_local_r53_ep.keys())
    )

    breakdown = []
    for ou in all_ous:
        breakdown.append([
            ou,
            len(ou_accounts[ou]),
            ou_local_ep[ou],
            ou_open_ep[ou],
            ou_restricted_ep[ou],
            ou_local_r53_ep[ou],
            len(ou_local_r53_accts[ou]),
        ])
    return breakdown


# ==========================================================
# WRITE EXCEL WORKBOOK
# ==========================================================

def write_excel(all_rows, accounts):
    print()
    print("[EXCEL] Building workbook...")

    wb = Workbook()

    # ------------------------------------------------------
    # Summary
    # ------------------------------------------------------
    summary_ws = wb.active
    summary_ws.title = "Summary"

    summary_ws.append(["Metric", "Value", "Notes"])
    section_rows = []

    for label, value, note in build_summary_metrics(all_rows, accounts):
        if value is None:
            summary_ws.append([label, "", ""])
            section_rows.append(summary_ws.max_row)
        else:
            summary_ws.append([label, value, note])

    summary_ws.append(["", "", ""])
    ou_header_row = summary_ws.max_row + 1
    ou_headers = [
        "OU Path",
        "Accounts",
        "Local Endpoints",
        "Local / Open (Wildcard)",
        "Local / Existing (Restricted)",
        "Local + R53 VPC Assoc (Endpoints)",
        "Local + R53 VPC Assoc (Accounts)",
    ]
    for col_idx, header in enumerate(ou_headers, start=1):
        summary_ws.cell(row=ou_header_row, column=col_idx, value=header)

    for ou_row in build_ou_breakdown_rows(all_rows, accounts):
        summary_ws.append(ou_row)

    summary_ws.sheet_view.showGridLines = False
    summary_ws.freeze_panes = "A2"

    style_header_row(summary_ws, row_idx=1, height=26)
    style_header_row(summary_ws, row_idx=ou_header_row, height=30)

    widths = {
        1: 58,
        2: 18,
        3: 24,
        4: 26,
        5: 30,
        6: 34,
        7: 34,
    }
    for col_idx, width in widths.items():
        summary_ws.column_dimensions[get_column_letter(col_idx)].width = width

    for row in summary_ws.iter_rows(min_row=2, max_row=ou_header_row - 1):
        is_section = row[0].row in section_rows
        for cell in row:
            cell.font = BOLD_FONT if is_section else BODY_FONT
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="center", wrap_text=True)
            if is_section:
                cell.fill = SUBHEADER_FILL
        row[1].alignment = Alignment(horizontal="center", vertical="center")

    for row in summary_ws.iter_rows(min_row=ou_header_row + 1):
        for idx, cell in enumerate(row):
            cell.font = BODY_FONT
            cell.border = THIN_BORDER
            cell.alignment = Alignment(
                horizontal="left" if idx == 0 else "center",
                vertical="center",
                wrap_text=True,
            )

    # ------------------------------------------------------
    # Inventory
    # ------------------------------------------------------
    inv_ws = wb.create_sheet("Inventory")
    inv_ws.append(COLUMNS)

    sorted_rows = sorted(
        all_rows,
        key=lambda r: (
            r["ou_path"],
            r["account_name"].lower(),
            r["account_id"],
            r["region"],
            r["endpoint_id"],
        ),
    )

    for result in sorted_rows:
        inv_ws.append([result[key] for _, key, _ in FIELDS])

    style_inventory(inv_ws)

    wb.properties.title = "AWS Organization S3 VPC Endpoint Inventory"
    wb.properties.subject = (
        "S3 VPC Endpoint inventory with wildcard policy and R53 rule check"
    )
    wb.properties.creator = "AWS Inventory Automation"

    wb.save(OUTPUT_FILE)

    print(f"[EXCEL] Workbook saved: {OUTPUT_FILE}")
    print(f"[EXCEL] Inventory rows: {len(sorted_rows)}")


# ==========================================================
# MAIN
# ==========================================================

def main():
    start_time = datetime.now()

    init_aws()
    accounts, _ = discover_organization()

    if not accounts:
        print("[WARNING] No active accounts discovered.")
        return

    all_rows = []
    print()
    print(f"[SCAN] Starting inventory using {MAX_WORKERS} workers...")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(process_account, account): account
            for account in accounts
        }

        completed = 0
        for future in as_completed(futures):
            account = futures[future]
            completed += 1

            try:
                all_rows.extend(future.result())
            except Exception as exc:
                increment_counter("errors")
                print(f"[ERROR] {account['account_id']}: {exc}")

            if completed % 10 == 0 or completed == len(accounts):
                print(f"[PROGRESS] {completed}/{len(accounts)} accounts completed")

    write_excel(all_rows, accounts)

    elapsed = datetime.now() - start_time
    wildcard_endpoints = [
        r
        for r in all_rows
        if r["endpoint_present"] == "YES" and r["wildcard_policy"] == "YES"
    ]

    print()
    print("=" * 70)
    print("INVENTORY COMPLETE")
    print("=" * 70)
    print(f"Accounts Discovered     : {stats['accounts_discovered']}")
    print(f"Accounts Processed      : {stats['accounts_processed']}")
    print(f"Account Failures        : {stats['accounts_failed']}")
    print(f"Regions Checked         : {stats['regions_checked']}")
    print(f"Total S3 Endpoints      : {stats['endpoints_found']}")
    print(f"Gateway Endpoints       : {stats['gateway_endpoints']}")
    print(f"Interface Endpoints     : {stats['interface_endpoints']}")
    print(f"Wildcard-Policy VPCEs   : {len(wildcard_endpoints)}")
    print(
        f"Accounts w/ Wildcard    : "
        f"{len({r['account_id'] for r in wildcard_endpoints})}"
    )
    print(f"Errors                  : {stats['errors']}")
    print("-" * 70)
    print(f"Elapsed Time            : {elapsed}")
    print(f"Excel Output            : {OUTPUT_FILE}")
    print("=" * 70)


if __name__ == "__main__":
    main()
