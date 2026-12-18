#!/usr/bin/env python3

"""
AWS Organization - S3 VPC Endpoint Inventory

Features:
    - Discovers all AWS Organization roots and OUs (recursively).
    - Scans S3 VPC endpoints across configured regions.
    - Identifies Gateway and Interface endpoints.
    - Retrieves endpoint policies and flags wildcard (full access) policies.
    - Checks each account for a Route 53 Resolver FORWARD rule for
      s3.us-east-1.amazonaws.com (owned by or shared with the account) that
      is associated with at least one VPC.
    - Uses 50 concurrent account workers.
    - Uses default AWS credentials/profile.
    - Assumes OrganizationAccountAccessRole in member accounts.

Excel output (2 worksheets):
    - Summary   : headline counts (incl. wildcard-policy VPCEs and the
                  number of distinct accounts that contain them).
    - Inventory : one row per account/region/endpoint, including regions
                  without S3 endpoints and account/region errors.

Requirements:
    pip install boto3 openpyxl
"""

import boto3
import json
import os
import threading

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from botocore.config import Config

from openpyxl import Workbook
from openpyxl.styles import (
    Font,
    PatternFill,
    Border,
    Side,
    Alignment
)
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
# Present AND associated with a VPC in ANY configured region marks every
# row for that account as YES (shared-but-unassociated = NOT ASSOCIATED).
TARGET_R53_DOMAIN = "s3.us-east-1.amazonaws.com"

MAX_WORKERS = 50

OUTPUT_DIR = "."

TIMESTAMP = datetime.now().strftime("%Y%m%d_%H%M%S")

PROFILE_NAME = (
    os.environ.get("AWS_PROFILE")
    or "default"
)

OUTPUT_FILE = os.path.join(
    OUTPUT_DIR,
    f"aws_s3_vpc_endpoint_inventory_{PROFILE_NAME}_{TIMESTAMP}.xlsx"
)

AWS_CONFIG = Config(
    retries={
        "max_attempts": 10,
        "mode": "adaptive"
    }
)


# ==========================================================
# EXCEL STYLING
# ==========================================================

HEADER_FILL = PatternFill("solid", fgColor="1F4E78")

HEADER_FONT = Font(name="Calibri", size=10, bold=True, color="FFFFFF")

SUBHEADER_FILL = PatternFill("solid", fgColor="D9EAF7")

SUCCESS_FILL = PatternFill("solid", fgColor="E2F0D9")

WARNING_FILL = PatternFill("solid", fgColor="FFF2CC")

ERROR_FILL = PatternFill("solid", fgColor="FCE4D6")

THIN_BORDER = Border(
    bottom=Side(style="thin", color="D9E1F2")
)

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
            "type": parent_type
        }

        accounts = get_all_pages(
            org,
            "list_accounts_for_parent",
            "Accounts",
            ParentId=parent_id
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
            ParentId=parent_id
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
        DurationSeconds=3600
    )

    credentials = response["Credentials"]

    return boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"]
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
        return "No policy document returned"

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
    grants EVERYTHING to EVERYONE, i.e. the AWS default full-access policy:

        Effect    = Allow
        Principal = "*" (or {"AWS": "*"})
        Action    = "*" or "s3:*"
        Resource  = "*"

    Statements that carry a Condition (e.g. aws:PrincipalOrgID) are NOT
    treated as wildcard because the condition narrows them.

    Adjust this function if your definition of "wildcard" differs.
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
    Look for a Resolver FORWARD rule on TARGET_R53_DOMAIN in any configured
    region AND confirm it is associated with at least one VPC in this
    account (association Status = COMPLETE).

    list_resolver_rules returns rules owned by the account AND rules shared
    with it (ShareStatus = SHARED_WITH_ME). A shared rule only takes effect
    once the receiving account associates it with a VPC, so a shared but
    unassociated rule does NOT count as YES.

    Returns (status, details):
        YES             rule present and associated with >= 1 VPC
        NOT ASSOCIATED  rule present (owned/shared) but no VPC association
        NO              no matching rule in any scanned region
        ERROR           could not confirm (API error) and no association found
    """

    target = TARGET_R53_DOMAIN.rstrip(".").lower()

    associated = []
    unassociated = []
    errors = []

    for region in REGIONS:

        try:

            resolver = session.client(
                "route53resolver",
                region_name=region,
                config=AWS_CONFIG
            )

            rules = get_all_pages(
                resolver,
                "list_resolver_rules",
                "ResolverRules"
            )

            for rule in rules:

                domain = rule.get("DomainName", "").rstrip(".").lower()

                if domain != target:
                    continue

                if rule.get("RuleType") != "FORWARD":
                    continue

                rule_id = rule.get("Id", "")

                share = rule.get("ShareStatus", "NOT_SHARED")

                label = (
                    f"{region}: {rule_id} "
                    f"({share}, owner {rule.get('OwnerId', '')})"
                )

                try:

                    associations = get_all_pages(
                        resolver,
                        "list_resolver_rule_associations",
                        "ResolverRuleAssociations",
                        Filters=[
                            {
                                "Name": "ResolverRuleId",
                                "Values": [rule_id]
                            }
                        ]
                    )

                except Exception as exc:

                    errors.append(
                        f"{region}: association lookup for {rule_id} "
                        f"failed: {exc}"
                    )

                    continue

                vpcs = sorted(
                    a.get("VPCId", "")
                    for a in associations
                    if a.get("Status") == "COMPLETE" and a.get("VPCId")
                )

                if vpcs:
                    associated.append(
                        f"{label} -> VPC(s): {', '.join(vpcs)}"
                    )
                else:
                    unassociated.append(f"{label} -> no VPC association")

        except Exception as exc:

            errors.append(f"{region}: {exc}")

    if associated:
        return "YES", "; ".join(associated + unassociated)

    if errors:
        return "ERROR", "; ".join(
            ["Could not fully check"] + unassociated + errors
        )

    if unassociated:
        return "NOT ASSOCIATED", "; ".join(unassociated)

    return "NO", ""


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
        "policy": "",
        "r53_rule_exists": "",
        "r53_rule_details": "",
        "error": error
    }


def inspect_region(session, account, region):

    rows = []

    increment_counter("regions_checked")

    service_name = f"com.amazonaws.{region}.s3"

    try:

        ec2 = session.client(
            "ec2",
            region_name=region,
            config=AWS_CONFIG
        )

        endpoints = get_all_pages(
            ec2,
            "describe_vpc_endpoints",
            "VpcEndpoints",
            Filters=[
                {"Name": "service-name", "Values": [service_name]}
            ]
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
                "wildcard_policy": (
                    "YES" if is_wildcard_policy(policy_document) else "NO"
                ),
                "policy": format_policy(policy_document),
            })

            rows.append(row)

        return rows

    except Exception as exc:

        increment_counter("errors")

        rows.append(
            blank_row(account, region, "ERROR", service_name, str(exc))
        )

        return rows


# ==========================================================
# PROCESS ONE ACCOUNT
# ==========================================================

def process_account(account):

    account_id = account["account_id"]

    print(
        f"[ACCOUNT] Processing "
        f"{account['account_name']} ({account_id})"
    )

    all_rows = []

    r53_status = "ERROR"
    r53_details = ""

    try:

        session = get_account_session(account_id)

        for region in REGIONS:

            all_rows.extend(inspect_region(session, account, region))

        # Account-level check (any region), applied to every row below.
        r53_status, r53_details = check_r53_forward_rule(session)

        if r53_status == "ERROR":
            increment_counter("errors")

        increment_counter("accounts_processed")

    except Exception as exc:

        increment_counter("accounts_failed")

        increment_counter("errors")

        print(f"[ERROR] Account {account_id}: {exc}")

        r53_status = "ERROR"
        r53_details = "Account access failed"

        all_rows = [
            blank_row(
                account,
                region,
                "ERROR",
                error=f"Account access failed: {exc}"
            )
            for region in REGIONS
        ]

    for row in all_rows:

        row["r53_rule_exists"] = r53_status
        row["r53_rule_details"] = r53_details

    return all_rows


# ==========================================================
# EXCEL CONFIGURATION
# ==========================================================

# (header, row key, width)
FIELDS = [
    ("OU Name", "ou_name", 24),
    ("OU Path", "ou_path", 42),
    ("Account Name", "account_name", 30),
    ("Account ID", "account_id", 18),
    ("Account Email", "email", 32),
    ("Account State", "account_state", 15),
    ("Region", "region", 18),
    (f"R53 Forward Rule ({TARGET_R53_DOMAIN})", "r53_rule_exists", 30),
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
    ("Endpoint Policy", "policy", 75),
    ("Error", "error", 55),
]

COLUMNS = [f[0] for f in FIELDS]

R53_COL = COLUMNS.index(FIELDS[7][0])


# ==========================================================
# EXCEL WORKSHEET HELPERS
# ==========================================================

def style_header_row(ws, height=32):

    for cell in ws[1]:

        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(
            horizontal="center",
            vertical="center",
            wrap_text=True
        )

    ws.row_dimensions[1].height = height


def style_inventory(ws):

    ws.freeze_panes = "A2"
    ws.sheet_view.showGridLines = False
    ws.auto_filter.ref = ws.dimensions

    style_header_row(ws)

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

        r53 = row[R53_COL]

        if r53.value == "YES":
            r53.fill = SUCCESS_FILL
        elif r53.value in ("NO", "NOT ASSOCIATED"):
            r53.fill = WARNING_FILL
        elif r53.value == "ERROR":
            r53.fill = ERROR_FILL

        if row[idx_policy].value:
            ws.row_dimensions[row[0].row].height = 100

        elif row[idx_error].value:
            ws.row_dimensions[row[0].row].height = 45


# ==========================================================
# SUMMARY CALCULATION
# ==========================================================

def build_summary_metrics(all_rows, accounts):

    endpoints = [r for r in all_rows if r["endpoint_present"] == "YES"]

    wildcard = [r for r in endpoints if r["wildcard_policy"] == "YES"]

    accounts_with_endpoint = {r["account_id"] for r in endpoints}

    accounts_with_wildcard = {r["account_id"] for r in wildcard}

    accounts_with_error = {
        r["account_id"]
        for r in all_rows
        if r["endpoint_present"] == "ERROR"
    }

    # r53 status is identical on every row of an account.
    r53_by_account = {}

    for r in all_rows:
        r53_by_account[r["account_id"]] = r["r53_rule_exists"]

    r53_yes = sum(1 for s in r53_by_account.values() if s == "YES")
    r53_unassoc = sum(
        1 for s in r53_by_account.values() if s == "NOT ASSOCIATED"
    )
    r53_no = sum(1 for s in r53_by_account.values() if s == "NO")
    r53_err = sum(1 for s in r53_by_account.values() if s == "ERROR")

    yes_accounts = {a for a, s in r53_by_account.items() if s == "YES"}

    return [
        ("SCOPE", None, None),
        ("Active accounts discovered", len(accounts), ""),
        ("Accounts scanned without account-level failure",
         stats["accounts_processed"], ""),
        ("Accounts that failed (could not assume role)",
         stats["accounts_failed"], ""),
        ("Accounts with any account/region error",
         len(accounts_with_error), ""),
        ("Regions scanned", len(REGIONS), ", ".join(REGIONS)),

        ("S3 VPC ENDPOINTS", None, None),
        ("Total S3 VPC endpoints", len(endpoints),
         "Counted per endpoint, across all regions"),
        ("Gateway endpoints",
         sum(1 for r in endpoints if r["endpoint_type"] == "Gateway"), ""),
        ("Interface endpoints",
         sum(1 for r in endpoints if r["endpoint_type"] == "Interface"), ""),
        ("Accounts with at least one S3 VPC endpoint",
         len(accounts_with_endpoint), ""),

        ("WILDCARD POLICY", None, None),
        ("VPC endpoints with wildcard policy", len(wildcard),
         "Allow / Principal * / Action * or s3:* / Resource *, no Condition"),
        ("Accounts containing a wildcard-policy VPC endpoint",
         len(accounts_with_wildcard),
         "Distinct accounts (not endpoint count)"),
        ("  Wildcard - Gateway endpoints",
         sum(1 for r in wildcard if r["endpoint_type"] == "Gateway"), ""),
        ("  Wildcard - Interface endpoints",
         sum(1 for r in wildcard if r["endpoint_type"] == "Interface"), ""),
        ("Accounts with S3 endpoints and NO wildcard policy",
         len(accounts_with_endpoint - accounts_with_wildcard), ""),

        (f"ROUTE 53 FORWARD RULE ({TARGET_R53_DOMAIN})", None, None),
        ("Accounts WITH the rule, associated to a VPC", r53_yes,
         "Rule owned by/shared with the account AND attached to >= 1 VPC"),
        ("Accounts with the rule NOT associated to any VPC", r53_unassoc,
         "Rule visible (e.g. shared) but not attached to a VPC"),
        ("Accounts WITHOUT the forwarding rule", r53_no, ""),
        ("Accounts where the check errored", r53_err, ""),
        ("Accounts with the associated rule AND a wildcard-policy endpoint",
         len(yes_accounts & accounts_with_wildcard), ""),
    ]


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

    summary_ws.sheet_view.showGridLines = False
    summary_ws.freeze_panes = "A2"

    style_header_row(summary_ws, height=26)

    summary_ws.column_dimensions["A"].width = 58
    summary_ws.column_dimensions["B"].width = 14
    summary_ws.column_dimensions["C"].width = 70

    for row in summary_ws.iter_rows(min_row=2):

        is_section = row[0].row in section_rows

        for cell in row:

            cell.font = BOLD_FONT if is_section else BODY_FONT
            cell.border = THIN_BORDER
            cell.alignment = Alignment(vertical="center", wrap_text=True)

            if is_section:
                cell.fill = SUBHEADER_FILL

        row[1].alignment = Alignment(horizontal="center", vertical="center")

    # ------------------------------------------------------
    # Inventory (single sheet, all accounts/regions/endpoints)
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
            r["endpoint_id"]
        )
    )

    for result in sorted_rows:

        inv_ws.append([result[key] for _, key, _ in FIELDS])

    style_inventory(inv_ws)

    # ------------------------------------------------------
    # Metadata / save
    # ------------------------------------------------------

    wb.properties.title = "AWS Organization S3 VPC Endpoint Inventory"
    wb.properties.subject = "S3 VPC Endpoint inventory with wildcard policy and R53 rule check"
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

    accounts, ou_registry = discover_organization()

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

                print(
                    f"[PROGRESS] {completed}/{len(accounts)} "
                    f"accounts completed"
                )

    write_excel(all_rows, accounts)

    elapsed = datetime.now() - start_time

    wildcard_endpoints = [
        r for r in all_rows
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
