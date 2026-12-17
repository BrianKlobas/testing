
#!/usr/bin/env python3

"""
AWS Organization - S3 VPC Endpoint Inventory

Discovers:
    - All AWS Organization accounts
    - All OUs, including nested OUs
    - Direct account membership per OU
    - S3 VPC Endpoints in configured regions
    - Gateway vs Interface endpoint types
    - Endpoint IDs, VPC IDs, states, and associated resources
    - Endpoint policy documents

Output:
    Excel workbook
    - Summary worksheet
    - One worksheet per OU
    - One worksheet for accounts directly under the Organization Root

Authentication:
    Uses default boto3 credentials/profile.
    Assumes OrganizationAccountAccessRole in member accounts.

Requirements:
    pip install boto3 openpyxl
"""

import boto3
import json
import os
import re
import threading

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from botocore.config import Config
from botocore.exceptions import ClientError, BotoCoreError

from openpyxl import Workbook
from openpyxl.styles import (
    Font,
    PatternFill,
    Border,
    Side,
    Alignment
)
from openpyxl.utils import get_column_letter
from openpyxl.formatting.rule import CellIsRule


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

HEADER_FILL = PatternFill(
    "solid",
    fgColor="1F4E78"
)

HEADER_FONT = Font(
    name="Calibri",
    size=10,
    bold=True,
    color="FFFFFF"
)

SUBHEADER_FILL = PatternFill(
    "solid",
    fgColor="D9EAF7"
)

SUCCESS_FILL = PatternFill(
    "solid",
    fgColor="E2F0D9"
)

WARNING_FILL = PatternFill(
    "solid",
    fgColor="FFF2CC"
)

ERROR_FILL = PatternFill(
    "solid",
    fgColor="FCE4D6"
)

THIN_BORDER = Border(
    bottom=Side(
        style="thin",
        color="D9E1F2"
    )
)

BODY_FONT = Font(
    name="Calibri",
    size=10
)

POLICY_FONT = Font(
    name="Consolas",
    size=9
)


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
# BASE AWS SESSION
# ==========================================================

BASE_SESSION = boto3.Session()

BASE_STS = BASE_SESSION.client(
    "sts",
    config=AWS_CONFIG
)

BASE_IDENTITY = BASE_STS.get_caller_identity()

CALLER_ACCOUNT_ID = BASE_IDENTITY["Account"]

print("=" * 70)
print("AWS S3 VPC ENDPOINT INVENTORY")
print("=" * 70)

print(f"Caller Account : {CALLER_ACCOUNT_ID}")
print(f"Profile        : {PROFILE_NAME}")
print(f"Regions        : {', '.join(REGIONS)}")
print(f"Workers        : {MAX_WORKERS}")
print()


# ==========================================================
# ORGANIZATIONS DISCOVERY
# ==========================================================

def get_all_pages(client, operation, result_key, **kwargs):

    paginator = client.get_paginator(operation)

    results = []

    for page in paginator.paginate(**kwargs):
        results.extend(page.get(result_key, []))

    return results


def discover_organization():

    print("[ORG] Connecting to AWS Organizations...")

    org = BASE_SESSION.client(
        "organizations",
        config=AWS_CONFIG
    )

    roots = get_all_pages(
        org,
        "list_roots",
        "Roots"
    )

    if not roots:
        raise RuntimeError("No AWS Organization root found.")

    organization_data = []

    def walk_parent(parent_id, parent_path):

        # ----------------------------------------------
        # Accounts directly attached to this parent
        # ----------------------------------------------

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
                "ou_name": parent_path[-1],
                "ou_path": " / ".join(parent_path),
            })

        # ----------------------------------------------
        # Discover child OUs recursively
        # ----------------------------------------------

        child_ous = get_all_pages(
            org,
            "list_organizational_units_for_parent",
            "OrganizationalUnits",
            ParentId=parent_id
        )

        for child in child_ous:

            child_id = child["Id"]
            child_name = child["Name"]

            child_path = parent_path + [child_name]

            print(
                f"[ORG] Discovered OU: "
                f"{' / '.join(child_path)}"
            )

            walk_parent(
                child_id,
                child_path
            )

    # ----------------------------------------------
    # Start at organization root
    # ----------------------------------------------

    for root in roots:

        root_id = root["Id"]
        root_name = "Organization Root"

        walk_parent(
            root_id,
            [root_name]
        )

    # Include root-level accounts in their own worksheet.
    # They are already discovered by walk_parent.

    increment_counter(
        "accounts_discovered",
        len(organization_data)
    )

    print()
    print(
        f"[ORG] Total active accounts discovered: "
        f"{len(organization_data)}"
    )

    return organization_data


# ==========================================================
# ACCOUNT SESSION / ROLE ASSUMPTION
# ==========================================================

def get_account_session(account_id):

    # If the current credentials belong to the account,
    # use them directly rather than assuming a role.

    if account_id == CALLER_ACCOUNT_ID:
        return BASE_SESSION

    role_arn = (
        f"arn:aws:iam::{account_id}:role/{ROLE_NAME}"
    )

    sts = BASE_SESSION.client(
        "sts",
        config=AWS_CONFIG
    )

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
# POLICY FORMATTING
# ==========================================================

def format_policy(policy_document):

    if not policy_document:
        return "No policy document returned"

    try:

        if isinstance(policy_document, str):
            parsed = json.loads(policy_document)
        else:
            parsed = policy_document

        return json.dumps(
            parsed,
            indent=2,
            sort_keys=True
        )

    except (ValueError, TypeError):

        return str(policy_document)


# ==========================================================
# S3 VPC ENDPOINT DISCOVERY
# ==========================================================

def inspect_region(
    session,
    account,
    region
):

    rows = []

    increment_counter("regions_checked")

    try:

        ec2 = session.client(
            "ec2",
            region_name=region,
            config=AWS_CONFIG
        )

        service_name = (
            f"com.amazonaws.{region}.s3"
        )

        endpoints = get_all_pages(
            ec2,
            "describe_vpc_endpoints",
            "VpcEndpoints",
            Filters=[
                {
                    "Name": "service-name",
                    "Values": [service_name]
                }
            ]
        )

        if not endpoints:

            rows.append({
                **account,
                "region": region,
                "endpoint_present": "NO",
                "endpoint_id": "",
                "endpoint_type": "",
                "endpoint_state": "",
                "vpc_id": "",
                "service_name": service_name,
                "private_dns_enabled": "",
                "subnet_ids": "",
                "route_table_ids": "",
                "policy": "",
                "error": ""
            })

            return rows

        # ----------------------------------------------
        # One row per S3 endpoint
        # ----------------------------------------------

        for endpoint in endpoints:

            endpoint_type = endpoint.get(
                "VpcEndpointType",
                "UNKNOWN"
            )

            increment_counter("endpoints_found")

            if endpoint_type == "Gateway":
                increment_counter("gateway_endpoints")

            elif endpoint_type == "Interface":
                increment_counter("interface_endpoints")

            policy = format_policy(
                endpoint.get("PolicyDocument")
            )

            rows.append({
                **account,
                "region": region,
                "endpoint_present": "YES",
                "endpoint_id": endpoint.get("VpcEndpointId", ""),
                "endpoint_type": endpoint_type,
                "endpoint_state": endpoint.get("State", ""),
                "vpc_id": endpoint.get("VpcId", ""),
                "service_name": endpoint.get("ServiceName", ""),
                "private_dns_enabled": endpoint.get(
                    "PrivateDnsEnabled", ""
                ),
                "subnet_ids": ", ".join(
                    endpoint.get("SubnetIds", [])
                ),
                "route_table_ids": ", ".join(
                    endpoint.get("RouteTableIds", [])
                ),
                "policy": policy,
                "error": ""
            })

        return rows

    except (ClientError, BotoCoreError, Exception) as exc:

        increment_counter("errors")

        rows.append({
            **account,
            "region": region,
            "endpoint_present": "ERROR",
            "endpoint_id": "",
            "endpoint_type": "",
            "endpoint_state": "",
            "vpc_id": "",
            "service_name": f"com.amazonaws.{region}.s3",
            "private_dns_enabled": "",
            "subnet_ids": "",
            "route_table_ids": "",
            "policy": "",
            "error": str(exc)
        })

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

    try:

        session = get_account_session(account_id)

        for region in REGIONS:

            rows = inspect_region(
                session,
                account,
                region
            )

            all_rows.extend(rows)

        increment_counter("accounts_processed")

    except Exception as exc:

        increment_counter("accounts_failed")
        increment_counter("errors")

        print(
            f"[ERROR] Account {account_id}: {exc}"
        )

        # Preserve failed accounts in the report.

        for region in REGIONS:

            all_rows.append({
                **account,
                "region": region,
                "endpoint_present": "ERROR",
                "endpoint_id": "",
                "endpoint_type": "",
                "endpoint_state": "",
                "vpc_id": "",
                "service_name": "",
                "private_dns_enabled": "",
                "subnet_ids": "",
                "route_table_ids": "",
                "policy": "",
                "error": f"Account access failed: {exc}"
            })

    return all_rows


# ==========================================================
# EXCEL HELPERS
# ==========================================================

COLUMNS = [
    "OU Name",
    "OU Path",
    "Account Name",
    "Account ID",
    "Account Email",
    "Account State",
    "Region",
    "S3 Endpoint Present",
    "VPC Endpoint ID",
    "Endpoint Type",
    "Endpoint State",
    "VPC ID",
    "Service Name",
    "Private DNS Enabled",
    "Subnet IDs",
    "Route Table IDs",
    "Endpoint Policy",
    "Error"
]


COLUMN_WIDTHS = {
    "OU Name": 24,
    "OU Path": 42,
    "Account Name": 30,
    "Account ID": 18,
    "Account Email": 32,
    "Account State": 15,
    "Region": 18,
    "S3 Endpoint Present": 20,
    "VPC Endpoint ID": 25,
    "Endpoint Type": 17,
    "Endpoint State": 17,
    "VPC ID": 23,
    "Service Name": 35,
    "Private DNS Enabled": 20,
    "Subnet IDs": 35,
    "Route Table IDs": 35,
    "Endpoint Policy": 75,
    "Error": 55
}


def safe_sheet_name(name, used_names):

    # Excel worksheet names cannot contain these characters.

    name = re.sub(
        r'[\\/*?:\[\]]',
        "_",
        name
    )

    name = name.strip("'") or "OU"

    base = name[:31]
    candidate = base

    counter = 1

    while candidate.lower() in used_names:

        suffix = f"_{counter}"
        candidate = base[:31 - len(suffix)] + suffix
        counter += 1

    used_names.add(candidate.lower())

    return candidate


def style_worksheet(ws):

    ws.freeze_panes = "A2"

    ws.sheet_view.showGridLines = False

    ws.auto_filter.ref = ws.dimensions

    for cell in ws[1]:

        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT

        cell.alignment = Alignment(
            horizontal="center",
            vertical="center",
            wrap_text=True
        )

    ws.row_dimensions[1].height = 32

    for column_index, header in enumerate(
        COLUMNS,
        start=1
    ):

        column_letter = get_column_letter(
            column_index
        )

        ws.column_dimensions[
            column_letter
        ].width = COLUMN_WIDTHS.get(header, 20)

    # Body formatting

    for row in ws.iter_rows(min_row=2):

        for cell in row:

            cell.font = BODY_FONT

            cell.border = THIN_BORDER

            cell.alignment = Alignment(
                vertical="top",
                wrap_text=True
            )

        # Endpoint policy column
        policy_cell = row[COLUMNS.index("Endpoint Policy")]

        policy_cell.font = POLICY_FONT

        # Status column
        status_cell = row[
            COLUMNS.index("S3 Endpoint Present")
        ]

        if status_cell.value == "YES":
            status_cell.fill = SUCCESS_FILL

        elif status_cell.value == "NO":
            status_cell.fill = WARNING_FILL

        elif status_cell.value == "ERROR":
            status_cell.fill = ERROR_FILL

        # Type column
        type_cell = row[
            COLUMNS.index("Endpoint Type")
        ]

        if type_cell.value == "Gateway":
            type_cell.fill = SUCCESS_FILL

        elif type_cell.value == "Interface":
            type_cell.fill = SUBHEADER_FILL

        # Policy and error rows can contain lengthy text.
        if policy_cell.value:
            ws.row_dimensions[
                policy_cell.row
            ].height = 100

        error_cell = row[COLUMNS.index("Error")]

        if error_cell.value:
            ws.row_dimensions[
                error_cell.row
            ].height = 45


# ==========================================================
# WRITE OU WORKSHEETS
# ==========================================================

def create_account_row(account, region, endpoint):

    return [
        account["ou_name"],
        account["ou_path"],
        account["account_name"],
        account["account_id"],
        account["email"],
        account["account_state"],
        region,
        endpoint["endpoint_present"],
        endpoint["endpoint_id"],
        endpoint["endpoint_type"],
        endpoint["endpoint_state"],
        endpoint["vpc_id"],
        endpoint["service_name"],
        endpoint["private_dns_enabled"],
        endpoint["subnet_ids"],
        endpoint["route_table_ids"],
        endpoint["policy"],
        endpoint["error"]
    ]


def write_excel(all_rows, accounts):

    print()
    print("[EXCEL] Building workbook...")

    wb = Workbook()

    summary_ws = wb.active
    summary_ws.title = "Summary"

    # ------------------------------------------------------
    # Group inventory by OU
    # ------------------------------------------------------

    grouped_rows = {}

    for account in accounts:

        key = account["ou_id"]

        grouped_rows.setdefault(
            key,
            {
                "ou_name": account["ou_name"],
                "ou_path": account["ou_path"],
                "rows": []
            }
        )

    for result in all_rows:

        key = result["ou_id"]

        if key not in grouped_rows:
            grouped_rows[key] = {
                "ou_name": result["ou_name"],
                "ou_path": result["ou_path"],
                "rows": []
            }

        grouped_rows[key]["rows"].append(result)

    # ------------------------------------------------------
    # Summary worksheet
    # ------------------------------------------------------

    summary_headers = [
        "OU Name",
        "OU Path",
        "Accounts",
        "Regions Checked",
        "S3 Endpoints",
        "Gateway Endpoints",
        "Interface Endpoints",
        "Regions Without Endpoint",
        "Errors"
    ]

    summary_ws.append(summary_headers)

    used_names = {"summary"}

    # ------------------------------------------------------
    # One worksheet per OU
    # ------------------------------------------------------

    for ou_id, group in grouped_rows.items():

        sheet_name = safe_sheet_name(
            group["ou_path"],
            used_names
        )

        ws = wb.create_sheet(sheet_name)

        ws.append(COLUMNS)

        ou_rows = group["rows"]

        for result in ou_rows:

            row = create_account_row(
                result,
                result["region"],
                result
            )

            ws.append(row)

        style_worksheet(ws)

        # --------------------------------------------------
        # OU-level summary statistics
        # --------------------------------------------------

        ou_accounts = [
            account for account in accounts
            if account["ou_id"] == ou_id
        ]

        ou_endpoints = [
            row for row in ou_rows
            if row["endpoint_present"] == "YES"
        ]

        ou_no_endpoint = [
            row for row in ou_rows
            if row["endpoint_present"] == "NO"
        ]

        ou_errors = [
            row for row in ou_rows
            if row["endpoint_present"] == "ERROR"
        ]

        summary_ws.append([
            group["ou_name"],
            group["ou_path"],
            len(ou_accounts),
            len(ou_accounts) * len(REGIONS),
            len(ou_endpoints),
            sum(
                1 for row in ou_endpoints
                if row["endpoint_type"] == "Gateway"
            ),
            sum(
                1 for row in ou_endpoints
                if row["endpoint_type"] == "Interface"
            ),
            len(ou_no_endpoint),
            len(ou_errors)
        ])

    # ------------------------------------------------------
    # Summary styling
    # ------------------------------------------------------

    summary_ws.freeze_panes = "A2"
    summary_ws.sheet_view.showGridLines = False
    summary_ws.auto_filter.ref = summary_ws.dimensions

    for cell in summary_ws[1]:

        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT

        cell.alignment = Alignment(
            horizontal="center",
            vertical="center",
            wrap_text=True
        )

    summary_ws.row_dimensions[1].height = 35

    summary_widths = [
        25, 45, 15, 18, 16, 19, 20, 25, 15
    ]

    for index, width in enumerate(
        summary_widths,
        start=1
    ):

        summary_ws.column_dimensions[
            get_column_letter(index)
        ].width = width

    for row in summary_ws.iter_rows(min_row=2):

        for cell in row:

            cell.font = BODY_FONT
            cell.border = THIN_BORDER

            cell.alignment = Alignment(
                vertical="center",
                wrap_text=True
            )

    # ------------------------------------------------------
    # Workbook metadata
    # ------------------------------------------------------

    wb.properties.title = (
        "AWS Organization S3 VPC Endpoint Inventory"
    )

    wb.properties.subject = (
        "S3 Gateway and Interface Endpoint Inventory"
    )

    wb.properties.creator = "AWS Inventory Automation"

    wb.save(OUTPUT_FILE)

    print(
        f"[EXCEL] Workbook saved: {OUTPUT_FILE}"
    )


# ==========================================================
# MAIN
# ==========================================================

def main():

    start_time = datetime.now()

    # ----------------------------------------------
    # Discover organization
    # ----------------------------------------------

    accounts = discover_organization()

    if not accounts:

        print("[WARNING] No active accounts discovered.")
        return

    # ----------------------------------------------
    # Process accounts concurrently
    # ----------------------------------------------

    print()
    print(
        f"[SCAN] Starting inventory using "
        f"{MAX_WORKERS} workers..."
    )

    all_rows = []

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(
                process_account,
                account
            ): account
            for account in accounts
        }

        completed = 0

        for future in as_completed(futures):

            account = futures[future]

            completed += 1

            try:

                results = future.result()

                all_rows.extend(results)

            except Exception as exc:

                increment_counter("errors")

                print(
                    f"[ERROR] {account['account_id']}: {exc}"
                )

            if completed % 10 == 0 or completed == len(accounts):

                print(
                    f"[PROGRESS] "
                    f"{completed}/{len(accounts)} accounts "
                    f"completed"
                )

    # ----------------------------------------------
    # Generate Excel workbook
    # ----------------------------------------------

    write_excel(
        all_rows,
        accounts
    )

    # ----------------------------------------------
    # Final statistics
    # ----------------------------------------------

    elapsed = datetime.now() - start_time

    print()
    print("=" * 70)
    print("INVENTORY COMPLETE")
    print("=" * 70)

    print(f"Accounts Discovered : {stats['accounts_discovered']}")
    print(f"Accounts Processed  : {stats['accounts_processed']}")
    print(f"Account Failures    : {stats['accounts_failed']}")
    print(f"Regions Checked     : {stats['regions_checked']}")
    print(f"Total S3 Endpoints  : {stats['endpoints_found']}")
    print(f"Gateway Endpoints   : {stats['gateway_endpoints']}")
    print(f"Interface Endpoints : {stats['interface_endpoints']}")
    print(f"Errors              : {stats['errors']}")

    print(f"Elapsed Time        : {elapsed}")
    print(f"Excel Output        : {OUTPUT_FILE}")

    print("=" * 70)


if __name__ == "__main__":
    main()
