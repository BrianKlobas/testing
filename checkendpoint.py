
#!/usr/bin/env python3

"""
AWS Organization - S3 VPC Endpoint Inventory

Features:
    - Discovers all AWS Organization roots and OUs.
    - Recursively discovers every nested OU.
    - Maintains an independent OU registry.
    - Creates one Excel worksheet for EVERY OU.
    - Includes empty OUs with no accounts.
    - Includes accounts directly under the Organization Root.
    - Scans S3 VPC endpoints across configured regions.
    - Identifies Gateway and Interface endpoints.
    - Retrieves endpoint policies.
    - Uses 50 concurrent account workers.
    - Uses default AWS credentials/profile.
    - Assumes OrganizationAccountAccessRole in member accounts.

Excel:
    - Summary worksheet.
    - One worksheet per OU.
    - One worksheet per Organization Root.
    - Explicitly identifies empty OUs.
    - One row per account/region/endpoint.
    - Includes regions without S3 endpoints.
    - Includes account and region errors.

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
# ORGANIZATIONS PAGINATION
# ==========================================================

def get_all_pages(client, operation, result_key, **kwargs):

    paginator = client.get_paginator(operation)

    results = []

    for page in paginator.paginate(**kwargs):

        results.extend(
            page.get(result_key, [])
        )

    return results


# ==========================================================
# ORGANIZATIONS DISCOVERY
# ==========================================================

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
        raise RuntimeError(
            "No AWS Organization root found."
        )

    organization_data = []

    # Independent registry of all OUs and roots.
    # This is NOT dependent on account discovery.
    ou_registry = {}

    def walk_parent(
        parent_id,
        parent_path,
        parent_name,
        parent_type
    ):

        # --------------------------------------------------
        # Register OU/root immediately.
        # Even empty OUs are preserved.
        # --------------------------------------------------

        ou_registry[parent_id] = {
            "ou_id": parent_id,
            "ou_name": parent_name,
            "ou_path": " / ".join(parent_path),
            "parent_id": (
                parent_path[-2]
                if len(parent_path) > 1
                else ""
            ),
            "type": parent_type
        }

        # --------------------------------------------------
        # Discover accounts directly under this parent.
        # --------------------------------------------------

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

        # --------------------------------------------------
        # Discover child OUs recursively.
        # --------------------------------------------------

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
                child_path,
                child_name,
                "OU"
            )

    # ------------------------------------------------------
    # Start at every organization root.
    # ------------------------------------------------------

    for root in roots:

        root_id = root["Id"]
        root_name = root["Name"]

        root_path = [
            root_name
        ]

        print(
            f"[ORG] Discovered Root: {root_name}"
        )

        walk_parent(
            root_id,
            root_path,
            root_name,
            "ROOT"
        )

    increment_counter(
        "accounts_discovered",
        len(organization_data)
    )

    empty_ous = [
        ou
        for ou_id, ou in ou_registry.items()
        if ou["type"] == "OU"
        and not any(
            account["ou_id"] == ou_id
            for account in organization_data
        )
    ]

    print()
    print(
        f"[ORG] Total roots/OUs discovered: "
        f"{len(ou_registry)}"
    )

    print(
        f"[ORG] Total OUs discovered: "
        f"{sum(1 for x in ou_registry.values() if x['type'] == 'OU')}"
    )

    print(
        f"[ORG] Empty OUs discovered: "
        f"{len(empty_ous)}"
    )

    print(
        f"[ORG] Active accounts discovered: "
        f"{len(organization_data)}"
    )

    return organization_data, ou_registry


# ==========================================================
# ACCOUNT SESSION / ROLE ASSUMPTION
# ==========================================================

def get_account_session(account_id):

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

        # --------------------------------------------------
        # No endpoint found.
        # Still create a row for this account/region.
        # --------------------------------------------------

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

        # --------------------------------------------------
        # One row per S3 endpoint.
        # --------------------------------------------------

        for endpoint in endpoints:

            endpoint_type = endpoint.get(
                "VpcEndpointType",
                "UNKNOWN"
            )

            increment_counter("endpoints_found")

            if endpoint_type == "Gateway":

                increment_counter(
                    "gateway_endpoints"
                )

            elif endpoint_type == "Interface":

                increment_counter(
                    "interface_endpoints"
                )

            policy = format_policy(
                endpoint.get("PolicyDocument")
            )

            rows.append({
                **account,
                "region": region,
                "endpoint_present": "YES",
                "endpoint_id": endpoint.get(
                    "VpcEndpointId", ""
                ),
                "endpoint_type": endpoint_type,
                "endpoint_state": endpoint.get(
                    "State", ""
                ),
                "vpc_id": endpoint.get(
                    "VpcId", ""
                ),
                "service_name": endpoint.get(
                    "ServiceName", ""
                ),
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

    except Exception as exc:

        increment_counter("errors")

        rows.append({
            **account,
            "region": region,
            "endpoint_present": "ERROR",
            "endpoint_id": "",
            "endpoint_type": "",
            "endpoint_state": "",
            "vpc_id": "",
            "service_name": (
                f"com.amazonaws.{region}.s3"
            ),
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

        session = get_account_session(
            account_id
        )

        for region in REGIONS:

            rows = inspect_region(
                session,
                account,
                region
            )

            all_rows.extend(rows)

        increment_counter(
            "accounts_processed"
        )

    except Exception as exc:

        increment_counter(
            "accounts_failed"
        )

        increment_counter("errors")

        print(
            f"[ERROR] Account {account_id}: {exc}"
        )

        # Preserve failed accounts in Excel.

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
# EXCEL CONFIGURATION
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


# ==========================================================
# EXCEL WORKSHEET HELPERS
# ==========================================================

def safe_sheet_name(name, used_names):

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

        candidate = (
            base[:31 - len(suffix)]
            + suffix
        )

        counter += 1

    used_names.add(
        candidate.lower()
    )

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
        ].width = COLUMN_WIDTHS.get(
            header,
            20
        )

    for row in ws.iter_rows(min_row=2):

        for cell in row:

            cell.font = BODY_FONT

            cell.border = THIN_BORDER

            cell.alignment = Alignment(
                vertical="top",
                wrap_text=True
            )

        policy_cell = row[
            COLUMNS.index("Endpoint Policy")
        ]

        policy_cell.font = POLICY_FONT

        status_cell = row[
            COLUMNS.index("S3 Endpoint Present")
        ]

        if status_cell.value == "YES":

            status_cell.fill = SUCCESS_FILL

        elif status_cell.value == "NO":

            status_cell.fill = WARNING_FILL

        elif status_cell.value == "ERROR":

            status_cell.fill = ERROR_FILL

        type_cell = row[
            COLUMNS.index("Endpoint Type")
        ]

        if type_cell.value == "Gateway":

            type_cell.fill = SUCCESS_FILL

        elif type_cell.value == "Interface":

            type_cell.fill = SUBHEADER_FILL

        if policy_cell.value:

            ws.row_dimensions[
                policy_cell.row
            ].height = 100

        error_cell = row[
            COLUMNS.index("Error")
        ]

        if error_cell.value:

            ws.row_dimensions[
                error_cell.row
            ].height = 45


# ==========================================================
# EXCEL ROW CREATION
# ==========================================================

def create_account_row(result):

    return [
        result["ou_name"],
        result["ou_path"],
        result["account_name"],
        result["account_id"],
        result["email"],
        result["account_state"],
        result["region"],
        result["endpoint_present"],
        result["endpoint_id"],
        result["endpoint_type"],
        result["endpoint_state"],
        result["vpc_id"],
        result["service_name"],
        result["private_dns_enabled"],
        result["subnet_ids"],
        result["route_table_ids"],
        result["policy"],
        result["error"]
    ]


# ==========================================================
# WRITE EXCEL WORKBOOK
# ==========================================================

def write_excel(
    all_rows,
    accounts,
    ou_registry
):

    print()
    print("[EXCEL] Building workbook...")

    wb = Workbook()

    summary_ws = wb.active

    summary_ws.title = "Summary"

    # ------------------------------------------------------
    # Group inventory by OU ID.
    # Registry contains ALL OUs, including empty OUs.
    # ------------------------------------------------------

    grouped_rows = {
        ou_id: []
        for ou_id in ou_registry
    }

    for result in all_rows:

        ou_id = result["ou_id"]

        grouped_rows.setdefault(
            ou_id,
            []
        ).append(result)

    # ------------------------------------------------------
    # Summary worksheet headers.
    # ------------------------------------------------------

    summary_headers = [
        "Type",
        "OU Name",
        "OU ID",
        "OU Path",
        "Accounts",
        "Regions Checked",
        "S3 Endpoints",
        "Gateway Endpoints",
        "Interface Endpoints",
        "Regions Without Endpoint",
        "Errors",
        "OU Status"
    ]

    summary_ws.append(
        summary_headers
    )

    used_names = {
        "summary"
    }

    # ------------------------------------------------------
    # Create one worksheet for EVERY OU and root.
    # ------------------------------------------------------

    for ou_id, ou_info in ou_registry.items():

        sheet_name = safe_sheet_name(
            ou_info["ou_path"],
            used_names
        )

        ws = wb.create_sheet(
            sheet_name
        )

        # Every OU gets headers, even if empty.
        ws.append(COLUMNS)

        ou_rows = grouped_rows.get(
            ou_id,
            []
        )

        # --------------------------------------------------
        # Add endpoint inventory rows.
        # --------------------------------------------------

        for result in ou_rows:

            ws.append(
                create_account_row(result)
            )

        # --------------------------------------------------
        # Explicitly identify empty OUs.
        # --------------------------------------------------

        ou_accounts = [
            account
            for account in accounts
            if account["ou_id"] == ou_id
        ]

        if not ou_accounts:

            ws.append([
                ou_info["ou_name"],
                ou_info["ou_path"],
                "NO ACCOUNTS IN THIS OU",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                ""
            ])

            # Highlight the empty OU message.
            empty_row = ws.max_row

            ws.cell(
                row=empty_row,
                column=3
            ).fill = WARNING_FILL

            ws.cell(
                row=empty_row,
                column=3
            ).font = Font(
                bold=True,
                color="9C6500"
            )

        # --------------------------------------------------
        # Style OU worksheet.
        # --------------------------------------------------

        style_worksheet(ws)

        # --------------------------------------------------
        # Calculate OU-level statistics.
        # --------------------------------------------------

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

        regions_checked = len(ou_rows)

        if not ou_accounts:

            ou_status = "EMPTY OU"

        elif ou_errors:

            ou_status = "CHECK ERRORS"

        else:

            ou_status = "COMPLETE"

        # --------------------------------------------------
        # Add OU to organization summary.
        # --------------------------------------------------

        summary_ws.append([
            ou_info["type"],
            ou_info["ou_name"],
            ou_id,
            ou_info["ou_path"],
            len(ou_accounts),
            regions_checked,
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
            len(ou_errors),
            ou_status
        ])

        print(
            f"[EXCEL] Created worksheet: "
            f"{sheet_name} "
            f"({len(ou_accounts)} accounts)"
        )

    # ------------------------------------------------------
    # Style summary worksheet.
    # ------------------------------------------------------

    summary_ws.freeze_panes = "A2"

    summary_ws.sheet_view.showGridLines = False

    summary_ws.auto_filter.ref = (
        summary_ws.dimensions
    )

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
        12,
        25,
        22,
        45,
        12,
        18,
        16,
        19,
        20,
        25,
        12,
        18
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

        status_cell = row[11]

        if status_cell.value == "EMPTY OU":

            status_cell.fill = WARNING_FILL

        elif status_cell.value == "CHECK ERRORS":

            status_cell.fill = ERROR_FILL

        elif status_cell.value == "COMPLETE":

            status_cell.fill = SUCCESS_FILL

    # ------------------------------------------------------
    # Workbook metadata.
    # ------------------------------------------------------

    wb.properties.title = (
        "AWS Organization S3 VPC Endpoint Inventory"
    )

    wb.properties.subject = (
        "All OU S3 Gateway and Interface Endpoint Inventory"
    )

    wb.properties.creator = (
        "AWS Inventory Automation"
    )

    wb.save(OUTPUT_FILE)

    print()
    print(
        f"[EXCEL] Workbook saved: {OUTPUT_FILE}"
    )

    print(
        f"[EXCEL] Total worksheets: "
        f"{len(ou_registry) + 1}"
    )

    print(
        f"[EXCEL] OU/root worksheets: "
        f"{len(ou_registry)}"
    )


# ==========================================================
# MAIN
# ==========================================================

def main():

    start_time = datetime.now()

    # ------------------------------------------------------
    # Discover entire organization.
    # ------------------------------------------------------

    accounts, ou_registry = discover_organization()

    if not ou_registry:

        print(
            "[WARNING] No OUs or roots discovered."
        )

        return

    # ------------------------------------------------------
    # Process accounts concurrently.
    # ------------------------------------------------------

    all_rows = []

    if accounts:

        print()
        print(
            f"[SCAN] Starting inventory using "
            f"{MAX_WORKERS} workers..."
        )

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
                        f"[ERROR] "
                        f"{account['account_id']}: {exc}"
                    )

                if (
                    completed % 10 == 0
                    or completed == len(accounts)
                ):

                    print(
                        f"[PROGRESS] "
                        f"{completed}/{len(accounts)} "
                        f"accounts completed"
                    )

    else:

        print(
            "[SCAN] No active accounts found. "
            "Generating OU worksheets anyway."
        )

    # ------------------------------------------------------
    # Generate Excel workbook.
    # ------------------------------------------------------

    write_excel(
        all_rows,
        accounts,
        ou_registry
    )

    # ------------------------------------------------------
    # Final statistics.
    # ------------------------------------------------------

    elapsed = datetime.now() - start_time

    total_ous = sum(
        1
        for item in ou_registry.values()
        if item["type"] == "OU"
    )

    total_roots = sum(
        1
        for item in ou_registry.values()
        if item["type"] == "ROOT"
    )

    empty_ous = sum(
        1
        for ou_id, item in ou_registry.items()
        if item["type"] == "OU"
        and not any(
            account["ou_id"] == ou_id
            for account in accounts
        )
    )

    print()
    print("=" * 70)
    print("INVENTORY COMPLETE")
    print("=" * 70)

    print(f"Organization Roots : {total_roots}")
    print(f"Total OUs          : {total_ous}")
    print(f"Empty OUs          : {empty_ous}")
    print(f"Total Worksheets   : {total_ous + total_roots + 1}")

    print("-" * 70)

    print(
        f"Accounts Discovered : "
        f"{stats['accounts_discovered']}"
    )

    print(
        f"Accounts Processed  : "
        f"{stats['accounts_processed']}"
    )

    print(
        f"Account Failures    : "
        f"{stats['accounts_failed']}"
    )

    print(
        f"Regions Checked     : "
        f"{stats['regions_checked']}"
    )

    print(
        f"Total S3 Endpoints  : "
        f"{stats['endpoints_found']}"
    )

    print(
        f"Gateway Endpoints   : "
        f"{stats['gateway_endpoints']}"
    )

    print(
        f"Interface Endpoints : "
        f"{stats['interface_endpoints']}"
    )

    print(
        f"Errors              : "
        f"{stats['errors']}"
    )

    print("-" * 70)

    print(f"Elapsed Time        : {elapsed}")

    print(f"Excel Output        : {OUTPUT_FILE}")

    print("=" * 70)


if __name__ == "__main__":

    main()
