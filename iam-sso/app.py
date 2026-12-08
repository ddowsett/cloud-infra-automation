"""IAM Identity Center / IAM policy self-service (Flask), served at /iam-sso/.

Two functions:
  1. Create a new Identity Center permission set (optionally assign it to a group).
  2. Edit existing IAM policies in child accounts: customer-managed policies
     (new default version) and inline role policies.

Reads (policy/role inventory + current documents) come from the org AWS Config
aggregator. Writes go through STS AssumeRole into the child account, and the
permission set calls go to the Identity Center admin account.

Every write supports dry_run (returns a diff / validated request, changes nothing).
"""
import difflib
import json
import logging
import os
import re
import time
import urllib.parse
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError
from flask import Flask, jsonify, request, send_from_directory

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

# --- configuration (env, set in deploy/iam-sso.service) ---------------------
AGGREGATOR = os.environ.get("CONFIG_AGGREGATOR_NAME", "")
CONFIG_REGION = os.environ.get("CONFIG_REGION", "us-west-2")
SPOKE_ROLE = os.environ.get("IAM_EDIT_ROLE_NAME", "CsaaIdentityCenterPolicyEditRole")
# Role in the Identity Center admin account (management or delegated admin).
# Empty = use the instance credentials directly.
SSO_ADMIN_ROLE_ARN = os.environ.get("SSO_ADMIN_ROLE_ARN", "")
SSO_REGION = os.environ.get("SSO_REGION", "us-west-2")
# DynamoDB table (tooling account) with one record per applied change. Empty = disabled.
REQUESTS_TABLE = os.environ.get("REQUESTS_TABLE", "csaa-identity-center-requests")
REQUESTS_REGION = os.environ.get("REQUESTS_REGION", "us-west-2")
# Optional allow-list of signed-in emails (nginx already enforces the AD group).
# Empty = trust nginx/oauth2-proxy group check only.
ALLOWED_USERS = {u.strip().lower() for u in os.environ.get("ALLOWED_USERS", "").split(",") if u.strip()}

# Never edit these: Identity Center managed roles, service-linked roles, and the
# roles this tooling itself relies on.
PROTECTED_ROLE_PREFIXES = ("AWSReservedSSO_", "AWSServiceRole", "CloudInfraEc2Role", "CsaaIdentityCenterPolicyEditRole",
                           "CsaaRoute53ZoneSharingRole", "CsaaInfraResolverReadRole")
PROTECTED_POLICY_NAMES = ("CsaaIdentityCenterPolicyEditPolicy",)

# Max rows returned to the pick lists (largest account has ~1,000 policies).
LIST_LIMIT = 2000

# ServiceNow request that authorizes a change: REQ followed by exactly 7 digits.
REQUEST_RE = re.compile(r"^REQ\d{7}$")

ACCOUNT_RE = re.compile(r"^\d{12}$")
NAME_RE = re.compile(r"^[\w+=,.@-]{1,128}$")
PS_NAME_RE = re.compile(r"^[\w+=,.@-]{1,32}$")
SEARCH_RE = re.compile(r"^[\w+=,.@/:-]{0,128}$")
POLICY_ARN_RE = re.compile(r"^arn:aws:iam::(\d{12}):policy/[\w+=,.@/-]{1,512}$")
AWS_MANAGED_ARN_RE = re.compile(r"^arn:aws:iam::aws:policy/[\w+=,.@/-]{1,512}$")

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("iam-sso")


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


@app.errorhandler(ApiError)
def _api_error(e):
    return jsonify({"error": e.message}), e.status


@app.errorhandler(ClientError)
def _client_error(e):
    err = e.response.get("Error", {})
    logger.warning(json.dumps({"event": "aws_error", "code": err.get("Code"), "msg": err.get("Message")}))
    return jsonify({"error": f"{err.get('Code')}: {err.get('Message')}"}), 502


@app.before_request
def _authz():
    if request.path.startswith("/static"):
        return None
    if ALLOWED_USERS and _user().lower() not in ALLOWED_USERS:
        return jsonify({"error": "Not authorized."}), 403
    return None


def _user():
    return request.headers.get("X-Auth-User") or request.headers.get("X-Forwarded-User") or "unknown"


def _request_number(body, required):
    """ServiceNow request number. Required for writes, optional for previews."""
    value = (body.get("request_number") or "").strip().upper()
    if not value:
        if required:
            raise ApiError("A ServiceNow request number (e.g. REQ0011122) is required to apply changes.")
        return None
    if not REQUEST_RE.match(value):
        raise ApiError("Request number must be REQ followed by 7 digits (e.g. REQ0011122).")
    return value


def _session_name(req):
    """STS session name, so CloudTrail shows the ticket and user for every write."""
    who = re.sub(r"[^\w+=,.@-]", "_", _user())
    return f"iam-sso-{req or 'preview'}-{who}"


def audit(action, **fields):
    """Log an applied change to journald and record it in the requests table."""
    logger.info(json.dumps({"event": "audit", "action": action, "user": _user(), **fields}, default=str))
    record_request(action, fields)


_requests_table = None


def _change_target(action, fields):
    """Top-level 'which account / what changed' attributes for the requests table."""
    if action in ("edit_managed_policy", "create_managed_policy"):
        return {"account_id": fields["account"], "target_type": "managed_policy",
                "policy_name": fields["policy"].rsplit("/", 1)[-1], "policy_arn": fields["policy"]}
    if action == "edit_inline_role_policy":
        return {"account_id": fields["account"], "target_type": "role_inline_policy",
                "role_name": fields["role"], "policy_name": fields["policy"]}
    if action == "create_permission_set":
        # The permission set lives in the Identity Center account; assigned_accounts are where it was granted.
        ic_account = SSO_ADMIN_ROLE_ARN.split(":")[4] if SSO_ADMIN_ROLE_ARN else "local"
        out = {"account_id": ic_account, "target_type": "permission_set",
               "permission_set_name": fields["name"], "permission_set_arn": fields["arn"]}
        if fields.get("accounts"):
            out["assigned_accounts"] = list(fields["accounts"])
        return out
    return {}


def record_request(action, fields):
    """One DynamoDB item per applied change. FAIL SOFT: the AWS change has already
    happened, so a tracking failure is logged and never returned to the user as an error."""
    global _requests_table
    if not REQUESTS_TABLE or not fields.get("request_number"):
        return
    now = datetime.now(timezone.utc)
    item = {
        "request_number": fields["request_number"],
        "timestamp": now.isoformat(timespec="milliseconds"),  # sort key; unique per change
        "date": now.strftime("%Y-%m-%d"),                       # UTC
        "time": now.strftime("%H:%M:%S"),                       # UTC
        "action": action,
        **_change_target(action, fields),
        # Placeholder until SSO is in front of the app; then this is the signed-in email.
        "submitted_by": _user(),
        "details": json.dumps({k: v for k, v in fields.items() if k != "request_number"}, default=str),
    }
    try:
        if _requests_table is None:
            _requests_table = boto3.resource("dynamodb", region_name=REQUESTS_REGION).Table(REQUESTS_TABLE)
        _requests_table.put_item(Item=item)
    except Exception as e:  # noqa: BLE001
        logger.warning(json.dumps({"event": "request_record_failed", "request_number": item["request_number"],
                                   "error": str(e)}))


# --- AWS helpers ------------------------------------------------------------
def _creds_session(role_arn, region, session_name):
    creds = boto3.client("sts").assume_role(
        RoleArn=role_arn, RoleSessionName=session_name[:64], DurationSeconds=900)["Credentials"]
    return boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                         aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"], region_name=region)


def child_iam(account_id, req):
    """IAM client in a child account via the purpose-scoped edit role."""
    sess = _creds_session(f"arn:aws:iam::{account_id}:role/{SPOKE_ROLE}", "us-east-1", _session_name(req))
    return sess.client("iam")


def sso_session(req):
    if SSO_ADMIN_ROLE_ARN:
        return _creds_session(SSO_ADMIN_ROLE_ARN, SSO_REGION, _session_name(req))
    return boto3.Session(region_name=SSO_REGION)


def config_select(expression, limit=100):
    if not AGGREGATOR:
        raise ApiError("CONFIG_AGGREGATOR_NAME is not configured on the server.", 500)
    client = boto3.client("config", region_name=CONFIG_REGION)
    rows, token = [], None
    while len(rows) < limit:
        kwargs = {"Expression": expression, "ConfigurationAggregatorName": AGGREGATOR, "Limit": min(100, limit)}
        if token:
            kwargs["NextToken"] = token
        resp = client.select_aggregate_resource_config(**kwargs)
        rows.extend(json.loads(r) for r in resp.get("Results", []))
        token = resp.get("NextToken")
        if not token:
            break
    return rows[:limit]


def _need_account(value):
    if not ACCOUNT_RE.match(value or ""):
        raise ApiError("account_id must be a 12-digit AWS account ID.")
    return value


def _need_search(value):
    value = (value or "").strip()
    if not SEARCH_RE.match(value):
        raise ApiError("Search text may only contain letters, digits and + = , . @ / : _ -")
    return value


def _decode_doc(doc):
    """Config stores IAM policy documents URL-encoded."""
    if isinstance(doc, str):
        return json.loads(urllib.parse.unquote(doc))
    return doc


def validate_policy(raw, max_chars):
    """Parse + sanity-check a policy document. Returns the parsed dict."""
    try:
        doc = json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError as e:
        raise ApiError(f"Policy is not valid JSON: {e}")
    if not isinstance(doc, dict) or "Statement" not in doc:
        raise ApiError("Policy must be a JSON object with a Statement.")
    if doc.get("Version") not in ("2012-10-17", "2008-10-17"):
        raise ApiError('Policy "Version" must be "2012-10-17".')
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    if not stmts:
        raise ApiError("Policy has no statements.")
    for i, s in enumerate(stmts):
        if not isinstance(s, dict) or s.get("Effect") not in ("Allow", "Deny"):
            raise ApiError(f"Statement {i + 1}: Effect must be Allow or Deny.")
        if not (("Action" in s) ^ ("NotAction" in s)):
            raise ApiError(f"Statement {i + 1}: exactly one of Action / NotAction is required.")
        if not (s.get("Action") or s.get("NotAction")):
            raise ApiError(f"Statement {i + 1}: Action list is empty.")
    if len(re.sub(r"\s", "", json.dumps(doc))) > max_chars:
        raise ApiError(f"Policy exceeds the {max_chars}-character limit.")
    return doc


def make_diff(old, new):
    a = json.dumps(old, indent=2, sort_keys=True).splitlines()
    b = json.dumps(new, indent=2, sort_keys=True).splitlines()
    return "\n".join(difflib.unified_diff(a, b, "current", "proposed", lineterm=""))


def _protected_role(name):
    return name.startswith(PROTECTED_ROLE_PREFIXES)


# --- pages ------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/api/whoami")
def whoami():
    return jsonify({"user": _user(), "aggregator": AGGREGATOR or None, "edit_role": SPOKE_ROLE})


# --- reads from AWS Config --------------------------------------------------
@app.route("/api/policies")
def list_policies():
    account = _need_account(request.args.get("account_id"))
    q = _need_search(request.args.get("q"))
    expr = ("SELECT resourceId, resourceName, configuration.arn, configuration.defaultVersionId, "
            "configuration.attachmentCount WHERE resourceType = 'AWS::IAM::Policy' "
            f"AND accountId = '{account}'")
    if q:
        expr += f" AND resourceName LIKE '%{q}%'"
    # Only customer-managed policies live in the account; AWS-managed ones are not editable.
    return jsonify({"policies": config_select(expr, limit=LIST_LIMIT)})


@app.route("/api/roles")
def list_roles():
    account = _need_account(request.args.get("account_id"))
    q = _need_search(request.args.get("q"))
    expr = ("SELECT resourceId, resourceName, configuration.arn WHERE resourceType = 'AWS::IAM::Role' "
            f"AND accountId = '{account}'")
    if q:
        expr += f" AND resourceName LIKE '%{q}%'"
    roles = [r for r in config_select(expr, limit=LIST_LIMIT) if not _protected_role(r.get("resourceName", ""))]
    return jsonify({"roles": roles})


def _config_policy(account, arn):
    if not POLICY_ARN_RE.match(arn or "") or POLICY_ARN_RE.match(arn).group(1) != account:
        raise ApiError("Policy ARN must be a customer-managed policy in the selected account.")
    expr = ("SELECT configuration.policyName, configuration.defaultVersionId, configuration.policyVersionList "
            f"WHERE resourceType = 'AWS::IAM::Policy' AND accountId = '{account}' "
            f"AND configuration.arn = '{arn}'")
    rows = config_select(expr, limit=1)
    if not rows:
        raise ApiError("Policy not found in AWS Config (it may be new; Config can lag a few minutes).", 404)
    cfg = rows[0]["configuration"]
    default_id = cfg.get("defaultVersionId")
    ver = next((v for v in cfg.get("policyVersionList", []) if v.get("versionId") == default_id), None)
    if not ver:
        raise ApiError("Default policy version missing from Config record.", 502)
    return cfg["policyName"], default_id, _decode_doc(ver["document"])


@app.route("/api/policy")
def get_policy():
    account = _need_account(request.args.get("account_id"))
    name, version, doc = _config_policy(account, request.args.get("arn", ""))
    return jsonify({"name": name, "version_id": version, "document": doc, "source": "aws-config"})


@app.route("/api/role-policies")
def get_role_policies():
    account = _need_account(request.args.get("account_id"))
    role = request.args.get("role_name", "")
    if not NAME_RE.match(role) or _protected_role(role):
        raise ApiError("Invalid or protected role name.")
    expr = ("SELECT configuration.rolePolicyList, configuration.attachedManagedPolicies "
            f"WHERE resourceType = 'AWS::IAM::Role' AND accountId = '{account}' AND resourceName = '{role}'")
    rows = config_select(expr, limit=1)
    if not rows:
        raise ApiError("Role not found in AWS Config.", 404)
    cfg = rows[0]["configuration"]
    inline = {p["policyName"]: _decode_doc(p["policyDocument"]) for p in cfg.get("rolePolicyList", [])}
    return jsonify({"role_name": role, "inline_policies": inline,
                    "attached_managed_policies": cfg.get("attachedManagedPolicies", []), "source": "aws-config"})


# --- function 2: edit child-account policies --------------------------------
@app.route("/api/policy/edit", methods=["POST"])
def edit_policy():
    body = request.get_json(silent=True) or {}
    account = _need_account(body.get("account_id"))
    arn = body.get("arn", "")
    dry_run = body.get("dry_run", True) is not False
    req = _request_number(body, required=not dry_run)
    name, config_version, current = _config_policy(account, arn)
    if name in PROTECTED_POLICY_NAMES:
        raise ApiError("This policy is protected and cannot be edited here.", 403)
    new_doc = validate_policy(body.get("document"), 6144)
    diff = make_diff(current, new_doc)
    if not diff:
        raise ApiError("Proposed policy is identical to the current one.")
    result = {"policy": arn, "diff": diff, "dry_run": dry_run, "request_number": req}
    if dry_run:
        return jsonify(result)

    iam = child_iam(account, req)
    # Config can lag; refuse to overwrite a change made after the version the user edited.
    live_default = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
    if live_default != body.get("base_version_id", config_version):
        raise ApiError(f"Policy changed since it was loaded (live default {live_default}). Reload and retry.", 409)
    versions = iam.list_policy_versions(PolicyArn=arn)["Versions"]
    if len(versions) >= 5:  # IAM hard limit; drop the oldest non-default
        oldest = sorted((v for v in versions if not v["IsDefaultVersion"]), key=lambda v: v["CreateDate"])[0]
        iam.delete_policy_version(PolicyArn=arn, VersionId=oldest["VersionId"])
        result["deleted_version"] = oldest["VersionId"]
    created = iam.create_policy_version(PolicyArn=arn, PolicyDocument=json.dumps(new_doc), SetAsDefault=True)
    result["new_version"] = created["PolicyVersion"]["VersionId"]
    result["previous_version"] = live_default  # kept for rollback
    audit("edit_managed_policy", request_number=req, account=account, policy=arn, previous=live_default, new=result["new_version"])
    return jsonify(result)


PATH_RE = re.compile(r"^/([\w+=,.@-]+/)*$")


# --- account picker (Organizations, via the Identity Center / management account role) ---
_accounts_cache = {"at": 0.0, "accounts": []}
ACCOUNTS_TTL = 3600  # seconds


@app.route("/api/accounts")
def list_accounts():
    if time.time() - _accounts_cache["at"] > ACCOUNTS_TTL or not _accounts_cache["accounts"]:
        org = sso_session(None).client("organizations")
        accounts = []
        for page in org.get_paginator("list_accounts").paginate():
            accounts += [{"id": a["Id"], "name": a["Name"]} for a in page["Accounts"] if a.get("Status") == "ACTIVE"]
        _accounts_cache.update(at=time.time(), accounts=sorted(accounts, key=lambda a: a["name"].lower()))
    return jsonify({"accounts": _accounts_cache["accounts"]})


# --- request history (DynamoDB requests table) ------------------------------
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HISTORY_LIMIT = 500


@app.route("/api/requests")
def request_history():
    from boto3.dynamodb.conditions import Key
    by, value = request.args.get("by", "date"), (request.args.get("value") or "").strip()
    if by == "req":
        value = value.upper()
        if not REQUEST_RE.match(value):
            raise ApiError("Request number must be REQ followed by 7 digits.")
        kwargs = {"KeyConditionExpression": Key("request_number").eq(value)}
    elif by == "date":
        value = value or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if not DATE_RE.match(value):
            raise ApiError("Date must be YYYY-MM-DD.")
        kwargs = {"IndexName": "date-timestamp-index", "KeyConditionExpression": Key("date").eq(value)}
    elif by == "account":
        _need_account(value)
        kwargs = {"IndexName": "account_id-timestamp-index", "KeyConditionExpression": Key("account_id").eq(value)}
    else:
        raise ApiError("by must be req, date or account.")
    if not REQUESTS_TABLE:
        raise ApiError("Request tracking table is not configured.", 500)
    table = boto3.resource("dynamodb", region_name=REQUESTS_REGION).Table(REQUESTS_TABLE)
    items, start = [], None
    while len(items) < HISTORY_LIMIT:
        page = table.query(ScanIndexForward=False, Limit=HISTORY_LIMIT, **kwargs,
                           **({"ExclusiveStartKey": start} if start else {}))
        items += page.get("Items", [])
        start = page.get("LastEvaluatedKey")
        if not start:
            break
    for it in items:
        try:
            it["details"] = json.loads(it.get("details") or "{}")
        except ValueError:
            pass
    return jsonify({"by": by, "value": value, "requests": items[:HISTORY_LIMIT]})


@app.route("/api/policy/create", methods=["POST"])
def create_policy():
    """Create a new customer-managed policy in a child account (not attached to anything)."""
    body = request.get_json(silent=True) or {}
    account = _need_account(body.get("account_id"))
    dry_run = body.get("dry_run", True) is not False
    req = _request_number(body, required=not dry_run)
    name = (body.get("name") or "").strip()
    path = (body.get("path") or "/").strip() or "/"
    desc = (body.get("description") or "").strip()[:1000]
    if not NAME_RE.match(name):
        raise ApiError("Policy name: 1-128 chars of letters, digits and + = , . @ _ -")
    if name in PROTECTED_POLICY_NAMES:
        raise ApiError("That policy name is reserved.", 403)
    if not path.startswith("/"):
        path = "/" + path
    if not path.endswith("/"):
        path += "/"
    if len(path) > 512 or not PATH_RE.match(path):
        raise ApiError("Path must look like / or /app/ (letters, digits and + = , . @ _ -).")
    doc = validate_policy(body.get("document"), 6144)
    arn = f"arn:aws:iam::{account}:policy{path}{name}"

    # Early duplicate check from Config (may lag; IAM is the final check below).
    expr = ("SELECT resourceName WHERE resourceType = 'AWS::IAM::Policy' "
            f"AND accountId = '{account}' AND resourceName = '{name}'")
    if config_select(expr, limit=1):
        raise ApiError(f"A policy named '{name}' already exists in {account}.", 409)

    result = {"policy_arn": arn, "document": doc, "dry_run": dry_run, "request_number": req}
    if dry_run:
        return jsonify(result)
    iam = child_iam(account, req)
    try:
        created = iam.create_policy(PolicyName=name, Path=path, PolicyDocument=json.dumps(doc),
                                    Description=desc or f"Created via iam-sso ({req})",
                                    Tags=[{"Key": "csaa:request-number", "Value": req}])
    except ClientError as e:
        if e.response["Error"]["Code"] == "EntityAlreadyExists":
            raise ApiError(f"A policy named '{name}' already exists in {account}.", 409)
        raise
    result["policy_arn"] = created["Policy"]["Arn"]
    audit("create_managed_policy", request_number=req, account=account, policy=result["policy_arn"])
    return jsonify(result)


@app.route("/api/role-policy/edit", methods=["POST"])
def edit_role_policy():
    body = request.get_json(silent=True) or {}
    account = _need_account(body.get("account_id"))
    role, pname = body.get("role_name", ""), body.get("policy_name", "")
    dry_run = body.get("dry_run", True) is not False
    req = _request_number(body, required=not dry_run)
    if not NAME_RE.match(role) or not NAME_RE.match(pname) or _protected_role(role):
        raise ApiError("Invalid or protected role / policy name.")
    new_doc = validate_policy(body.get("document"), 10240)
    expr = ("SELECT configuration.rolePolicyList WHERE resourceType = 'AWS::IAM::Role' "
            f"AND accountId = '{account}' AND resourceName = '{role}'")
    rows = config_select(expr, limit=1)
    if not rows:
        raise ApiError("Role not found in AWS Config.", 404)
    existing = {p["policyName"]: _decode_doc(p["policyDocument"])
                for p in rows[0]["configuration"].get("rolePolicyList", [])}
    if pname not in existing:
        raise ApiError("Inline policy not found on that role (this tool edits existing policies only).", 404)
    diff = make_diff(existing[pname], new_doc)
    if not diff:
        raise ApiError("Proposed policy is identical to the current one.")
    result = {"role": role, "policy_name": pname, "diff": diff, "dry_run": dry_run, "request_number": req}
    if dry_run:
        return jsonify(result)
    iam = child_iam(account, req)
    live = iam.get_role_policy(RoleName=role, PolicyName=pname)["PolicyDocument"]  # already decoded
    if live != existing[pname]:
        raise ApiError("Inline policy changed since AWS Config last recorded it. Reload and retry.", 409)
    iam.put_role_policy(RoleName=role, PolicyName=pname, PolicyDocument=json.dumps(new_doc))
    audit("edit_inline_role_policy", request_number=req, account=account, role=role, policy=pname)
    result["previous_document"] = live  # for rollback
    return jsonify(result)


# --- function 1: create a permission set ------------------------------------
# Permission sets created here may not carry admin-level access.
# Any managed policy (AWS or customer) whose name contains "admin" (any case) is blocked,
# e.g. AdministratorAccess, plus these exact names.
BLOCKED_PS_POLICY_NAMES = {"iamfullaccess"}


def _check_ps_policy_allowed(arn):
    name = arn.rsplit("/", 1)[-1]
    if "admin" in name.lower() or name.lower() in BLOCKED_PS_POLICY_NAMES:
        raise ApiError(f"'{name}' is not allowed in permission sets created by this tool "
                       "(Admin and IAMFullAccess policies are blocked).", 403)


def _check_ps_inline_allowed(doc):
    """Block the inline equivalents of AdministratorAccess / IAMFullAccess: Allow '*' or 'iam:*'."""
    stmts = doc["Statement"] if isinstance(doc["Statement"], list) else [doc["Statement"]]
    for i, s in enumerate(stmts):
        if s.get("Effect") != "Allow":
            continue
        if "NotAction" in s:
            raise ApiError(f"Inline policy statement {i + 1}: Allow with NotAction is not allowed "
                           "in permission sets created by this tool.", 403)
        actions = s.get("Action")
        actions = [actions] if isinstance(actions, str) else actions
        for a in actions:
            if a.strip().lower() in ("*", "iam:*"):
                raise ApiError(f"Inline policy statement {i + 1}: '{a}' grants admin / full IAM access, "
                               "which is not allowed in permission sets created by this tool.", 403)


@app.route("/api/permission-set/create", methods=["POST"])
def create_permission_set():
    body = request.get_json(silent=True) or {}
    dry_run = body.get("dry_run", True) is not False
    req = _request_number(body, required=not dry_run)
    name = body.get("name", "")
    # Request number goes on the end of the description so it shows in the Identity Center console.
    suffix = f" ({req})" if req else ""
    desc = (body.get("description") or name)[:700 - len(suffix)] + suffix
    managed = body.get("managed_policies") or []
    inline = body.get("inline_policy")
    assign = body.get("assignment") or {}

    if not PS_NAME_RE.match(name):
        raise ApiError("Permission set name: 1-32 chars of letters, digits and + = , . @ _ -")
    for arn in managed:
        if not AWS_MANAGED_ARN_RE.match(arn) and not POLICY_ARN_RE.match(arn):
            raise ApiError(f"Not a valid managed policy ARN: {arn}")
    if len(managed) > 10:
        raise ApiError("A permission set can have at most 10 managed policies.")
    for arn in managed:
        _check_ps_policy_allowed(arn)
    inline_doc = validate_policy(inline, 32768) if inline else None
    if inline_doc:
        _check_ps_inline_allowed(inline_doc)
    if not managed and not inline_doc:
        raise ApiError("Provide at least one managed policy or an inline policy.")

    group_name = (assign.get("group_name") or "").strip()
    accounts = assign.get("account_ids") or []
    if bool(group_name) != bool(accounts):
        raise ApiError("Assignment needs both a group name and at least one account ID.")
    for a in accounts:
        _need_account(a)

    plan = {"name": name, "description": desc, "managed_policies": managed,
            "inline_policy": inline_doc, "assignment": {"group_name": group_name, "account_ids": accounts},
            "dry_run": dry_run, "request_number": req}
    sess = sso_session(req)
    sso = sess.client("sso-admin")
    instance = sso.list_instances()["Instances"][0]
    arn_instance, store_id = instance["InstanceArn"], instance["IdentityStoreId"]

    # Fail early on duplicates and unknown groups, even in dry-run.
    for page in sso.get_paginator("list_permission_sets").paginate(InstanceArn=arn_instance):
        for ps_arn in page["PermissionSets"]:
            if sso.describe_permission_set(InstanceArn=arn_instance, PermissionSetArn=ps_arn)["PermissionSet"]["Name"].lower() == name.lower():
                raise ApiError(f"A permission set named '{name}' already exists.", 409)
    group_id = None
    if group_name:
        ids = sess.client("identitystore")
        try:
            group_id = ids.get_group_id(IdentityStoreId=store_id, AlternateIdentifier={
                "UniqueAttribute": {"AttributePath": "displayName", "AttributeValue": group_name}})["GroupId"]
        except ClientError as e:
            if e.response["Error"]["Code"] == "ResourceNotFoundException":
                raise ApiError(f"Group '{group_name}' not found in Identity Center.", 404)
            raise
    if dry_run:
        return jsonify(plan)

    # No SessionDuration: Identity Center's default applies.
    ps_arn = sso.create_permission_set(InstanceArn=arn_instance, Name=name, Description=desc)["PermissionSet"]["PermissionSetArn"]
    try:
        for arn in managed:
            if AWS_MANAGED_ARN_RE.match(arn):
                sso.attach_managed_policy_to_permission_set(InstanceArn=arn_instance, PermissionSetArn=ps_arn, ManagedPolicyArn=arn)
            else:
                path_name = arn.split(":policy", 1)[1]
                sso.attach_customer_managed_policy_reference_to_permission_set(
                    InstanceArn=arn_instance, PermissionSetArn=ps_arn,
                    CustomerManagedPolicyReference={"Name": path_name.rsplit("/", 1)[1],
                                                    "Path": path_name.rsplit("/", 1)[0] + "/"})
        if inline_doc:
            sso.put_inline_policy_to_permission_set(InstanceArn=arn_instance, PermissionSetArn=ps_arn,
                                                    InlinePolicy=json.dumps(inline_doc))
    except Exception:
        # Do not leave a half-built permission set behind.
        sso.delete_permission_set(InstanceArn=arn_instance, PermissionSetArn=ps_arn)
        raise
    requests_ = []
    for a in accounts:
        r = sso.create_account_assignment(InstanceArn=arn_instance, TargetId=a, TargetType="AWS_ACCOUNT",
                                          PermissionSetArn=ps_arn, PrincipalType="GROUP", PrincipalId=group_id)
        requests_.append({"account_id": a, "request_id": r["AccountAssignmentCreationStatus"]["RequestId"]})
    audit("create_permission_set", request_number=req, name=name, arn=ps_arn, managed=managed, has_inline=bool(inline_doc),
          group=group_name, accounts=accounts)
    plan.update({"permission_set_arn": ps_arn, "assignment_requests": requests_})
    return jsonify(plan)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8090)
