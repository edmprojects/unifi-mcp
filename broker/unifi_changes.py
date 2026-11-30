"""Preview, approve, apply, and verify any documented Network API write.

Every write goes through one path:

1. preview: the broker validates the request against the spec, reads the
   target's current state, and builds the exact body it will send, a diff,
   the impact, and the rollback. It posts them with a one-time approval code
   to the owner (`sudo … pending`); the code never crosses the agents' socket.
2. apply: the caller returns the change ID and the owner's code. The broker
   refuses a missing, expired, mismatched, or reused approval, re-reads the
   target and refuses if anything changed since the preview, sends the stored
   body (never one supplied at apply time), and reads the result back.

No write runs without an approval code. Standing authorization for specific
operations would be a deliberate change to `apply` and is not granted.

Standard library only: this file runs as the `nobody` user from a copy.
"""

import copy
import hashlib
import hmac
import json
import secrets
import threading
import time

import unifi_api
from unifi_api import ApiError

APPROVAL_TTL_SECONDS = 600
MAX_APPROVAL_ATTEMPTS = 3
APPROVAL_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

# Fields the MCP may never set or see in a write, whatever the operation.
# Updates keep their current values, which the broker reads and resends.
CREDENTIAL_KEYS = {"passphrase", "presharedKeys"}

# Impact of each write, reviewed per operation. "disruptive" can interrupt
# traffic or devices; "destructive" removes configuration.
IMPACT = {
    "createAclRule": ("disruptive", "Adds an ACL rule; matching traffic between devices is allowed or blocked."),
    "updateAclRule": ("disruptive", "Changes which traffic an ACL rule matches or blocks."),
    "deleteAclRule": ("destructive", "Removes an ACL rule; traffic it blocked may flow."),
    "updateAclRuleOrdering": ("disruptive", "Reorders ACL rules, which changes which rule matches first."),
    "createDnsPolicy": ("routine", "Adds a DNS record or policy served by the gateway."),
    "updateDnsPolicy": ("routine", "Changes a DNS record or policy; clients see it as caches expire."),
    "deleteDnsPolicy": ("destructive", "Removes a DNS record or policy."),
    "createFirewallPolicy": ("disruptive", "Adds a firewall policy between zones."),
    "updateFirewallPolicy": ("disruptive", "Changes a firewall policy; matching traffic may be allowed or blocked."),
    "patchFirewallPolicy": ("routine", "Changes a firewall policy's logging or flow reporting only."),
    "deleteFirewallPolicy": ("destructive", "Removes a firewall policy; traffic it blocked may flow."),
    "updateFirewallPolicyOrdering": ("disruptive", "Reorders firewall policies between two zones."),
    "createFirewallZone": ("disruptive", "Adds a firewall zone; networks moved into it change policy."),
    "updateFirewallZone": ("disruptive", "Changes a zone's networks, which changes the policies they get."),
    "deleteFirewallZone": ("destructive", "Removes a firewall zone."),
    "createNetwork": ("disruptive", "Adds a network or VLAN on the gateway."),
    "updateNetwork": ("disruptive", "Changes a network; clients on it can lose connectivity."),
    "deleteNetwork": ("destructive", "Removes a network; clients on it lose connectivity."),
    "createWifiBroadcast": ("disruptive", "Adds an SSID broadcast by access points."),
    "updateWifiBroadcast": ("disruptive", "Changes an SSID; connected clients may be disconnected."),
    "deleteWifiBroadcast": ("destructive", "Removes an SSID; its clients disconnect."),
    "createTrafficMatchingList": ("routine", "Adds a traffic matching list for policies to use."),
    "updateTrafficMatchingList": ("disruptive", "Changes a list that policies may match on."),
    "deleteTrafficMatchingList": ("destructive", "Removes a traffic matching list."),
    "createVouchers": ("routine", "Creates hotspot vouchers. Their codes go only to the owner, through pending."),
    "deleteVoucher": ("destructive", "Deletes a hotspot voucher; guests using it lose access."),
    "deleteVouchers": ("destructive", "Deletes every voucher matching the filter; guests using them lose access."),
    "adoptDevice": ("disruptive", "Adopts a pending device into this site and provisions it."),
    "removeDevice": ("destructive", "Removes an adopted device from the site; it stops being managed."),
    "executeAdoptedDeviceAction": ("disruptive", "Runs a device action such as a restart; the device goes offline briefly."),
    "executePortAction": ("disruptive", "Power-cycles PoE on a switch port; the powered device restarts."),
    "executeConnectedClientAction": ("routine", "Authorizes or revokes a client's guest access."),
}

# An update touching only these fields cannot change traffic or devices.
LABEL_FIELDS = {"name", "description"}

INVERSE_CLIENT_ACTIONS = {
    "AUTHORIZE_GUEST_ACCESS": "UNAUTHORIZE_GUEST_ACCESS",
    "UNAUTHORIZE_GUEST_ACCESS": "AUTHORIZE_GUEST_ACCESS",
}


# --- Spec-derived structure ------------------------------------------------


def write_kind(spec, operation_id):
    operation = spec.operations[operation_id]
    method, path = operation["method"], operation["path"]
    if method == "POST" and path.endswith("/actions"):
        return "action"
    if method == "POST":
        return "create"
    if method == "DELETE":
        return "delete"
    if method in ("PUT", "PATCH"):
        return "update"
    raise ApiError(f"{operation_id} is not a write.")


def operation_at(spec, method, path):
    for operation_id, operation in spec.operations.items():
        if operation["method"] == method and operation["path"] == path:
            return operation_id
    return None


def item_path(spec, collection_path, method):
    """The `{collection}/{id}` operation for a collection, such as its DELETE."""
    for operation_id, operation in spec.operations.items():
        rest = operation["path"][len(collection_path):]
        if (
            operation["method"] == method
            and operation["path"].startswith(collection_path + "/{")
            and rest.count("/") == 1
            and rest.endswith("}")
        ):
            return operation_id, rest[2:-1]
    return None, None


def validate(spec, value, schema, where="body", seen=(), baseline=unifi_api.MISSING):
    """Problems with a request value against its spec schema; strict on unknown fields.

    `baseline` is the gateway's current value at the same place. A part equal
    to it is resent as read and not checked: the gateway's own representation
    can differ from its own spec (Network 11.0.104 stores protocol names
    such as "TCP" where its installed spec lists "tcp"), and rejecting it would
    make any update impossible. Everything the caller changes is still checked.
    """
    if baseline is not unifi_api.MISSING and value == baseline:
        return []
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        if len(seen) > unifi_api.MAX_SCHEMA_DEPTH:
            return [f"{where}: nested too deeply"]
        return validate(spec, value, spec.schemas[name], where, seen + (name,), baseline)

    discriminator = schema.get("discriminator")
    if discriminator and isinstance(value, dict):
        # A base type: the tag picks the variant, which lists the full fields.
        tag = value.get(discriminator["propertyName"])
        target = discriminator.get("mapping", {}).get(tag)
        if target is None:
            choices = ", ".join(sorted(discriminator.get("mapping", {})))
            return [f"{where}.{discriminator['propertyName']}: must be one of {choices}"]
        return validate(spec, value, {"$ref": target}, where, seen, baseline)

    if "allOf" in schema or "properties" in schema or schema.get("type") == "object":
        return validate_object(
            spec, value, collect_properties(spec, schema), collect_required(spec, schema), where, seen, baseline
        )

    kind = schema.get("type")
    if "enum" in schema and value not in schema["enum"]:
        return [f"{where}: must be one of {', '.join(map(str, schema['enum']))}"]
    if kind == "string":
        if not isinstance(value, str):
            return [f"{where}: must be text"]
        problems = []
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            problems.append(f"{where}: at most {schema['maxLength']} characters")
        if "minLength" in schema and len(value) < schema["minLength"]:
            problems.append(f"{where}: at least {schema['minLength']} characters")
        if schema.get("format") == "uuid":
            try:
                unifi_api.UUID(value)
            except ValueError:
                problems.append(f"{where}: must be a UUID")
        return problems
    if kind in ("integer", "number"):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or (
            kind == "integer" and not isinstance(value, int)
        ):
            return [f"{where}: must be {'an integer' if kind == 'integer' else 'a number'}"]
        if "minimum" in schema and value < schema["minimum"]:
            return [f"{where}: at least {schema['minimum']}"]
        if "maximum" in schema and value > schema["maximum"]:
            return [f"{where}: at most {schema['maximum']}"]
        return []
    if kind == "boolean":
        return [] if isinstance(value, bool) else [f"{where}: must be true or false"]
    if kind == "array":
        if not isinstance(value, list):
            return [f"{where}: must be a list"]
        problems = []
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            problems.append(f"{where}: at most {schema['maxItems']} items")
        if "minItems" in schema and len(value) < schema["minItems"]:
            problems.append(f"{where}: at least {schema['minItems']} items")
        for index, item in enumerate(value):
            item_baseline = baseline[index] if isinstance(baseline, list) and index < len(baseline) else unifi_api.MISSING
            problems += validate(spec, item, schema.get("items", {}), f"{where}[{index}]", seen, item_baseline)
        return problems
    return []  # Untyped in the spec: nothing to check.


def resolve(spec, schema):
    while "$ref" in schema:
        schema = spec.schemas[schema["$ref"].rsplit("/", 1)[-1]]
    return schema


def collect_properties(spec, schema):
    """Own properties plus those of every allOf part; discriminators are not followed."""
    properties = {}
    for part in schema.get("allOf", []):
        properties.update(collect_properties(spec, resolve(spec, part)))
    properties.update(schema.get("properties") or {})
    return properties


def collect_required(spec, schema):
    required = set(schema.get("required", []))
    for part in schema.get("allOf", []):
        required |= collect_required(spec, resolve(spec, part))
    return required


def validate_object(spec, value, properties, required, where, seen, baseline=unifi_api.MISSING):
    if not isinstance(value, dict):
        return [f"{where}: must be an object"]
    problems = [f"{where}.{name}: not a documented field" for name in sorted(set(value) - set(properties))]
    problems += [f"{where}.{name}: required" for name in sorted(required - set(value))]
    for name, item in value.items():
        # The spec (OpenAPI 3.1) marks nothing nullable, yet GET returns null for
        # unset optional fields; a null optional field is resent as read.
        if name in properties and not (item is None and name not in required):
            item_baseline = baseline.get(name, unifi_api.MISSING) if isinstance(baseline, dict) else unifi_api.MISSING
            problems += validate(spec, item, properties[name], f"{where}.{name}", seen, item_baseline)
    return problems


def request_fields(spec, operation_id, record):
    """The writable part of a read record: the fields the request schema accepts."""
    schema = spec.operations[operation_id]["request"]
    rule = request_rule(spec, schema)
    kept = unifi_api.allowed(record, rule)
    return {} if kept is unifi_api.MISSING else kept


def request_rule(spec, schema):
    """Like a response allowlist, but keeps credentials: the broker resends them unchanged."""
    return spec.rule(schema, excluded=frozenset()) if schema else {}


# --- Diffs, fingerprints, redaction ----------------------------------------


def merge(base, changes):
    """Deep-merge changes into base; lists and scalars replace, objects merge."""
    merged = copy.deepcopy(base)
    for name, value in changes.items():
        if isinstance(value, dict) and isinstance(merged.get(name), dict):
            merged[name] = merge(merged[name], value)
        else:
            merged[name] = copy.deepcopy(value)
    return merged


def touched_credentials(value, where=""):
    found = []
    if isinstance(value, dict):
        for name, item in value.items():
            path = f"{where}.{name}" if where else name
            if name in CREDENTIAL_KEYS:
                found.append(path)
            found += touched_credentials(item, path)
    elif isinstance(value, list):
        for item in value:
            found += touched_credentials(item, where)
    return found


def redact(value):
    if isinstance(value, dict):
        return {name: "[redacted]" if name in CREDENTIAL_KEYS else redact(item) for name, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def diff(before, after, where=""):
    """Each changed leaf as {path, before, after}; lists compare whole."""
    changes = []
    before, after = before or {}, after or {}
    for name in sorted(set(before) | set(after)):
        path = f"{where}.{name}" if where else name
        old, new = before.get(name, unifi_api.MISSING), after.get(name, unifi_api.MISSING)
        if isinstance(old, dict) and isinstance(new, dict):
            changes += diff(old, new, path)
        elif old != new:
            changes.append({
                "path": path,
                "before": None if old is unifi_api.MISSING else redact(old),
                "after": None if new is unifi_api.MISSING else redact(new),
            })
    return changes


def planned_diff(method, before, body):
    """What a write changes: every field for PUT, only the sent fields for PATCH."""
    if method == "PATCH":
        before = {name: (before or {}).get(name) for name in body or {}}
    return diff(before, body)


def fingerprint(record):
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


# --- Approvals -------------------------------------------------------------


class Approvals:
    """At most one pending change, approved only by the code given to the owner."""

    def __init__(self, announce=print, clock=time.monotonic):
        self.announce = announce
        self.clock = clock
        self.lock = threading.Lock()
        self.pending = None

    def issue(self, change, plan_lines):
        code = "".join(secrets.choice(APPROVAL_ALPHABET) for _ in range(8))
        change_id = secrets.token_hex(8)
        with self.lock:
            replaced = self.pending is not None
            self.pending = {
                **change,
                "changeId": change_id,
                "codeDigest": hashlib.sha256(code.encode()).digest(),
                "expiresAt": self.clock() + APPROVAL_TTL_SECONDS,
                "attempts": 0,
            }
        self.announce("\n".join(
            [""]
            + (["(The previous pending change was discarded.)"] if replaced else [])
            + plan_lines
            + [
                f"    Approval code (single use, {APPROVAL_TTL_SECONDS // 60} minutes): {code[:4]}-{code[4:]}",
                "    Give this code to the agent only if you approve this exact change.",
            ]
        ))
        return change_id

    def redeem(self, change_id, code):
        with self.lock:
            pending = self.pending
            if pending is None:
                raise ApiError("No approved change is pending. Preview the change first.")
            if self.clock() > pending["expiresAt"]:
                self.pending = None
                raise ApiError("The approval expired. Preview the change again.")
            digest = hashlib.sha256(normalize_code(code).encode()).digest()
            if pending["changeId"] != change_id or not hmac.compare_digest(pending["codeDigest"], digest):
                pending["attempts"] += 1
                if pending["attempts"] >= MAX_APPROVAL_ATTEMPTS:
                    self.pending = None
                    raise ApiError("Too many mismatched approvals. Preview the change again.")
                raise ApiError("The approval does not match the previewed change.")
            self.pending = None
            return pending


def normalize_code(code):
    return "".join(character for character in str(code).upper() if character.isalnum())


# --- Preview and apply -----------------------------------------------------


def preview(spec, call, site_id, approvals, request):
    """Plan one write and issue its approval; returns everything but the code."""
    plan, change = plan_change(spec, call, site_id, request)
    change_id = approvals.issue(change, plan_lines(plan))
    return {**plan, "changeId": change_id, "approvalExpiresInSeconds": APPROVAL_TTL_SECONDS}


def plan_change(spec, call, site_id, request):
    """The plan shown to the caller and the change stored for apply; issues nothing."""
    operation_id = request.get("operationId")
    if operation_id not in IMPACT:
        raise ApiError(f"{operation_id!r} is not a supported write.")
    params = request.get("params") or {}
    changes = request.get("changes")
    kind = write_kind(spec, operation_id)
    operation = spec.operations[operation_id]
    target = unifi_api.build_path(spec, operation_id, params, site_id)
    read_id = operation_at(spec, "GET", operation["path"]) if kind in ("update", "delete") else None
    read_path = unifi_api.build_path(spec, read_id, read_params(spec, read_id, params), site_id) if read_id else None
    current = call("GET", read_path, None) if read_path else None

    if changes is not None and not isinstance(changes, dict):
        raise ApiError("changes must be an object.")
    credentials = touched_credentials(changes or {})
    if credentials:
        raise ApiError(f"Credential fields cannot be set through the MCP: {', '.join(credentials)}.")

    body = None
    drift = []
    if operation["request"]:
        baseline = unifi_api.MISSING
        if kind == "update" and operation["method"] == "PUT":
            baseline = request_fields(spec, operation_id, current)
            body = merge(baseline, changes or {})
        else:
            body = changes or {}
        problems = validate(spec, body, operation["request"], baseline=baseline)
        if problems:
            raise ApiError("The change does not match the API: " + "; ".join(problems[:10]))
        if baseline is not unifi_api.MISSING:
            drift = validate(spec, body, operation["request"])[:10]
    elif changes:
        raise ApiError(f"{operation_id} takes no request body.")

    shown_before = request_fields(spec, operation_id, current) if current is not None and operation["request"] else None
    changed = planned_diff(operation["method"], shown_before, body) if kind == "update" else []
    if kind == "update" and not changed:
        raise ApiError("The change matches the current configuration.")
    category, impact = IMPACT[operation_id]
    if changed and all(change["path"] in LABEL_FIELDS for change in changed):
        category, impact = "routine", "Changes only a name or description; behavior is unchanged."
    references = None
    if operation_id in ("updateNetwork", "deleteNetwork"):
        references = unifi_api.read(spec, call, site_id, "getNetworkReferences", {"networkId": params.get("networkId")})["result"]
    rollback = rollback_plan(spec, operation_id, kind, params, body, shown_before, current, changed)
    plan = {
        "operationId": operation_id,
        "kind": kind,
        "method": operation["method"],
        "target": target,
        "impact": {"category": category, "summary": impact, "networkReferences": references},
        "current": safe_read(spec, read_id, current),
        "body": redact(body) if body is not None else None,
        "diff": changed,
        "rollback": rollback,
        # Fields resent as read that the published spec would reject.
        "specDrift": drift,
    }
    change = {
        "operationId": operation_id,
        "params": params,
        "kind": kind,
        "target": target,
        "readPath": read_path,
        "body": body,
        "fingerprint": fingerprint(current) if current is not None else None,
        "before": shown_before,
        "method": operation["method"],
    }
    return plan, change


def read_params(spec, read_id, params):
    declared = {parameter["name"] for parameter in spec.operations[read_id]["parameters"]}
    return {name: value for name, value in params.items() if name in declared}


def safe_read(spec, read_id, record):
    if record is None or read_id is None:
        return None
    kept = unifi_api.allowed(record, spec.response_rule(read_id))
    return None if kept is unifi_api.MISSING else kept


def rollback_plan(spec, operation_id, kind, params, body, before, current, changed):
    operation = spec.operations[operation_id]
    if kind == "update":
        restore = {}
        for change in changed:
            top = change["path"].split(".")[0]
            restore[top] = redact((before or {}).get(top))
        return {
            "reversible": True,
            "how": f"Preview {operation_id} with the same params and these changes, then approve it.",
            "operationId": operation_id,
            "params": params,
            "changes": restore,
        }
    if kind == "create":
        delete_id, id_name = item_path(spec, operation["path"], "DELETE")
        if operation_id == "createVouchers":
            delete_id, id_name = "deleteVoucher", "voucherId"
        return {
            "reversible": delete_id is not None,
            "how": f"Preview {delete_id} with {id_name} set to the created item's ID (reported after apply)."
            if delete_id else "No documented delete for this item.",
            "operationId": delete_id,
        }
    if kind == "delete":
        parent = operation["path"].rsplit("/", 1)[0]
        create_id = operation_at(spec, "POST", parent)
        if operation_id in ("deleteVoucher", "deleteVouchers", "removeDevice") or create_id is None:
            return {"reversible": False, "how": "Not reversible through the API.", "operationId": None}
        recreate = request_fields(spec, create_id, current) if current else {}
        return {
            "reversible": "partial",
            "how": f"Preview {create_id} with these changes. The new item gets a new ID; references to the old ID are not restored"
            + ("; Wi-Fi passphrases must be re-entered in the console." if touched_credentials(recreate) else "."),
            "operationId": create_id,
            "changes": redact(recreate),
        }
    action = (body or {}).get("action")
    inverse = INVERSE_CLIENT_ACTIONS.get(action)
    if inverse:
        return {
            "reversible": True,
            "how": f"Preview {operation_id} with action {inverse}.",
            "operationId": operation_id,
            "params": params,
            "changes": {"action": inverse},
        }
    return {"reversible": False, "how": f"{action} is a one-time action; nothing to undo.", "operationId": None}


def shown(value):
    """A value as the owner should read it: JSON, but with text such as "–" unescaped.

    Control characters stay escaped, so a value cannot add lines of its own.
    """
    return json.dumps(value, ensure_ascii=False)


def plan_lines(plan):
    lines = [
        f"--- Approval requested: {plan['operationId']} ({plan['impact']['category']})",
        f"    {plan['method']} {plan['target']}",
        f"    Impact: {plan['impact']['summary']}",
    ]
    if plan["diff"]:
        lines.append("    Changes:")
        lines += [f"      {change['path']}: {shown(change['before'])} -> {shown(change['after'])}" for change in plan["diff"][:40]]
        if len(plan["diff"]) > 40:
            lines.append(f"      ... and {len(plan['diff']) - 40} more")
    elif plan["body"] is not None:
        lines.append(f"    Body: {shown(plan['body'])[:2000]}")
    lines.append(f"    Rollback: {plan['rollback']['how']}")
    return lines


def apply(spec, call, site_id, approvals, request, internal_call=None):
    """Redeem an approval, then send its change or batch and read the result back."""
    change = approvals.redeem(request.get("changeId"), request.get("approvalCode", ""))
    if change.get("batch"):
        return apply_batch(spec, call, approvals, change, internal_call)
    return execute(spec, call, approvals, change, internal_call)


def execute(spec, call, approvals, change, internal_call):
    """Send one redeemed change. Internal-API changes go back to unifi_internal."""
    if change.get("internal"):
        import unifi_internal  # Deferred: unifi_internal imports this module.
        return unifi_internal.apply(internal_call, approvals, change)
    operation_id, kind = change["operationId"], change["kind"]
    operation = spec.operations[operation_id]

    if change["readPath"]:
        current = call("GET", change["readPath"], None)
        if fingerprint(current) != change["fingerprint"]:
            raise ApiError("Refused: the target changed after the preview. Preview the change again.")

    try:
        response = call(operation["method"], change["target"], change["body"])
        write_error = None
    except ApiError as error:
        response, write_error = None, str(error)

    outcome = verify(spec, call, change, response, write_error)
    if operation_id == "createVouchers" and response:
        approvals.announce(voucher_codes_line(response))
    status = "applied" if outcome["verified"] else ("indeterminate" if write_error else "not_verified")
    approvals.announce(f"--- {operation_id}: {status}")
    return {
        "operationId": operation_id,
        "kind": kind,
        "target": change["target"],
        "status": status,
        "writeError": write_error,
        "response": safe_response(spec, operation_id, response),
        **outcome,
    }


# --- Batches ---------------------------------------------------------------

MAX_BATCH = 25


def preview_batch(spec, call, site_id, approvals, request, internal_call=None):
    """Plan up to MAX_BATCH routine changes and issue one approval for all of them.

    Each change is planned exactly as a single preview would plan it. A batch
    holds only routine changes, at most one per target, so one code never
    covers anything that can disrupt the network; those still need their own.
    """
    import unifi_internal  # Deferred: unifi_internal imports this module.

    items = request.get("changes")
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_BATCH:
        raise ApiError(f"A batch holds 1 to {MAX_BATCH} changes.")
    plans, changes, targets = [], [], set()
    for number, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise ApiError(f"Change {number} must be an object.")
        try:
            if item.get("operationId") in unifi_internal.ALL_WRITES:
                plan, change = unifi_internal.plan_change(internal_call, item)
            else:
                plan, change = plan_change(spec, call, site_id, item)
        except ApiError as error:
            raise ApiError(f"Change {number} ({item.get('operationId')}): {error}") from None
        category = plan["impact"]["category"]
        if category != "routine":
            raise ApiError(f"Change {number} ({plan['operationId']}) is {category}; preview it on its own. Batches hold only routine changes.")
        if plan["target"] in targets:
            raise ApiError(f"Change {number} repeats the target {plan['target']}; one change per target in a batch.")
        targets.add(plan["target"])
        plans.append(plan)
        changes.append(change)

    lines = [f"--- Approval requested: batch of {len(plans)} routine changes"]
    for number, plan in enumerate(plans, start=1):
        detail = plan_lines(plan)[1:]  # Each plan's own header is replaced by its number.
        lines.append(f"  {number}. {plan['operationId']}" + ("  (unofficial internal API)" if changes[number - 1].get("internal") else ""))
        lines += ["  " + line for line in detail]
    change_id = approvals.issue({"batch": True, "items": changes}, lines)
    return {
        "batch": True,
        "count": len(plans),
        "items": plans,
        "rollback": [plan["rollback"] for plan in plans],
        "changeId": change_id,
        "approvalExpiresInSeconds": APPROVAL_TTL_SECONDS,
    }


def apply_batch(spec, call, approvals, batch, internal_call):
    """Apply a redeemed batch in order, stopping at the first change that does not apply.

    Each change is re-checked for staleness and read back as it would be alone.
    The result names what applied, what failed, and what was not attempted.
    """
    results = []
    for change in batch["items"]:
        try:
            result = execute(spec, call, approvals, change, internal_call)
        except ApiError as error:
            result = {"operationId": change["operationId"], "target": change["target"], "status": "refused", "error": str(error)}
        results.append(result)
        if result["status"] != "applied":
            break
    skipped = [{"operationId": change["operationId"], "target": change["target"]} for change in batch["items"][len(results):]]
    applied = sum(1 for result in results if result["status"] == "applied")
    status = "applied" if applied == len(batch["items"]) else "partial"
    approvals.announce(f"--- batch: {applied} of {len(batch['items'])} applied")
    return {
        "operationId": "batch",
        "kind": "batch",
        "target": f"{len(batch['items'])} changes",
        "status": status,
        "verified": status == "applied",
        "results": results,
        "notAttempted": skipped,
    }


def verify(spec, call, change, response, write_error):
    kind = change["kind"]
    operation_id = change["operationId"]
    if kind == "update":
        after = call("GET", change["readPath"], None)
        after_fields = request_fields(spec, operation_id, after)
        changed = diff(change["before"], after_fields)
        intended = {item["path"] for item in planned_diff(change["method"], change["before"], change["body"])}
        actual = {item["path"] for item in changed}
        return {
            "verified": intended == actual,
            "changed": changed,
            "unexpectedChanges": sorted(actual - intended),
            "missingChanges": sorted(intended - actual),
        }
    if kind == "delete":
        try:
            call("GET", change["readPath"], None)
            return {"verified": False, "readBack": "The target still exists."}
        except ApiError as error:
            gone = getattr(error, "status", None) == 404
            return {"verified": gone, "readBack": "The target no longer exists." if gone else str(error)}
    if kind == "create":
        created_id = (response or {}).get("id") if isinstance(response, dict) else None
        if operation_id == "createVouchers":
            created = [voucher.get("id") for voucher in (response or {}).get("vouchers", []) if isinstance(voucher, dict)]
            return {"verified": write_error is None and bool(created), "createdIds": created}
        return {"verified": write_error is None and bool(created_id), "createdId": created_id}
    return {
        "verified": write_error is None,
        "readBack": "The gateway accepted the action; actions leave no record to read back. Check the target's state.",
    }


def safe_response(spec, operation_id, response):
    if response is None:
        return None
    kept = unifi_api.allowed(response, spec.response_rule(operation_id))
    return None if kept is unifi_api.MISSING else kept


def voucher_codes_line(response):
    vouchers = response.get("vouchers") or []
    codes = [voucher.get("code") for voucher in vouchers if isinstance(voucher, dict)]
    return "--- Voucher codes (shown only here): " + ", ".join(str(code) for code in codes if code)
