"""Spec-driven access to the documented UniFi Network API operations.

The broker loads the published OpenAPI document and derives two things from
it: which operations exist with which parameters, and which response fields
each operation may return. A response field leaves the broker only if the
spec documents it and it is not one of the credential fields in
EXCLUDED_FIELDS. Undocumented fields, and fields a firmware update adds
before the spec here is updated, are dropped.

Standard library only: this file runs as the `nobody` user from a copy.
"""

import json
from urllib.parse import quote
from uuid import UUID

API_PREFIX = "/v1/"

# Credential fields, by the spec schema that declares them. Their values never
# leave the broker, in any result. test_unifi_api.py fails if the spec gains a
# credential-like field that is neither listed here nor in REVIEWED_FIELDS.
EXCLUDED_FIELDS = {
    ("IntegrationWifiPresharedKeyDto", "passphrase"),
    ("IntegrationWifiWpa2PersonalSecurityConfigurationDetailDto", "passphrase"),
    ("IntegrationWifiWpa2PersonalSecurityConfigurationDetailDto", "presharedKeys"),
    ("IntegrationWifiWpa2Wpa3PersonalSecurityConfigurationDetailDto", "passphrase"),
    ("IntegrationWifiWpa3PersonalSecurityConfigurationDetailDto", "passphrase"),
    # The spec calls this the voucher's "secret code"; it grants network access.
    ("Hotspot voucher details", "code"),
}

# Credential-like names the spec uses for non-secret data, reviewed by hand.
REVIEWED_FIELDS = {
    ("Guest access authorization response", "grantedAuthorization"),
    ("Guest access authorization response", "revokedAuthorization"),
    ("Guest access details", "authorization"),
    ("Guest access details", "authorized"),
    ("Guest access overview", "authorized"),
    ("Guest access unauthorization response", "revokedAuthorization"),
    ("Guest authorization details", "authorizationMethod"),
    ("Guest authorization details", "authorizedAt"),
    ("Hotspot voucher creation request", "authorizedGuestLimit"),
    ("Hotspot voucher details", "authorizedGuestCount"),
    ("Hotspot voucher details", "authorizedGuestLimit"),
    ("IntegrationWifiEnterpriseRadiusConfigurationDto", "macAuthenticationConfiguration"),
    ("IntegrationWifiNonEnterpriseRadiusConfigurationDto", "macAuthenticationConfiguration"),
    ("IntegrationWifiWpa2EnterpriseSecurityConfigurationDetailDto", "groupRekeyIntervalSeconds"),
    ("IntegrationWifiWpa2PersonalSecurityConfigurationDetailDto", "groupRekeyIntervalSeconds"),
    ("IntegrationWifiWpa2PersonalSecurityConfigurationOverviewDto", "presharedKeyNetworkIds"),
    ("IntegrationWifiWpa2Wpa3EnterpriseSecurityConfigurationDetailDto", "groupRekeyIntervalSeconds"),
    ("IntegrationWifiWpa2Wpa3PersonalSecurityConfigurationDetailDto", "groupRekeyIntervalSeconds"),
    ("IntegrationWifiWpa3EnterpriseSecurityConfigurationDetailDto", "groupRekeyIntervalSeconds"),
    ("IntegrationWifiWpa3PersonalSecurityConfigurationDetailDto", "groupRekeyIntervalSeconds"),
}

CREDENTIAL_NAME = ("pass", "secret", "psk", "preshared", "key", "token", "credential",
                   "private", "cert", "auth")

SCALAR_TYPES = (str, int, float, bool, type(None))
MAX_SCHEMA_DEPTH = 12
MAX_FILTER_LENGTH = 1000
MAX_OFFSET = 1_000_000
MAX_PORT_INDEX = 1024


class ApiError(Exception):
    """A refused request or failed call, with a message safe to show the caller.

    `status` is the gateway's HTTP status when the gateway answered with one.
    """

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class ApiSpec:
    def __init__(self, document):
        self.document = document
        self.schemas = document["components"]["schemas"]
        self.version = document["info"]["version"]
        self.operations = {}
        for path, item in document["paths"].items():
            for method in ("get", "post", "put", "patch", "delete"):
                if method in item:
                    operation = item[method]
                    self.operations[operation["operationId"]] = {
                        "method": method.upper(),
                        "path": path,
                        "area": (operation.get("tags") or ["Other"])[0],
                        "parameters": operation.get("parameters", []),
                        "response": response_schema(operation),
                        "request": request_schema(operation),
                    }
        self._rules = {}

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as file:
            return cls(json.load(file))

    def response_rule(self, operation_id):
        """The allowlist for one operation's response, derived once and cached."""
        if operation_id not in self._rules:
            schema = self.operations[operation_id]["response"]
            self._rules[operation_id] = self.rule(schema) if schema else True
        return self._rules[operation_id]

    def rule(self, schema, owner=None, seen=(), excluded=EXCLUDED_FIELDS):
        """Allowlist rule: True (scalar or list of scalars), a dict of field rules
        (object), or a one-item list holding the rule for each array element.

        `excluded` names the (schema, field) pairs left out; write bodies pass an
        empty set so the broker can resend credentials it never returns.
        """
        if len(seen) > MAX_SCHEMA_DEPTH:
            return {}
        if "$ref" in schema:
            name = schema["$ref"].rsplit("/", 1)[-1]
            if name in seen:
                return {}  # Recursive schema: stop rather than loop.
            return self.rule(self.schemas[name], name, seen + (name,), excluded)

        merged = None
        for key in ("allOf", "oneOf", "anyOf"):
            for part in schema.get(key, []):
                merged = merge_rules(merged, self.rule(part, owner, seen, excluded))
        for target in (schema.get("discriminator") or {}).get("mapping", {}).values():
            merged = merge_rules(merged, self.rule({"$ref": target}, owner, seen, excluded))

        if schema.get("type") == "array":
            item_rule = self.rule(schema.get("items", {}), owner, seen, excluded)
            merged = merge_rules(merged, True if item_rule is True else [item_rule])
        elif "properties" in schema or schema.get("type") == "object":
            fields = {
                name: self.rule(definition, owner, seen, excluded)
                for name, definition in (schema.get("properties") or {}).items()
                if (owner, name) not in excluded
            }
            merged = merge_rules(merged, fields)
        elif merged is None:
            merged = True  # A scalar, or an untyped value; allowed() keeps only scalars.
        return merged

    def credential_like_fields(self):
        """Every (schema, property) whose name or description suggests a credential."""
        found = set()
        for name, schema in self.schemas.items():
            for part in schema.get("allOf", [schema]):
                for prop, definition in (part.get("properties") or {}).items():
                    text = f"{prop} {definition.get('description', '')}".lower()
                    if any(word in prop.lower() for word in CREDENTIAL_NAME) or any(
                        word in text for word in ("secret", "password", "passphrase", "pre-shared")
                    ):
                        found.add((name, prop))
        return found


def response_schema(operation):
    for status in ("200", "201"):
        content = operation.get("responses", {}).get(status, {}).get("content", {})
        if "application/json" in content:
            return content["application/json"].get("schema")
    return None


def request_schema(operation):
    content = (operation.get("requestBody") or {}).get("content", {})
    return content.get("application/json", {}).get("schema")


def merge_rules(left, right):
    """Union of two rules; an object or array rule wins over a scalar one."""
    if left is None:
        return right
    if isinstance(left, dict) and isinstance(right, dict):
        merged = dict(left)
        for name, rule in right.items():
            merged[name] = merge_rules(merged.get(name), rule)
        return merged
    if isinstance(left, list) and isinstance(right, list):
        return [merge_rules(left[0], right[0])]
    if left is True:
        return right
    return left


MISSING = object()


def allowed(value, rule):
    """Copy only what the rule allows; a value of an unexpected shape is dropped."""
    if rule is True:
        if isinstance(value, SCALAR_TYPES):
            return value
        if isinstance(value, list) and all(isinstance(item, SCALAR_TYPES) for item in value):
            return value
        return MISSING
    if isinstance(rule, list):
        if not isinstance(value, list):
            return None if value is None else MISSING
        kept = [allowed(item, rule[0]) for item in value]
        return [item for item in kept if item is not MISSING]
    if value is None:
        return None
    if not isinstance(value, dict):
        return MISSING
    kept = {}
    for name, field_rule in rule.items():
        if name in value:
            item = allowed(value[name], field_rule)
            if item is not MISSING:
                kept[name] = item
    return kept


def read_operations(spec):
    return sorted(name for name, operation in spec.operations.items() if operation["method"] == "GET")


def build_path(spec, operation_id, params, site_id):
    """Validate caller parameters against the spec and return the request path.

    The broker supplies siteId itself, so callers cannot reach another site.
    Unknown parameters, missing required ones, and malformed values are refused.
    """
    operation = spec.operations.get(operation_id)
    if operation is None:
        raise ApiError(f"Unknown API operation {operation_id!r}.")
    if not isinstance(params, dict):
        raise ApiError("params must be an object.")
    declared = {parameter["name"]: parameter for parameter in operation["parameters"]}
    unknown = sorted(set(params) - set(declared) | ({"siteId"} & set(params)))
    if unknown:
        raise ApiError(f"Unsupported parameters for {operation_id}: {', '.join(unknown)}.")

    path = operation["path"]
    query = []
    for name, parameter in declared.items():
        if name == "siteId":
            value = site_id
        elif name in params:
            value = valid_parameter(operation_id, parameter, params[name])
        elif parameter.get("required"):
            raise ApiError(f"{operation_id} requires {name}.")
        else:
            continue
        if parameter["in"] == "path":
            path = path.replace("{" + name + "}", quote(str(value), safe=""))
        else:
            query.append(f"{quote(name)}={quote(str(value).lower() if isinstance(value, bool) else str(value), safe='')}")
    relative = path[len(API_PREFIX):] if path.startswith(API_PREFIX) else path.lstrip("/")
    return relative + (f"?{'&'.join(query)}" if query else "")


def valid_parameter(operation_id, parameter, value):
    name = parameter["name"]
    schema = parameter.get("schema", {})
    kind, form = schema.get("type"), schema.get("format")
    try:
        if form == "uuid":
            return str(UUID(str(value)))
        if kind == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError
            ceiling = schema.get("maximum") or (MAX_PORT_INDEX if name == "portIdx" else MAX_OFFSET)
            if not 0 <= value <= ceiling:
                raise ValueError
            return value
        if kind == "boolean":
            if not isinstance(value, bool):
                raise ValueError
            return value
        if not isinstance(value, str) or len(value) > MAX_FILTER_LENGTH:
            raise ValueError
        if any(ord(character) < 32 for character in value):
            raise ValueError
        return value
    except ValueError:
        raise ApiError(f"Invalid {name} for {operation_id}.") from None


def read(spec, call, site_id, operation_id, params):
    """Run one documented GET and return only its documented, non-credential fields."""
    operation = spec.operations.get(operation_id)
    if operation is None or operation["method"] != "GET":
        raise ApiError(f"{operation_id!r} is not a documented read.")
    response = call("GET", build_path(spec, operation_id, params or {}, site_id), None)
    result = allowed(response, spec.response_rule(operation_id))
    return {"operationId": operation_id, "result": None if result is MISSING else result}
