"""Read-only, approval-gated HTTP input proposals for the Compose installer."""

import hashlib
import json
import re
from pathlib import Path

import yaml

from input_profiles import ProfileError, parse_config


MAX_DOCUMENT_BYTES = 2_000_000
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
INPUT_LOCATIONS = {"query": "query", "path": "path"}
MEDIA_INPUTS = {
    "application/json": "json",
    "application/x-www-form-urlencoded": "form",
}
SENSITIVE_NAMES = {
    "password", "passwd", "secret", "token", "credential", "credentials", "authorization",
    "auth", "session", "cookie", "csrf", "xsrf", "api_key", "apikey", "access_key",
    "access_token", "private_key", "refresh_token", "username", "user_id", "userid", "email",
    "phone", "phone_number", "mobile", "ssn", "social_security_number", "tax_id", "address",
    "zip_code", "postal_code", "dob", "birth_date", "birthdate", "date_of_birth", "name", "note", "id",
    "customer_id", "account_id", "principal_id", "employee_id", "subscriber_id", "credit_card",
    "card_number", "cvv", "bank_account", "routing_number", "national_id", "ip_address",
}
SENSITIVE_FORMATS = {"password", "email"}
PLACEHOLDER = re.compile(r"\{([^{}]+)\}")


class DiscoveryError(ValueError):
    """A discovery input cannot be safely read or parsed."""


class _UniqueYamlLoader(yaml.SafeLoader):
    pass


def _unique_yaml_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as error:
            raise DiscoveryError("Discovery input contains an unsupported mapping key") from error
        if duplicate:
            raise DiscoveryError("Discovery input contains a duplicate mapping key")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueYamlLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_yaml_mapping)


def _unique_json_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise DiscoveryError("Discovery input contains a duplicate object key")
        value[key] = item
    return value


def _project_file(project_root, relative_path):
    try:
        root = Path(project_root).resolve(strict=True)
    except (OSError, TypeError) as error:
        raise DiscoveryError("Project root must be an existing local directory") from error
    if not root.is_dir():
        raise DiscoveryError("Project root must be a local directory")
    if str(root).startswith("\\\\"):
        raise DiscoveryError("Network paths are outside the local discovery scope")
    try:
        path = Path(relative_path)
    except TypeError as error:
        raise DiscoveryError("Discovery input must be a local file path") from error
    path = path if path.is_absolute() else root / path
    try:
        resolved = path.resolve(strict=True)
        rel = resolved.relative_to(root).as_posix()
    except (OSError, ValueError) as error:
        raise DiscoveryError("Discovery files must exist inside the provided project") from error
    if not resolved.is_file() or resolved.stat().st_size > MAX_DOCUMENT_BYTES:
        raise DiscoveryError("Discovery input must be a regular file under the size limit")
    return root, resolved, rel


def _load_document(path):
    raw = path.read_bytes()
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise DiscoveryError("Discovery input must be a regular file under the size limit")
    try:
        if path.suffix.lower() == ".json":
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object)
        else:
            value = yaml.load(raw.decode("utf-8"), Loader=_UniqueYamlLoader)
    except DiscoveryError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError, TypeError) as error:
        raise DiscoveryError("Discovery input is not valid UTF-8 JSON or YAML") from error
    if not isinstance(value, dict):
        raise DiscoveryError("Discovery input must contain a mapping at its root")
    return value, hashlib.sha256(raw).hexdigest()


def _pointer(document, ref):
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise KeyError("Only in-document JSON Pointer references are supported")
    value = document
    for raw in ref[2:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and token in value:
            value = value[token]
        elif isinstance(value, list) and token.isdigit() and int(token) < len(value):
            value = value[int(token)]
        else:
            raise KeyError("Reference target was not found")
    return value


def _resolve(document, value, context, issues, seen=()):
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    ref = value["$ref"]
    if not isinstance(ref, str):
        issues.append({"context": context, "reason": "reference must be a local string pointer"})
        return None
    if set(value) != {"$ref"}:
        issues.append({"context": context, "reason": "reference siblings are unsupported"})
        return None
    if ref in seen:
        issues.append({"context": context, "reason": "cyclic reference"})
        return None
    try:
        target = _pointer(document, ref)
    except (KeyError, TypeError):
        issues.append({"context": context, "reason": "unresolved or non-local reference"})
        return None
    return _resolve(document, target, context, issues, (*seen, ref))


def _name_tokens(field):
    split = re.sub(r"([a-z])([A-Z])", r"\1_\2", str(field))
    return [part for part in re.split(r"[^A-Za-z0-9]+", split.lower()) if part]


def _sensitive(field, schema=None, declared=False):
    schema = schema if isinstance(schema, dict) else {}
    parts = _name_tokens(field)
    tokens = set(parts)
    normalized = "_".join(parts)
    sensitive_words = {name for name in SENSITIVE_NAMES if "_" not in name and name != "id"}
    sensitive_phrases = {name for name in SENSITIVE_NAMES if "_" in name}
    return bool(declared or schema.get("writeOnly") is True or schema.get("x-sensitive") is True
                or str(schema.get("format", "")).lower() in SENSITIVE_FORMATS
                or normalized in SENSITIVE_NAMES or tokens & sensitive_words
                or any(re.search(rf"(?:^|_){re.escape(name)}(?:_|$)", normalized)
                       for name in sensitive_phrases))


def _source_pointer(kind, pointer):
    return f"{kind}:{pointer}"


def _pointer_token(value):
    return str(value).replace("~", "~0").replace("/", "~1")


def _validate_candidate(method, route, field, input_type):
    try:
        parse_config(json.dumps({"schema_version": 1, "profiles": [{
            "id": "discovery_candidate", "method": method, "route": route,
            "field": field, "input_type": input_type, "detector": "sqli",
        }]}))
    except (ProfileError, TypeError):
        return False
    return True


def _collect_candidate(report, method, route, field, input_type, source, schema=None,
                       value_type="string", sensitive=False):
    context = {"method": method, "route": route, "field": field, "input_type": input_type,
               "discovery_source": source}
    if _sensitive(field, schema, sensitive):
        report["excluded_fields"].append({**context, "reason": "sensitive or credential-like field"})
        return
    if value_type != "string":
        report["unsupported_shapes"].append({**context, "reason": "runtime profile accepts string values only"})
        return
    if not _validate_candidate(method, route, field, input_type):
        report["unsupported_shapes"].append({**context, "reason": "field or route is incompatible with the current profile schema"})
        return
    report["profiles"].append({
        **context,
        "approval_required": True,
        "approval_status": "pending",
        "detector_compatibility": "unverified",
        "coverage_gaps": [
            "app-to-scorer value parity is not tested by static discovery",
            "runtime decoding, repeated or missing fields, content type, and length limits are unverified",
        ],
    })


def _schema_field(document, schema, context, issues):
    if schema is None:
        issues.append({"context": context, "reason": "field schema is missing or uses an unsupported content shape"})
        return None
    schema = _resolve(document, schema, context, issues)
    if schema is None:
        return None
    if not isinstance(schema, dict):
        issues.append({"context": context, "reason": "schema shape is unsupported"})
        return None
    if any(key in schema for key in ("oneOf", "anyOf", "allOf", "not")):
        issues.append({"context": context, "reason": "composed schemas are unsupported in Phase 1 discovery"})
        return None
    return schema


def _parse_route(route):
    if (not isinstance(route, str) or not route.startswith("/") or route.startswith("//")
            or "?" in route or "#" in route or "\\" in route
            or any(part in ("", ".", "..") for part in route.split("/")[1:])):
        return False
    return True


def _finish(report):
    profiles = {}
    for row in report["profiles"]:
        profiles.setdefault((row["method"], row["route"]), []).append(row)
    ambiguities = {(row["method"], row["route"]): row
                   for row in report.pop("ambiguity_candidates", [])}
    for (method, route), rows in sorted(profiles.items()):
        if len(rows) > 1:
            fields = sorted({row["field"] for row in rows})
            reason = "multiple fields or input types share a method and route; current schema allows one profile per route"
            previous = ambiguities.get((method, route), {})
            ambiguities[(method, route)] = {"method": method, "route": route,
                                             "fields": sorted(set(fields) | set(previous.get("fields", []))),
                                             "reason": reason}
            for row in rows:
                row["coverage_gaps"].append(reason)
    report["profiles"].sort(key=lambda row: (row["method"], row["route"], row["input_type"], row["field"]))
    report["excluded_fields"].sort(key=lambda row: (row["method"], row["route"], row["input_type"], row["field"]))
    report["unsupported_shapes"].sort(key=lambda row: (row.get("method", ""), row.get("route", ""),
                                                        row.get("field", ""), row["reason"],
                                                        row.get("discovery_source", "")))
    report["ambiguities"] = [ambiguities[key] for key in sorted(ambiguities)]
    report["unsupported_shapes"].extend(report.pop("_reference_issues"))
    report["unsupported_shapes"].sort(key=lambda row: (row.get("method", ""), row.get("route", ""),
                                                        row.get("field", ""), row["reason"],
                                                        row.get("discovery_source", "")))
    return report


def _base_report(kind, relpath, file_hash, scope):
    return {
        "report_version": 1,
        "proposal_only": True,
        "installable_as_monitoring_config": False,
        "source": {"kind": kind, "path": relpath, "sha256": file_hash},
        "route_scope": sorted(scope),
        "profiles": [],
        "excluded_fields": [],
        "unsupported_shapes": [],
        "ambiguities": [],
        "ambiguity_candidates": [],
        "active_configuration_changed": False,
        "traffic_sent": False,
        "sample_values_stored": False,
        "_reference_issues": [],
    }


def _openapi(project_root, spec_path, route_scope):
    root, path, relpath = _project_file(project_root, spec_path)
    if not route_scope:
        raise DiscoveryError("OpenAPI discovery requires at least one exact --route-scope path")
    scope = sorted(set(route_scope))
    if any(not _parse_route(route) for route in scope):
        raise DiscoveryError("Route scope must contain exact local path templates only")
    document, file_hash = _load_document(path)
    version = document.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        raise DiscoveryError("Only OpenAPI 3.x documents are supported")
    report = _base_report("openapi", relpath, file_hash, scope)
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise DiscoveryError("OpenAPI document must define paths")
    scoped = {route: paths[route] for route in scope if route in paths}
    report["unmatched_route_scope"] = sorted(set(scope) - set(scoped))
    for route, path_item in sorted(scoped.items()):
        path_item = _resolve(document, path_item, f"path {route}", report["_reference_issues"])
        if not isinstance(path_item, dict):
            report["unsupported_shapes"].append({"route": route, "reason": "path item is not a mapping",
                                                  "discovery_source": _source_pointer("openapi", f"#/paths/{_pointer_token(route)}")})
            continue
        path_parameters = path_item.get("parameters", [])
        for raw_method, operation in sorted(path_item.items()):
            method = raw_method.upper()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                continue
            if not isinstance(operation, dict):
                report["unsupported_shapes"].append({"method": method, "route": route,
                    "reason": "operation is not a mapping", "discovery_source": "openapi"})
                continue
            parameters = {}
            parameter_sources = {}
            for source, group in (("path", path_parameters), ("operation", operation.get("parameters", []))):
                if not isinstance(group, list):
                    report["_reference_issues"].append({"method": method, "route": route,
                        "reason": f"{source} parameters are not a list", "discovery_source": "openapi"})
                    continue
                for index, raw_parameter in enumerate(group):
                    pointer = (f"#/paths/{_pointer_token(route)}/parameters/{index}" if source == "path"
                               else f"#/paths/{_pointer_token(route)}/{raw_method}/parameters/{index}")
                    parameter = _resolve(document, raw_parameter, f"{method} {route} parameter", report["_reference_issues"])
                    if not isinstance(parameter, dict):
                        continue
                    location, name = parameter.get("in"), parameter.get("name")
                    if not isinstance(name, str):
                        report["unsupported_shapes"].append({"method": method, "route": route,
                            "reason": "parameter name is missing or unsupported",
                            "discovery_source": _source_pointer("openapi", pointer)})
                        continue
                    if location not in ("query", "path", "header", "cookie"):
                        report["unsupported_shapes"].append({"method": method, "route": route,
                            "field": name, "input_type": str(location),
                            "reason": "parameter location is unsupported by OpenAPI 3.x input discovery",
                            "discovery_source": _source_pointer("openapi", pointer)})
                        continue
                    key = (location, name)
                    if parameter_sources.get(key) == source:
                        report["unsupported_shapes"].append({"method": method, "route": route,
                            "field": name, "input_type": location,
                            "reason": "duplicate parameter declaration is ambiguous",
                            "discovery_source": _source_pointer("openapi", pointer)})
                        report["ambiguity_candidates"].append({
                            "method": method, "route": route, "fields": [name],
                            "reason": "duplicate parameter declarations may select different inputs"})
                    parameters[key] = (parameter, pointer)
                    parameter_sources[key] = source
            declared_path = {name for location, name in parameters if location == "path"}
            for name in sorted(set(PLACEHOLDER.findall(route)) - declared_path):
                report["unsupported_shapes"].append({"method": method, "route": route, "field": name,
                    "input_type": "path", "reason": "route placeholder has no resolved path-parameter declaration",
                    "discovery_source": _source_pointer("openapi", f"#/paths/{_pointer_token(route)}")})
            for (location, name), (parameter, pointer) in sorted(parameters.items()):
                input_type = INPUT_LOCATIONS.get(location)
                source = _source_pointer("openapi", pointer)
                if input_type is None:
                    report["excluded_fields"].append({"method": method, "route": route, "field": name,
                        "input_type": location, "discovery_source": source,
                        "reason": "headers and cookies are outside the approved input scope"})
                    continue
                schema = _schema_field(document, parameter.get("schema"), f"{method} {route} {name}",
                                       report["_reference_issues"])
                if schema is None:
                    continue
                if location == "path" and name not in PLACEHOLDER.findall(route):
                    report["unsupported_shapes"].append({"method": method, "route": route, "field": name,
                        "input_type": input_type, "discovery_source": source,
                        "reason": "path parameter does not appear in the route template"})
                    continue
                if location == "query" and schema.get("type") == "array":
                    report["unsupported_shapes"].append({"method": method, "route": route, "field": name,
                        "input_type": input_type, "discovery_source": source,
                        "reason": "array query parameters may be repeated and cannot be scored as one field"})
                    continue
                _collect_candidate(report, method, route, name, input_type, source, schema,
                                   schema.get("type", ""),
                                   parameter.get("x-sensitive") is True or parameter.get("writeOnly") is True)
            request_body = operation.get("requestBody")
            if request_body is None:
                continue
            body_source = _source_pointer("openapi", f"#/paths/{_pointer_token(route)}/{raw_method}/requestBody")
            request_body = _resolve(document, request_body, f"{method} {route} requestBody",
                                     report["_reference_issues"])
            if not isinstance(request_body, dict):
                continue
            content = request_body.get("content", {})
            if not isinstance(content, dict):
                report["unsupported_shapes"].append({"method": method, "route": route,
                    "reason": "requestBody content is not a mapping", "discovery_source": body_source})
                continue
            supported_media = [(media, MEDIA_INPUTS[media]) for media in sorted(content) if media in MEDIA_INPUTS]
            unsupported_media = [media for media in sorted(content) if media not in MEDIA_INPUTS]
            if not supported_media and not unsupported_media:
                report["unsupported_shapes"].append({"method": method, "route": route,
                    "reason": "requestBody has no declared content media types", "discovery_source": body_source})
            for media in unsupported_media:
                report["unsupported_shapes"].append({"method": method, "route": route,
                    "input_type": media, "reason": "requestBody media type is not supported by the current profile schema",
                    "discovery_source": body_source})
            for media, input_type in supported_media:
                media_object = content.get(media)
                schema = _schema_field(document, media_object.get("schema") if isinstance(media_object, dict) else None,
                                       f"{method} {route} {media}", report["_reference_issues"])
                if schema is None:
                    continue
                properties = schema.get("properties")
                if schema.get("type") != "object" or not isinstance(properties, dict):
                    report["unsupported_shapes"].append({"method": method, "route": route,
                        "input_type": input_type, "reason": "only flat object request bodies are supported",
                        "discovery_source": body_source})
                    continue
                parent_sensitive = (schema.get("writeOnly") is True or schema.get("x-sensitive") is True
                                    or media_object.get("x-sensitive") is True
                                    or request_body.get("x-sensitive") is True)
                if schema.get("additionalProperties") not in (None, False):
                    report["unsupported_shapes"].append({"method": method, "route": route,
                        "input_type": input_type, "reason": "dynamic request-body fields are unsupported",
                        "discovery_source": body_source})
                for name, property_schema in sorted(properties.items()):
                    pointer = (f"#/paths/{_pointer_token(route)}/{raw_method}/requestBody/content/"
                               f"{_pointer_token(media)}/schema/properties/{_pointer_token(name)}")
                    property_schema = _schema_field(document, property_schema, f"{method} {route} {name}",
                                                    report["_reference_issues"])
                    if property_schema is None:
                        continue
                    if property_schema.get("type") in ("object", "array"):
                        report["unsupported_shapes"].append({"method": method, "route": route, "field": name,
                            "input_type": input_type, "discovery_source": _source_pointer("openapi", pointer),
                            "reason": "nested or repeated request-body fields are unsupported"})
                        continue
                    _collect_candidate(report, method, route, name, input_type,
                                       _source_pointer("openapi", pointer), property_schema,
                                       property_schema.get("type", ""),
                                       parent_sensitive or property_schema.get("x-sensitive") is True)
    return _finish(report)


def _route_manifest(project_root, manifest_path):
    _root, path, relpath = _project_file(project_root, manifest_path)
    document, file_hash = _load_document(path)
    if set(document) != {"schema_version", "routes"} or document.get("schema_version") != 1:
        raise DiscoveryError("Route manifest must contain schema_version 1 and routes")
    routes = document.get("routes")
    if not isinstance(routes, list) or not routes:
        raise DiscoveryError("Route manifest must contain at least one reviewed route")
    scope = []
    report = _base_report("reviewed_route_manifest", relpath, file_hash, scope)
    route_keys = set()
    for route_index, row in enumerate(routes):
        if not isinstance(row, dict) or set(row) != {"method", "route", "fields"}:
            raise DiscoveryError("Each route manifest entry must define method, route, and fields")
        method, route, fields = row["method"], row["route"], row["fields"]
        if not isinstance(method, str) or method != method.upper() or method not in HTTP_METHODS:
            raise DiscoveryError("Route manifest method is unsupported")
        if not _parse_route(route) or not isinstance(fields, list):
            raise DiscoveryError("Route manifest path or fields are invalid")
        scope.append(route)
        if (method, route) in route_keys:
            raise DiscoveryError("Route manifest must list each method and route only once")
        route_keys.add((method, route))
        for field_index, field_row in enumerate(fields):
            if not isinstance(field_row, dict) or set(field_row) - {"field", "input_type", "value_type", "sensitive"}:
                raise DiscoveryError("Route manifest field has unsupported keys")
            if not {"field", "input_type", "value_type"} <= set(field_row):
                raise DiscoveryError("Route manifest field must define field, input_type, and value_type")
            field_name, input_type, value_type = (field_row["field"], field_row["input_type"],
                                                  field_row["value_type"])
            if not isinstance(input_type, str) or input_type not in {"query", "path", "json", "form"}:
                raise DiscoveryError("Route manifest input type is unsupported")
            if not isinstance(field_name, str):
                raise DiscoveryError("Route manifest field name is invalid")
            if "sensitive" in field_row and not isinstance(field_row["sensitive"], bool):
                raise DiscoveryError("Route manifest sensitive flag must be a boolean")
            source = _source_pointer("route_manifest", f"routes/{route_index}/fields/{field_index}")
            _collect_candidate(report, method, route, field_name, input_type, source,
                               {"type": value_type}, value_type,
                               field_row.get("sensitive") is True)
    report["route_scope"] = sorted(set(scope))
    return _finish(report)


def discover_inputs(project_root, openapi=None, routes_manifest=None, route_scope=None):
    """Return deterministic proposals only; this function never writes or sends traffic."""
    if (openapi is None) == (routes_manifest is None):
        raise DiscoveryError("Choose exactly one local OpenAPI document or reviewed route manifest")
    if openapi is not None:
        return _openapi(project_root, openapi, route_scope or [])
    if route_scope:
        raise DiscoveryError("Route scope is embedded in the reviewed route manifest")
    return _route_manifest(project_root, routes_manifest)


def build_approved_config(proposal, approvals, proposal_sha256):
    """Convert only explicitly approved proposal fields to the existing runtime schema."""
    if (not isinstance(proposal, dict) or proposal.get("report_version") != 1
            or proposal.get("proposal_only") is not True
            or proposal.get("installable_as_monitoring_config") is not False
            or not isinstance(proposal.get("profiles"), list)):
        raise DiscoveryError("Input must be a version 1 discovery proposal")
    if not isinstance(approvals, dict) or set(approvals) != {
            "schema_version", "proposal_sha256", "approved_profiles"}:
        raise DiscoveryError("Approval file must bind approved profiles to one proposal")
    if (type(approvals["schema_version"]) is not int or approvals["schema_version"] != 1
            or approvals["proposal_sha256"] != proposal_sha256
            or not isinstance(approvals["approved_profiles"], list)
            or not approvals["approved_profiles"]):
        raise DiscoveryError("Approval file does not match this discovery proposal")

    profiles = []
    seen = set()
    approval_keys = {"id", "method", "route", "field", "input_type", "detector", "max_bytes"}
    for approved in approvals["approved_profiles"]:
        if not isinstance(approved, dict) or set(approved) != approval_keys:
            raise DiscoveryError("Each field approval must define the profile, detector, and byte limit")
        key = tuple(approved[name] for name in ("method", "route", "field", "input_type"))
        if any(not isinstance(value, str) for value in key):
            raise DiscoveryError("Approved field identity must use text values")
        if _sensitive(key[2]):
            raise DiscoveryError("Sensitive or credential-like fields cannot be approved for scoring")
        if key in seen:
            raise DiscoveryError("A discovery field can be approved only once")
        seen.add(key)
        matches = [row for row in proposal["profiles"]
                   if tuple(row.get(name) for name in ("method", "route", "field", "input_type")) == key
                   and row.get("approval_required") is True
                   and row.get("approval_status") == "pending"]
        if len(matches) != 1:
            raise DiscoveryError("An approved field must match exactly one pending discovery proposal")
        profiles.append(dict(approved))
    config = {"schema_version": 1, "profiles": profiles}
    try:
        parse_config(json.dumps(config, ensure_ascii=False))
    except ProfileError as error:
        raise DiscoveryError("Approved fields do not fit the runtime input-profile schema") from error
    return config
