"""Validated, redacted HTTP input profile extraction shared by onboarding and IDS."""

import json
import re
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit


PROFILE_ID = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")
ROUTE_LITERAL = re.compile(r"[A-Za-z0-9._~-]+\Z")
INPUT_TYPES = {"query", "path", "json", "form"}
DETECTORS = {"sqli": "sqli", "xss": "xss",
             "os_command_injection": "os_command_injection", "path_traversal": "path_traversal"}
MAX_FIELD_BYTES = 2048
MAX_BODY_BYTES = 8192


class ProfileError(ValueError):
    pass


def _route_pattern(route, field, input_type):
    if not isinstance(route, str) or not route.startswith("/") or route.startswith("//") or "?" in route or "#" in route:
        raise ProfileError("Profile route must be a local path without query, fragment, or traversal")
    parts = route.split("/")[1:]
    if any(not part or part in (".", "..") for part in parts):
        raise ProfileError("Profile route contains an empty or traversing path segment")
    placeholders = [part[1:-1] for part in parts if part.startswith("{") and part.endswith("}")]
    if any("{" in part or "}" in part for part in parts if not (part.startswith("{") and part.endswith("}"))):
        raise ProfileError("Profile route placeholder is malformed")
    if input_type == "path":
        if placeholders != [field]:
            raise ProfileError("Path input route must contain exactly its configured field placeholder")
    elif placeholders:
        raise ProfileError("Only path input profiles may use a route placeholder")
    regex = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            if not FIELD.fullmatch(part[1:-1]):
                raise ProfileError("Profile route field is invalid")
            regex.append("([^/]+)")
        elif ROUTE_LITERAL.fullmatch(part):
            regex.append(re.escape(part))
        else:
            raise ProfileError("Profile route contains unsupported characters")
    return re.compile("^/" + "/".join(regex) + "$"), placeholders


def validate_profiles(value):
    if not isinstance(value, dict) or set(value) != {"schema_version", "profiles"}:
        raise ProfileError("Input profile config must contain schema_version and profiles")
    if value["schema_version"] != 1 or not isinstance(value["profiles"], list) or not value["profiles"]:
        raise ProfileError("Input profile config requires schema_version 1 and at least one profile")
    profiles, ids, routes = [], set(), set()
    for item in value["profiles"]:
        required = {"id", "method", "route", "field", "input_type", "detector"}
        if not isinstance(item, dict) or set(item) - (required | {"max_bytes"}) or not required <= set(item):
            raise ProfileError("Each input profile must define id, method, route, field, input_type, and detector")
        ident, method, field, input_type = item["id"], item["method"], item["field"], item["input_type"]
        if not isinstance(ident, str) or not PROFILE_ID.fullmatch(ident) or ident in ids:
            raise ProfileError("Input profile IDs must be unique lowercase identifiers")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise ProfileError("Input profile method is unsupported")
        if not isinstance(field, str) or not FIELD.fullmatch(field):
            raise ProfileError("Input profile field is invalid")
        if input_type not in INPUT_TYPES or item["detector"] not in DETECTORS:
            raise ProfileError("Input profile type or compatible detector is unsupported")
        max_bytes = item.get("max_bytes", MAX_FIELD_BYTES)
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_FIELD_BYTES:
            raise ProfileError("Input profile max_bytes must be between 1 and 2048")
        pattern, _ = _route_pattern(item["route"], field, input_type)
        route_key = (method, item["route"])
        if route_key in routes:
            raise ProfileError("Input profiles cannot configure the same method and route twice")
        ids.add(ident)
        routes.add(route_key)
        profiles.append({"id": ident, "method": method, "route": item["route"], "field": field,
                         "input_type": input_type, "detector": item["detector"],
                         "max_bytes": max_bytes, "_route_pattern": pattern})
    return profiles


def parse_config(raw):
    try:
        value = json.loads(raw)
    except (TypeError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProfileError("Input profile config is invalid JSON") from error
    return validate_profiles(value)


def public_config(profiles):
    return {"schema_version": 1, "profiles": [
        {key: profile[key] for key in
         ("id", "method", "route", "field", "input_type", "detector", "max_bytes")}
        for profile in profiles
    ]}


def extract_value(profile, method, target, content_type, body):
    """Return only redacted metadata and a transient normalized detector request."""
    def no_score(reason):
        return {"value": None, "input_bytes": 0, "truncated": False, "no_score": True,
                "reason": reason}

    if method != profile["method"] or not isinstance(target, str):
        return no_score("unsupported")
    try:
        parsed = urlsplit(target)
        match = profile["_route_pattern"].fullmatch(parsed.path)
        if parsed.scheme or parsed.netloc or parsed.fragment or not match:
            return no_score("unsupported")
        if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_BODY_BYTES:
            return no_score("unsupported")
        value = None
        reason = "missing"
        if profile["input_type"] == "path":
            raw = unquote(match.group(1), encoding="utf-8", errors="strict")
            if "/" not in raw and "\\" not in raw:
                value = raw
            else:
                reason = "unsupported"
        elif profile["input_type"] == "query":
            pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True,
                              max_num_fields=100, encoding="utf-8", errors="strict")
            values = [v for k, v in pairs if k == profile["field"]]
            value = values[0] if len(values) == 1 else None
            reason = "missing" if not values else "repeated" if len(values) > 1 else "empty"
        elif profile["input_type"] == "form":
            if content_type.split(";", 1)[0].strip().lower() == "application/x-www-form-urlencoded":
                pairs = parse_qsl(body, keep_blank_values=True, strict_parsing=True,
                                  max_num_fields=100, encoding="utf-8", errors="strict")
                values = [v for k, v in pairs if k == profile["field"]]
                value = values[0] if len(values) == 1 else None
                reason = "missing" if not values else "repeated" if len(values) > 1 else "empty"
            else:
                reason = "unsupported"
        elif profile["input_type"] == "json":
            if content_type.split(";", 1)[0].strip().lower() == "application/json":
                payload = json.loads(body)
                candidate = payload.get(profile["field"]) if isinstance(payload, dict) else None
                value = candidate if isinstance(candidate, str) else None
                reason = "missing" if candidate is None else "empty" if candidate == "" else "unsupported"
            else:
                reason = "unsupported"
    except (ValueError, UnicodeError, json.JSONDecodeError, TypeError):
        return no_score("invalid")
    if value is None:
        return no_score(reason)
    encoded = value.encode("utf-8")
    if not value:
        return no_score("empty")
    truncated = len(encoded) > profile["max_bytes"]
    if truncated:
        value = encoded[:profile["max_bytes"]].decode("utf-8", "ignore")
    if not value:
        return no_score("empty")
    if profile["input_type"] == "query":
        model_target, model_body = profile["route"] + "?" + urlencode({profile["field"]: value}), ""
    elif profile["input_type"] == "path":
        model_target = profile["route"].replace("{" + profile["field"] + "}", quote(value, safe=""))
        model_body = ""
    elif profile["input_type"] == "json":
        model_target, model_body = profile["route"], json.dumps({profile["field"]: value}, ensure_ascii=False)
    else:
        model_target, model_body = profile["route"], urlencode({profile["field"]: value})
    return {"value": value, "input_bytes": len(value.encode("utf-8")), "truncated": truncated,
            "no_score": False, "reason": "model_score", "model_target": model_target,
            "model_body": model_body}
