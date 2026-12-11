import os
import hashlib
import hmac
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from wsgiref.simple_server import make_server

from django.conf import settings
from django.core.wsgi import get_wsgi_application
from django.db import connection
from django.http import JsonResponse
from django.urls import path

settings.configure(
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["web"],
    SECRET_KEY="purple-lab-django",
    DATABASES={"default": {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": os.environ["DB_HOST"],
        "NAME": "purple_lab",
        "USER": "purple_lab",
        "PASSWORD": os.environ["DB_PASSWORD"],
    }},
)


def health(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
        return JsonResponse({"postgres_ready": cursor.fetchone() == (1,)})


def home(_request):
    return JsonResponse({"ready": True})


def configured_form(request):
    if not os.environ.get("PURPLE_TEAM_INPUT_PROFILES"):
        return JsonResponse({"error": "profile monitoring is disabled"}, status=404)
    config = json.loads(Path(os.environ.get("PURPLE_TEAM_INPUT_PROFILES",
                                            "/etc/purple-team/input-profiles.json")).read_text())
    profile = next(row for row in config["profiles"] if row["input_type"] == "form")
    correlation_id = uuid4().hex
    event = {
        "app_id": os.environ["PURPLE_TEAM_APP_ID"],
        "environment": os.environ["PURPLE_TEAM_ENVIRONMENT"],
        "input_profile": profile["id"],
        "correlation_id": correlation_id,
        "method": request.method,
        "target": request.get_full_path(),
        "content_type": request.headers.get("Content-Type", ""),
        "body": request.body.decode("utf-8", "strict"),
        "source_revision": os.environ["PURPLE_TEAM_SOURCE_REVISION"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode()
    signature = hmac.new(os.environ["PURPLE_TEAM_EVENT_SECRET"].encode(), body, hashlib.sha256).hexdigest()
    message = urllib.request.Request("http://detector:9000/score-profile", data=body,
                                     headers={"Content-Type": "application/json",
                                              "X-Purple-Signature": signature})
    scorer_status = 0
    try:
        scorer_status = urllib.request.urlopen(message, timeout=1.5).status
    except (OSError, urllib.error.URLError):
        pass
    response = JsonResponse({"accepted": True})
    response["X-Purple-Correlation-ID"] = correlation_id
    response["X-Purple-IDS-Status"] = str(scorer_status)
    return response


def fixture_principal(request):
    authorization = request.headers.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    principal, separator, supplied = token.partition(".")
    secret = os.environ.get("PURPLE_FIXTURE_AUTH_MATERIAL", "")
    if scheme.lower() != "bearer" or not separator or principal not in {"alice", "bob"} or not secret:
        return None
    expected = hmac.new(secret.encode(), principal.encode(), hashlib.sha256).hexdigest()
    return principal if hmac.compare_digest(supplied, expected) else None


def send_ownership_denial():
    secret = os.environ.get("PURPLE_TEAM_EVENT_SECRET", "")
    source_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION", "")
    if len(secret) < 32 or not source_revision:
        return 0
    event = {
        "app_id": os.environ["PURPLE_TEAM_APP_ID"],
        "environment": os.environ["PURPLE_TEAM_ENVIRONMENT"],
        "category": "broken_access_control",
        "route": "/rest/basket/:id",
        "operation": "basket.read",
        "finding_id": "PT-BAC-001",
        "source_revision": source_revision,
        "decision": "deny",
        "rule_version": "juice-shop-policy-v1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    body = json.dumps(event, separators=(",", ":")).encode()
    signature = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    message = urllib.request.Request("http://detector:9000/app-event", data=body,
                                     headers={"Content-Type": "application/json",
                                              "X-Purple-Signature": signature})
    try:
        with urllib.request.urlopen(message, timeout=1.5) as response:
            return response.status
    except (OSError, urllib.error.URLError):
        return 0


def basket(request, resource_id):
    principal = fixture_principal(request)
    if principal is None:
        return JsonResponse({"error": "unauthorized"}, status=401)
    owner = {"own": "alice", "other": "bob"}.get(resource_id)
    if owner is None:
        return JsonResponse({"error": "not found"}, status=404)
    if principal != owner:
        response = JsonResponse({"error": "forbidden"}, status=403)
        response["X-Purple-IDS-Status"] = str(send_ownership_denial())
        return response
    return JsonResponse({"access": True})


urlpatterns = [path("", home), path("healthz", health), path("lookup", configured_form),
               path("rest/basket/<str:resource_id>", basket)]

if __name__ == "__main__":
    with make_server("0.0.0.0", 8000, get_wsgi_application()) as server:
        server.serve_forever()
