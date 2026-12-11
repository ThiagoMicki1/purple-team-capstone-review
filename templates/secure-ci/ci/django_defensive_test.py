import hashlib
import hmac
import json
import os
import sys

os.environ.setdefault("DB_HOST", "db")
sys.path.insert(0, "/app")
import app
from django.test import Client

secret = os.environ["PURPLE_FIXTURE_AUTH_MATERIAL"].encode()
token = "alice." + hmac.new(secret, b"alice", hashlib.sha256).hexdigest()
client = Client()
headers = {"HTTP_HOST": "web", "HTTP_AUTHORIZATION": "Bearer " + token}
root = client.get("/", HTTP_HOST="web")
owner = client.get("/rest/basket/own", **headers)
other = client.get("/rest/basket/other", **headers)
result = {"root": root.status_code, "owner": owner.status_code,
          "other_owner": other.status_code, "policy": "PT-BAC-001"}
print(json.dumps(result, sort_keys=True))
sys.exit(0 if (root.status_code == 200 and owner.status_code == 200 and other.status_code == 403) else 1)
