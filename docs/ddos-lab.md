# Run the DDoS flow lab

This lab scores synthetic summaries of network traffic and sends ordinary requests to a disposable recorder. It needs no app checkout or traffic generator. To rate-limit a real app path, follow the [live DDoS setup](live-ddos.md). The bundled flow model has only been evaluated on synthetic summaries.

From the repository root, run these commands in Bash with Python 3.12 and Docker running Linux containers. Leave the proxy and monitor ports bound to localhost.

```bash
docker build --platform linux/amd64 -f Dockerfile.flow -t purpleteam-flow:local .
export PURPLE_TEAM_FLOW_IMAGE=purpleteam-flow:local
export PURPLE_TEAM_DDOS_HMAC_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
flow() { docker compose -p purpleteam-ddos-demo -f lab/ddos_flow/compose.yaml "$@"; }
flow up -d --wait
```

Submit one signed, benign summary from inside the monitor, where the model and Python dependencies are installed. The result should show `"decision": "benign"` and `"disposition": "monitor_only"`. Then send an ordinary request through the proxy and check that the recorder received it.

```bash
flow exec -T monitor python -B /app/lab/ddos_flow/demo.py \
  --url http://127.0.0.1:9000/flow-summary
curl --fail --silent http://127.0.0.1:8083/ddos-recorder/targeted
flow exec -T proxy python -B /lab/gate_operator.py status
```

The lab gate defaults to monitoring. A temporary block requires an owner approval ID and a fresh alert from the trusted, frozen model. It applies only to the recorder's target route and expires after ten minutes. The benign example leaves it in monitoring. The [regression tests](../tests/test_ddos_flow.py) check when the gate forwards or blocks using synthetic decision records.

Remove this demo's containers and volumes when finished.

```bash
flow down --volumes
unset PURPLE_TEAM_DDOS_HMAC_SECRET
```
