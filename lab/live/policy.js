import fs from "fs";

function origin() {
    const port = process.env.PURPLE_ORIGIN_PORT;
    if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
        throw Error("Invalid origin port");
    }
    return "http://purple-origin:" + port;
}

function readPolicy() {
    return JSON.parse(fs.readFileSync("/control/state.json", "utf8"));
}

function activeGate(state, profile) {
    const gate = state.gates[profile];
    return gate && gate.mode === "active" && gate.expires_at > Date.now() / 1000 ? gate : null;
}

function limitDdos(r, state) {
    const profile = state.config.ddos;
    const gate = activeGate(state, "ddos");
    if (!profile || !gate || r.uri !== profile.path) {
        return false;
    }
    try {
        const reading = JSON.parse(fs.readFileSync("/flow/latest.json", "utf8"));
        const now = Date.now() / 1000;
        if (reading.decision !== "alert" || reading.policy_sha256 !== state.config_sha256
                || reading.image_id !== state.observed.image_id
                || reading.model_version !== state.model_versions.ddos
                || !Number.isFinite(reading.issued_at) || now < reading.issued_at || now - reading.issued_at >= 20) {
            return false;
        }
        const bucket = gate.approval_sha256 + ":" + Math.floor(now);
        return ngx.shared.purple_ddos.incr(bucket, 1) > profile.requests_per_second;
    } catch (_) {
        return false;
    }
}

async function route(r) {
    let state;
    try {
        state = readPolicy();
    } catch (_) {
        r.variables.purple_outcome = "policy_unavailable_forwarded";
        r.internalRedirect("@origin");
        return;
    }
    if (limitDdos(r, state)) {
        r.variables.purple_profile = "ddos";
        r.variables.purple_finding = state.gates.ddos.finding_id;
        r.variables.purple_outcome = "ddos_rate_limited";
        r.headersOut["Retry-After"] = "1";
        r.return(429);
        return;
    }
    if (r.method !== "GET") {
        r.internalRedirect("@origin");
        return;
    }
    const path = r.variables.request_uri.split("?")[0];
    const profile = state.config.routes.find((item) => item.path === path);
    if (!profile) {
        r.internalRedirect("@origin");
        return;
    }
    r.variables.purple_profile = profile.id;
    const value = r.args[profile.field];
    if (typeof value !== "string" || Buffer.byteLength(value) > profile.max_bytes) {
        r.variables.purple_outcome = "unscored_forwarded";
        r.internalRedirect("@origin");
        return;
    }
    let verdict;
    try {
        const response = await ngx.fetch("http://detector:9000/live-score", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                profile_id: profile.id, path, field: profile.field, value,
                category: profile.category, request_id: r.variables.request_id
            })
        });
        const model = state.model_versions ? state.model_versions[profile.id] : state.model_version;
        verdict = model && response.headers.get("X-Purple-Model-Version") === model ? response.status : 0;
    } catch (_) {
        verdict = 0;
    }
    const originalGate = activeGate(state, profile.id);
    let gate;
    try {
        gate = activeGate(readPolicy(), profile.id);
    } catch (_) {
        r.variables.purple_outcome = "policy_unavailable_forwarded";
        r.internalRedirect("@origin");
        return;
    }
    const approved = gate && originalGate && gate.approval_sha256 === originalGate.approval_sha256;
    if (approved) {
        r.variables.purple_finding = gate.finding_id;
    }
    if (verdict === 403) {
        r.variables.purple_outcome = approved ? "blocked" : "alert_forwarded";
        if (approved) {
            r.return(403);
            return;
        }
    } else if (verdict !== 204) {
        const deny = approved && gate.outage === "deny";
        r.variables.purple_outcome = deny ? "detector_unavailable_denied" : "detector_unavailable_forwarded";
        if (deny) {
            r.return(503);
            return;
        }
    }
    r.internalRedirect("@origin");
}

export default {origin, route};
