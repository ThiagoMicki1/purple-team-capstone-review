# Support matrix

| What you want to do | What you can use | When to check further |
| --- | --- | --- |
| Set up your app in the lab | Isolated checks for compatible HTTP apps that use Docker Compose | Review host networking, host bind mounts, or unclear service and health settings before proceeding |
| Review code and configure CI | Source and secret scans, isolated Compose checks, and [GitHub Actions setup](secure-ci.md) | Use your app's defensive tests. Review the proposal or adapt the checks, then configure the required GitHub check |
| Monitor SQL injection and cross-site scripting (XSS) in the lab | Shared and separate HTTP models. Signed input profiles can send an approved field to its detector | The lab only monitors. Check that your app sends and decodes the chosen field as expected |
| Try command injection and path traversal detection | The bundled model and its isolated test fixture | The fixture covers command injection and path traversal in the lab. Local file inclusion and production use are outside that scope |
| Try the DDoS model and gate | An [isolated Compose demo](ddos-lab.md) and an offline check that score synthetic flow summaries | Live DDoS uses a separate [flow receiver and pilot](live-ddos.md) |
| Check who can read a basket | A Django test that lets an owner read their own basket and denies access to another user's basket. The test ID is `PT-BAC-001` | The app enforces the rule and can send a signed record of its decision |
| Check login abuse or port scans | Capstone research | These categories are outside the published model catalog |
| Monitor live traffic | A Compose proxy for one app behind the owner's HTTPS entry point. It scores approved GET query fields for SQL injection, XSS, command injection, or path traversal | Run a pilot on your app before enabling a block. The proxy forwards other traffic without scoring it |
| Limit requests during an approved DDoS alert | A temporary aggregate request cap on one approved path | Use the bundled collector on a native Linux host with a dedicated IPv4 ingress, or supply a signed feed. Run a pilot. Upstream protection handles network saturation |
| Add a temporary block, called a gate | One owner-approved finding, signed test results for the route, an outage choice, and an expiry. Retire it after checking the deployed fix | Approve again when the image changes. Use one gate per approved route profile |

The local setup builds the HTTP detector from source and records its image ID in your installation plan. Model records and SHA-256 hashes are in the [catalog](../catalog/catalog.json).
