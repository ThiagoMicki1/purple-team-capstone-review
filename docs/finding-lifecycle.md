# Finding lifecycle

The lab tracks each finding with its app commit, test, owner approval, software release, and image hash. It starts with source evidence, a test of the security behavior, an ordinary-use check, and a hash of the evidence. The lab starts routing in monitor mode after checking the signed source information. A gate can cover one finding for up to ten minutes with explicit approval.

After a fix, rerun the same test on the new commit. The release evidence identifies the source commit, release record, image manifest, and software bill of materials (SBOM). Stage that exact image on an internal network with no published ports. Suspend the gate before an independent verifier runs the same test. If the test fails, is too old, names the wrong image, or ran while the gate was active, keep the finding open.

A passing retest retires only the approved finding's gate. The lab continues monitoring and keeps redacted evidence. The [lifecycle tests](../tests/test_finding_lifecycle.py) verify the sequence, including what happens when a retest fails.

The [live runbook](live-rollout.md) explains how to retire a live gate after checking the signed retest against the Docker image that's actually running.
