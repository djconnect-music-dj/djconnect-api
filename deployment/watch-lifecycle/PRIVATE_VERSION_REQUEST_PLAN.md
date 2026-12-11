# Closed private Watch version request plan

This planner operates on the verified closed integrated artifact and exact
private stage inventory. It hard-pins two existing targets (authority and
broker), single ES modules and Cloudflare's
[`deploy=false` version creation](https://developers.cloudflare.com/api/workers/versions/methods/create/).
It plans nothing for the public API or edge. The generated JSON contains no
provider identities, route changes, bindings, migrations, secrets, or
deployment instructions. The effect remains disabled; there is no transport.

A later protected executor must independently hold the actual writer, the
prevalidated active pointer and exclusive custody, and the one-use external
journal before any provider action. Do not use manual calls to execute the
plan. In particular, this plan is not the separately reviewed first-deploy
SQLite bootstrap and cannot provision the SQLite namespaces.

Run the fixture-only tests from this directory:
`python3 -m unittest -v test_private_version_requests
test_read_private_stage_content test_read_private_stage_custody
test_private_stage_journal`.
