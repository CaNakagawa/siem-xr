# Development

SIEM XR has no build step and no npm dependencies. You need Node.js 22.9 or later.

## Run from source

```bash
cp .env.example .env
npm run token        # paste the output into SIEMXR_ADMIN_TOKEN in .env
npm start            # gateway on http://127.0.0.1:8780 with example alerts
```

In a second terminal:

```bash
npm run pair -- --name desktop
```

Open <http://127.0.0.1:8780> and enter the code.

## Tests

```bash
npm test
```

The suite uses Node's built-in test runner and synthetic data only. It covers the gateway, connectors (against local fake servers), schema, hunts, playbooks, the desktop control page and client logic. Some tests use Linux tools (`bash`, `openssl`, `/proc`) and are skipped elsewhere.

Notable checks:

- `test/phase1.test.mjs` puts a marker value in every secret and checks that none leaks into responses, the event stream, logs, state or a built installer. It also checks that a `v1` gateway contacts only its SIEMs.
- `test/vendor.test.mjs` checks the SHA-256 of the vendored three.js.
- A test keeps the versions in `package.json`, `apps/xr/build.json` and the gateway `VERSION` in step.

## Browser previews

`scripts/preview.mjs` drives a local Chrome against a temporary gateway with synthetic data and saves screenshots. It needs an installed Google Chrome and the three.js 0.170.0 module (the vendored copy is used by default). It downloads nothing.

```bash
node scripts/preview/check-build.mjs        # client and gateway versions match
node scripts/preview.mjs scripts/preview/room.json scripts/preview/selected.json
node scripts/preview.mjs scripts/preview/pairing.json
```

Each run starts its own gateway on a free loopback port with a temporary admin token and data folder. It never reads your `.env`. Screenshots go to `docs/img/visual/` with the prefix from `SIEMXR_PREVIEW_PREFIX` (default `preview`). Scenario files can run browser JavaScript, so only use trusted ones.

Open the room with `?debug=1` to see render counters.

## Performance targets

- At least 72 fps on Quest 3 in passthrough.
- Under 150 draw calls and 200,000 triangles with a full wall and graph.

**Effects: Auto** lowers the effect level when frames run long and raises it again when there is headroom. Use the **Performance** readout in the menu to check on the headset.

## Build a release

1. Update the version in `package.json`, `apps/xr/build.json` and `VERSION` in `services/gateway/src/server.mjs`.
2. Add the changes to `CHANGELOG.md`.
3. Commit, then build the installer:

   ```bash
   npm run package
   ```

   It writes `dist/siem-xr-<version>-installer.sh` and its `.sha256`. It builds from the last commit and refuses to include secrets, local state, private addresses or home folder paths. Add your own forbidden words to `.package-deny` (one pattern per line, never packaged).
4. To sign it, set `SIEMXR_SIGNING_KEY` to an SSH private key before running `npm run package`. Publish the `.sig` file and your public key.
5. Attach the installer, `.sha256` and `.sig` to the release.

## Project layout

```text
apps/xr/               WebXR client
services/gateway/src/  gateway server, hunts, cases, secrets, admin CLI
services/control/      desktop control page
services/rdp/          optional remote desktop helper (C, FreeRDP 3)
packages/schema/       alert model, severity mapping, graph, masking
packages/connectors/   Splunk, Elasticsearch, Wazuh, Sentinel, EDR lab, fixtures
hunts/                 built-in hunt files per platform
playbooks/             example playbooks
fixtures/              synthetic incident (documentation addresses, .test domains)
scripts/               doctor, source check, certificates, packaging, previews
shell/                 hunt shell helpers
test/                  node:test suites
docs/                  documentation
```

## Adding a connector

Write a module in `packages/connectors/` whose `fetchAlerts({ lookbackMinutes, limit })` returns `makeAlert()` objects from `packages/schema`. Register it in `buildConnectors()` in `services/gateway/src/server.mjs`, and add a test against a local fake server.
