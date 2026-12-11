# SIEM XR

A mixed-reality SOC room for Meta Quest 3 and other WebXR headsets.

Alerts from Splunk, Elasticsearch, Wazuh and Microsoft Sentinel appear on a curved triage wall in front of you. Their users, hosts, processes and addresses form a 3D graph on your left, and the selected alert's details are on your right. With passthrough, the panels float in your real room. You can grab cards, carry them, and throw them to triage.

![Desktop preview with an alert selected: triage wall, entity graph, detail panel](docs/img/visual/final-selected.png)

*Desktop preview with synthetic data. User names are partly masked by default.*

## How it works

```text
 Splunk ─────────────┐                          ┌── Quest 3 browser (WebXR, passthrough)
 Elasticsearch ──────┤                          │
 Wazuh indexer ──────┼──► gateway (your computer) ┤
 Microsoft Sentinel ─┤    read-only connectors   └── any desktop browser
 EDR lab manager ────┘    alert model, hunts, pairing, audit
```

The **gateway** holds the SIEM credentials, reads alerts from each source, and serves them to paired headsets. The **app** is plain JavaScript with three.js and runs in the headset browser. The headset never sees a SIEM credential. See [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Features

- Triage wall, entity graph and detail panel in passthrough or full VR
- Hands, controllers or mouse: select, carry, throw to set a status, undo
- Read-only connectors for Splunk, Elasticsearch, Wazuh, Microsoft Sentinel
- Hunting from the headset with fixed, per-SIEM hunt files
- Investigation cases with a timeline, a journal and Markdown reports
- YAML playbooks that guide an investigation step by step
- Pairing codes or single sign-on (OIDC), analyst and lead roles
- Encrypted local credential store, user masking, audit log
- Desktop control page to run the gateway and pair headsets
- No build step and no npm dependencies

## Quick start (synthetic data)

Requires Node.js 22.9 or later.

```bash
git clone <repository-url> siem-xr
cd siem-xr
cp .env.example .env
npm run token        # paste the output into SIEMXR_ADMIN_TOKEN in .env
npm start            # gateway on http://127.0.0.1:8780
```

In a second terminal:

```bash
npm run pair -- --name desktop
```

Open <http://127.0.0.1:8780> and enter the code. Drag to turn, scroll to move, click a card or a graph node. Press **M** for the menu and **V** for the mixed reality controls.

## Install on a Quest 3

```bash
./install.sh           # set up: checks Node.js, creates .env, runs the tests
./install.sh quest     # headset on USB: starts the gateway and prints a pairing code
```

On the Quest, open `http://localhost:8780` in the Browser, enter the code, and choose **Install app** in the browser menu. Full steps: [INSTALL.md](docs/INSTALL.md).

## Connect your SIEM

1. Create a read-only account and fill in `.env` ([CONNECTORS.md](docs/CONNECTORS.md)).
2. Move passwords and keys into the encrypted store: `npm run secrets -- migrate --all` ([SECRETS.md](docs/SECRETS.md)).
3. Check with `npm run check` and `./install.sh doctor`.
4. Start the gateway with `npm start`, or `./install.sh service` to start it with the computer.

Once a real source is set, synthetic alerts are refused.

## Documentation

| Guide | Topic |
|---|---|
| [INSTALL.md](docs/INSTALL.md) | Install the gateway and the Quest app |
| [QUEST_SETUP.md](docs/QUEST_SETUP.md) | Manual Quest setup and Wi-Fi over HTTPS |
| [CONNECTORS.md](docs/CONNECTORS.md) | Splunk, Elasticsearch, Wazuh, Sentinel |
| [SECRETS.md](docs/SECRETS.md) | Encrypted credential store |
| [DESKTOP_CONTROL.md](docs/DESKTOP_CONTROL.md) | Desktop control page |
| [INTERACTION.md](docs/INTERACTION.md) | Gestures, menu, triage, settings |
| [MIXED_REALITY.md](docs/MIXED_REALITY.md) | Passthrough, opacity, layouts |
| [HUNTING.md](docs/HUNTING.md) | Hunting, investigations and cases |
| [HUNT_FILES.md](docs/HUNT_FILES.md) | Writing your own hunts |
| [PLAYBOOKS.md](docs/PLAYBOOKS.md) | Playbooks and the investigation journal |
| [REMOTE_DESKTOP.md](docs/REMOTE_DESKTOP.md) | Optional Linux desktop in the headset |
| [AI.md](docs/AI.md) | Optional AI assistant |
| [SECURITY.md](docs/SECURITY.md) | Security model and known gaps |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data flow, API |
| [DEVELOPMENT.md](docs/DEVELOPMENT.md) | Tests, previews, releases |
| [ROADMAP.md](docs/ROADMAP.md) | What comes next |

## Commands

| Command | What it does |
|---|---|
| `npm start` | Start the gateway |
| `npm run control` | Open the desktop control page |
| `npm run token` | Print a new admin token |
| `npm run pair -- --name <device> [--analyst <person>]` | One-time pairing code, valid 10 minutes |
| `npm run devices` | Paired devices and source health |
| `npm run revoke -- <device-id>` | Revoke a device |
| `npm run check` | Query each source once and show the result |
| `npm run secrets -- list\|set\|migrate\|remove` | Manage the credential store |
| `./install.sh doctor` | Check the installation |
| `./install.sh service` | Start the gateway with the computer |
| `npm test` | Run the tests |

## Profiles

The default profile is `v1`: the gateway talks only to your SIEMs. The AI assistant, reputation lookups and voice control are off. `SIEMXR_PROFILE=lab` turns them on for testing.

## Status

Version 1.1.0. See [CHANGELOG.md](CHANGELOG.md). Read [SECURITY.md](docs/SECURITY.md) before connecting production data.

## License

SIEM XR is source-available under the [PolyForm Internal Use License 1.0.0](LICENSE). You may use it and change it for the internal business operations of you and your company. You may not distribute it, in its original or a changed form. It is not open source. See [NOTICE](NOTICE) for the copyright; three.js is included under the MIT license.
