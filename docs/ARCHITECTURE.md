# Architecture

SIEM XR has two parts:

- **The gateway** (`services/gateway`) runs on your computer. It holds the SIEM credentials, reads alerts from each source, turns them into one alert model, and serves them to paired headsets.
- **The XR app** (`apps/xr`) runs in the headset browser. It is plain JavaScript with three.js. The same page works on Quest, Vision Pro, Android XR, Pico and desktop browsers.

The headset never sees a SIEM credential and never sends a query.

```mermaid
flowchart LR
  subgraph Sources
    S[Splunk]
    E[Elasticsearch]
    W[Wazuh indexer]
    MS[Microsoft Sentinel]
    D[EDR lab manager]
    F[Synthetic fixtures]
  end
  subgraph Gateway
    C[Connectors]
    M[Alert model]
    A[Store, pairing, sessions, audit]
    HU[Hunts]
    K[Credential store]
    H[HTTP: REST, SSE, static app]
  end
  S & E & W & MS & D & F --> C
  K --> C
  C --> M --> A --> H
  H --> HU
  HU -->|read-only queries| S & E & W & MS
  H -->|session cookie| Q[Headset browser]
  H --> B[Desktop browser]
  CLI[npm run pair / devices / revoke] -->|admin token, loopback| H
```

## Data flow

1. Every `SIEMXR_POLL_SECONDS` (default 30), the gateway asks each connector for alerts from the last `SIEMXR_LOOKBACK_MINUTES` (default 24 hours).
2. Each connector maps its records with `makeAlert()`. Only known fields are kept. Raw events never reach the headset.
3. Alerts are kept in memory by id (`<source>:<reference>`), up to `SIEMXR_MAX_ALERTS`. New alerts are pushed to connected headsets.
4. Before anything leaves the gateway, local statuses are applied and user names are masked (`SIEMXR_MASK_USERS`).
5. The headset loads `/api/alerts`, `/api/graph` and `/api/sources`, and listens on `/api/stream`.

If one source fails, it shows as failed. The other sources keep working.

## Alert model

| Field | Meaning |
|---|---|
| `id` | `<source>:<sourceRef>`, stable across polls |
| `source`, `sourceRef` | The connector, and the record id in that source |
| `title`, `description`, `rule` | Text, clipped to 200, 1000 and 200 characters |
| `severity` | `low`, `medium`, `high` or `critical` |
| `riskScore` | Number, when the source has one |
| `status` | `open`, `acknowledged`, `escalated` or `closed` |
| `time` | ISO 8601 |
| `techniques` | MITRE ATT&CK ids found in the record |
| `entities` | `{type, value}` with type `user`, `host`, `process`, `file`, `hash`, `ip` or `domain` |

`buildGraph()` creates one node per entity and links the entities of each alert in this order: user, host, process, file, hash, ip, domain.

Status writes include the revision the client saw. If someone else changed the alert first, the gateway answers 409 with the current alert.

To add a source, write a connector whose `fetchAlerts({lookbackMinutes, limit})` returns `makeAlert()` objects, and register it in `buildConnectors()` in `services/gateway/src/server.mjs`.

## Gateway API

Every `POST`, `PUT`, `PATCH` and `DELETE` with a session also needs the header `X-SIEMXR-Request: 1` and a same-origin `Origin`.

| Method and path | Auth | Purpose |
|---|---|---|
| `GET /api/health` | none | Liveness and version |
| `POST /api/pair` | pairing code | Exchange a one-time code for a session cookie |
| `GET /api/oidc/login`, `/api/oidc/callback` | identity provider | Single sign-on, when configured |
| `GET /api/me` | session | Device, analyst, role, grants, and the features this headset may use |
| `GET /api/alerts` | session | Alerts, most severe and newest first |
| `POST /api/alerts/<id>/status` | session | Set the local status (audited) |
| `GET /api/graph` | session | Entity graph |
| `GET /api/sources` | session | Source health |
| `GET /api/stream` | session | Server-Sent Events |
| `GET /api/hunt`, `GET /api/hunt/pivots`, `POST /api/hunt` | session | Hunt catalogue, hunts for one indicator, run a hunt |
| `/api/cases...` | session | Investigation cases, notes, members and reports |
| `/api/ai` | session | AI assistant (lab profile only) |
| `/api/layout` | session, `lead` to change | Shared default layout |
| `/api/presence` | session | Who is in the shared room |
| `/api/desktop...` | session and `--rdp` grant | Local remote desktop |
| `/api/shell...` | session and `--shell` grant | Hunt shell, when `SIEMXR_SHELL=1` |
| `POST /api/logout` | session | End this session |
| `POST /api/admin/pairings` | admin token, loopback | Create a pairing code |
| `GET /api/admin/devices` | admin token, loopback | Devices and sources |
| `POST /api/admin/devices/<id>/revoke` | admin token, loopback | Revoke a device |

## The XR room

You stand at the origin, facing -Z. Distances are in metres from a `local-floor` reference space.

| Element | Where | What you can do |
|---|---|---|
| Header | Above the wall, 1.85 m ahead | Counts by severity, source health, connection |
| Triage wall | Curved, 2 m away, 4 rows of 6 cards per page | Select a card, carry it, throw it to decide (Close… and Escalate… ask for a verdict and reason, as the buttons do) |
| Entity graph | On your left, about 1.6 m away | Select a node to highlight its neighbours and alerts; move, scale and turn the graph |
| Detail panel | On your right, about 1.6 m away | Take it, Escalate…, Close… (verdict and reason menus) |
| Menu | Above your left palm, on the left controller, or M on desktop | Filters, undo, layout, pages, mixed reality |
| Mixed reality panel | From the menu, or V | Immersion, window opacity, Room or Desk layout, Recenter, Place |

Hands, controllers and the mouse share one gesture engine (`apps/xr/src/gestures.js`). A short press selects, holding and moving carries, and releasing while moving fast throws. See [INTERACTION.md](INTERACTION.md).

Text is drawn on 2D canvases, so no font files are needed. Without WebGL, the page shows a plain list.

### Main client modules

| Path in `apps/xr/src` | Role |
|---|---|
| `scene/cards.js`, `graph.js`, `panels.js`, `menu.js` | Triage wall, entity graph, detail panel, palm menu |
| `gestures.js`, `hands.js`, `poke.js`, `swipe.js` | Input: tap, carry, throw, scale, hand tracking, finger presses, swipes |
| `mr.js`, `scene/viewpanel.js` | Mixed reality: immersion, opacity, layouts, surface placement |
| `hunting.js`, `scene/huntpanel.js`, `scene/huntroom.js` | Hunt mode |
| `scene/related.js`, `scene/timeline.js` | Investigation view and case timeline |
| `triage-dialog.js`, `triage-reasons.js` | Verdict and reason menus, and the triage log |
| `i18n.js` | English and Portuguese (Brasil) text for the page and the room |
| `features.js`, `prefs.js` | What this headset may use, and per-device settings |
| `scene/quality.js`, `scene/perfhud.js` | Frame-time control and performance readout |
| `vendor/three.module.min.js` | three.js 0.170.0, pinned by SHA-256 |

### Main gateway modules

| Path in `services/gateway/src` | Role |
|---|---|
| `server.mjs`, `config.mjs` | HTTP server and configuration |
| `hunt.mjs`, `hunt-backends.mjs`, `hunt-files.mjs` | Hunt catalogue, per-SIEM backends, hunt file loader |
| `cases.mjs`, `playbooks.mjs`, `content.mjs`, `tar.mjs` | Cases, journal, playbooks, and the content repository (playbooks and hunts from one pinned commit, activated by the owner) |
| `secrets.mjs`, `secrets-cli.mjs` | Encrypted credential store |
| `oidc.mjs`, `qr.mjs` | Single sign-on and QR pairing |
| `shell.mjs`, `ai.mjs` | Hunt shell and AI assistant (both optional) |

The desktop control page lives in `services/control` ([DESKTOP_CONTROL.md](DESKTOP_CONTROL.md)).

## Design choices

| Choice | Why |
|---|---|
| WebXR in the browser, not a native app | One code base for every headset and the desktop. No store or sideloading. |
| No build step and no npm dependencies | Small attack surface, nothing to install. three.js is the only external code. |
| A gateway between the SIEMs and the headset | The headset holds no credentials and sends no queries. Mapping, masking and audit happen in one place. |
| Polling, not push | Works with any SIEM that has a search API. |
| Server-Sent Events, not WebSocket | One-way updates are enough, and SSE reconnects on its own. |
| Local statuses only | Writing back to a SIEM needs write access. That is left for a later release. |
