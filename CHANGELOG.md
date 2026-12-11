# Changelog

## 1.1.0

### Triage

- **Close…** asks for a verdict (false positive, benign, true positive) and then a ready-made reason; **Escalate…** asks for a reason. Either step can be left for later. A throw down or up asks the same.
- A triage log on the gateway, with a copy of each alert as it was seen. **Triage log** in the web page lists every change and those still missing a verdict or a reason.
- Repeats of one rule on one host share a card ("×N"). Each card names who took it, and the header shows how long the oldest untaken alert has waited.
- Alert details show a plain-language **MEANS** line, ATT&CK names, and evidence (command line, parent, target, port, URL) with user names masked. `SIEMXR_ALERT_EVIDENCE` turns evidence off.
- While a card is carried, its throw directions are labelled around it.
- On the desktop page, the detail panel puts **Take it**, **Escalate…**, **Close…**, **Undo** and **Investigate ▶** first, and **Return to the queue** closes it. **CRITICAL** and **HIGH** in the header filter the wall.

### Investigation

- Hunts started from an alert search around the alert's time (`SIEMXR_HUNT_AROUND_MINUTES`). Monitoring agents are hidden from process results (`SIEMXR_HUNT_IGNORE_PROCESSES`).
- **Indicator details** beside a graph node: what the SIEMs know, the alerts that name it, and the next hunts in order.
- **Close case…** can close the case's open alerts with one verdict. The report has an outcome section.
- **H** opens and closes Hunt mode, and with an alert selected it investigates that alert.
- On the desktop page, a bar under the toolbar in Hunt mode holds **+ Note**, **Report**, **Timeline**, **Playbook**, **Alert history**, **Close case…**, **Searches** and **Clear graph**. The view turns to the window each one opens.
- **+ Note** with an empty box opens a note field with **Save note**.

### Content repository

- Playbooks, and hunts with `SIEMXR_CONTENT_HUNTS_PATH`, come from one pinned commit of a GitHub, Forgejo or Gitea repository. The owner checks a commit on the control page, sees what would change, and activates it. Repository hunts cannot choose an index.
- The control page has a **Hunts and playbooks** card and a **Hunt searches for this environment** card.

### Desktop page and headset

- **Settings ▸ Language**: English or Português (Brasil), for the page and most of the room's text. Data from the SIEM stays as it is.
- **Settings ▸ Text size** also enlarges the room: cards, panels, graph labels and menus.
- The desktop view fits the alert wall to the window, and turns toward a window that opens out of view.
- What an action did shows for a few seconds at the bottom of the desktop page.
- The headset ends an immersive session that shows no picture for 15 seconds and explains the usual cause (the boundary).
- A tap goes to what is drawn on top: menus win over the graph behind them. Graph labels have their own tap targets.
- Clearer controls: one word per meaning, a push-pin icon, and colour used for severity only.

### Security

- Single sign-on: `sub` is required, the email address is used only when the provider marks it verified, and each analyst name stays with the first account that used it.
- Reputation lookups recognise every private and special IPv6 range; only global addresses are looked up.
- The control page stops a gateway only after checking that the process is this checkout's gateway.
- A triage reserves its hunts before it starts and stays within the per-session limit.

## 1.0.0

First public release.

### Room

- Triage wall, entity graph and detail panel in passthrough or full VR, on Quest 3 and other WebXR headsets, plus a desktop preview and a plain list without WebGL.
- Hands, controllers and mouse share one gesture engine: select, carry, throw to set a status, two-hand scaling, swipes, finger presses, optional wrist dials.
- Undo for the last 20 status changes.
- Mixed reality controls: immersion, global and per-window opacity, Room and Desk layouts, recentre, place the wall on a real surface.
- Source tabs, Constellation 360 view, performance readout, readable text sizes and colour-blind palettes.
- Shared room presence for headsets on the same gateway.

### Sources

- Read-only connectors for Splunk (Triggered Alerts or a custom search), Elasticsearch, Wazuh indexer, Microsoft Sentinel and the EDR lab manager.
- Real-data mode refuses synthetic data once a real source is configured.

### Investigation

- Hunting from the headset with fixed hunt files for Splunk, Elasticsearch, Wazuh and Sentinel, grouped by MITRE ATT&CK tactic.
- One-tap triage with device IP, open sessions and recent sign-ins first.
- Investigation view with related alerts by indicator and technique.
- Cases with a timeline, an investigation journal and Markdown reports.
- YAML playbooks with a flowchart window, loaded from local folders or a pinned Git repository.
- Optional hunt shell and Linux remote desktop, each behind its own pairing grant.

### Security

- Gateway between SIEMs and headsets: headsets hold no credentials and send no queries.
- One-time pairing codes and QR invites, or single sign-on with OpenID Connect. Analyst and lead roles.
- Encrypted local credential store with `systemd-creds`.
- User name masking, idle sign-out, retention, and an audit log.
- Default `v1` profile with no third-party requests.

### Operations

- `./install.sh` for setup, Quest connection over adb, a systemd user service and a health check (`doctor`).
- Desktop control page (`npm run control`) to run the gateway, configure sources with write-only credentials, and generate pairing codes.
- Self-extracting installer with a checksum and optional SSH signature.
- No build step and no npm dependencies.
