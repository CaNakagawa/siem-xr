# Roadmap

Version 1.1 covers one analyst on their own computer, triaging and investigating real alerts in a Quest 3. These are the next steps.

## Headset tuning

- Measure text legibility and comfort, and adjust distances and sizes.
- Tune drag, throw and swipe thresholds for hands and controllers.
- Keep a placed room between sessions with WebXR anchors, where the browser supports them.
- Keep 72 fps in passthrough with a full wall and graph.

## Investigation views

- A timeline band under the wall to filter by time range.
- An ATT&CK wall: tactics as columns, detected techniques lit by count and severity.
- A network map from flow data.
- Sigma as a single source of alert rules, converted for each SIEM.

## Glanceable alerts

- Short notifications for critical alerts on a phone or watch.

## Collaboration and response

- Shared selection and pointers between analysts in the same room.
- Optional write-back of statuses to Splunk and Elastic Security, with a separate write token, audited.
- Containment requests that a second person approves outside the headset. Nothing disruptive runs from the headset alone.
- Per-role limits on sources and severities.

## Team deployments

- An administrator panel in the web view for sources, keys and devices. Secrets go in and never come out.
- Separate administrator and analyst roles from the identity provider.
- Sentinel incidents and Defender XDR.
- Desktop control page for macOS and Windows.

## Hardening

- Independent security review.
- Load test with 10,000 alerts and five headsets.
