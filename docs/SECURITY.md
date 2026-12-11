# Security

A headset is worn, shared, recorded and easy to lose. So SIEM XR treats it as a viewer with as little power as possible. Every credential and every decision stays on the gateway.

## Threats and controls

| Asset | Threat | Control |
|---|---|---|
| SIEM credentials | Theft from the headset, a leaked `.env` | Only the gateway holds them, ideally in the encrypted credential store ([SECRETS.md](SECRETS.md)). The gateway warns about secrets left in `.env`. Use read-only SIEM accounts. |
| Alert content | Someone else wears the headset, casting, a lost headset | Sessions last `SIEMXR_SESSION_HOURS` (8). A headset idle for `SIEMXR_IDLE_MINUTES` (30) is signed out. Revocation is immediate. User names are partly masked. Only mapped fields are sent, never raw events. Evidence values (command line, parent, paths; `SIEMXR_ALERT_EVIDENCE`, off in the enterprise profile) are mapped fields too, and masked. |
| Cases and notes | Another analyst reads or deletes them | A case belongs to the analyst who opened it. Only members and leads can use it. Others get 404. |
| Session | Theft by script or another site | Random 256-bit token in an `HttpOnly; Secure; SameSite=Strict` cookie, stored as a SHA-256 digest. The CSP allows scripts from the gateway only. |
| Changes | Cross-site request forgery | `SameSite=Strict`, a required `X-SIEMXR-Request` header, and an Origin check. |
| Pairing | Guessing a code | 8-digit codes, single use, valid 10 minutes. 10 failures per address in 10 minutes, or 30 in total, pause pairing. Every failure is audited. Codes are never written to logs. |
| Third parties | Alert data sent to AI or reputation services | The default `v1` profile ignores AI and reputation keys and turns voice off. A test checks that a `v1` gateway contacts only its SIEMs. |
| Sentinel sign-in | Stolen or over-privileged app secret | The secret stays in the credential store. The app needs only a reader role on one workspace. |
| Administration | Creating devices remotely | The admin API answers only on loopback, only with the admin token (32+ characters, constant-time compare). |
| Network | Eavesdropping | Loopback by default. Any other address requires TLS. Upstream TLS is always verified. |
| Gateway files | Tampering by other local users | `data/` must not be group- or world-writable. State and audit files are owner-only. One gateway per data folder (`gateway.lock`). |
| SIEM data | A headset changing SIEM records | The gateway never writes to a SIEM. Statuses are local and audited. |
| Stored data | Kept forever | Closed cases, reports and old statuses are deleted after `SIEMXR_RETENTION_DAYS` (90). |
| Alert status | Set by accident with a throw | Speed thresholds, the change is shown in the header, Undo keeps the last 20 changes, all audited. |

A test (`test/phase1.test.mjs`) sets a marker value for every secret and checks that none appears in API responses, the event stream, the audit log, the state file, the gateway log or a built installer.

## Identity and roles

Without single sign-on, you vouch for each person when you create the pairing code:

```bash
npm run pair -- --name quest3 --analyst ana
```

The device then acts as that analyst until it is revoked or the session ends. This is an assertion, not authentication: a headset handed to someone else still acts as the first analyst.

| Role | Can |
|---|---|
| `analyst` (default) | Read all alerts, set statuses, run hunts, open cases, work in own and shared cases |
| `lead` (`--lead`) | Everything above on every case, and save the shared default layout |

Host access is separate from the role. Each grant is explicit: `--rdp` for the remote desktop, `--shell` for the hunt shell.

### Single sign-on

Set `SIEMXR_OIDC_ISSUER`, `SIEMXR_OIDC_CLIENT_ID` and `SIEMXR_OIDC_REDIRECT`, and the pairing screen offers sign-in with your organisation (Entra ID, Okta, Keycloak, Authentik and others).

- The gateway uses the authorization code flow with PKCE and verifies the ID token itself (RS256, PS256 or ES256).
- The analyst name comes from `SIEMXR_OIDC_USER_CLAIM` (default `preferred_username`), then from the email address only when the provider marks it verified, then from the subject.
- Each analyst name stays with the first account that signed in with it; another account that later shows the same name is refused. Use a claim that only administrators can change. Names typed at pairing are not bound this way.
- `SIEMXR_OIDC_ALLOWED_GROUP` limits who may sign in. `SIEMXR_OIDC_LEAD_GROUP` grants the lead role.
- A browser signed in this way never gets host access.
- `SIEMXR_CODE_PAIRING=false` turns pairing codes off.

## What a headset can do

- Read alerts, the graph and source health.
- Set a local status and undo it.
- Work in the cases its analyst may use.
- Move panels and cards in its own view. The layout is kept in that browser and removed at sign-out.
- End its own session.

It cannot isolate hosts, block addresses, write its own queries, or see other devices.

## Audit log

`data/audit.jsonl` has one JSON object per line for every security event: pairing, sign-in, revocation, status changes, case changes, hunts, AI questions, layout changes, remote desktop and shell sessions, and retention deletes. Each entry names the device and the analyst.

Session tokens and codes are never logged. The audit log is not pruned. Rotate it with your usual tools, such as logrotate.

## Hunting

- Hunts are fixed templates. The headset sends a hunt id and an indicator, never a query. The gateway validates and escapes the indicator for each SIEM.
- Hunt files are code you own. The loader refuses Splunk commands that write, send or execute, and query scripts. Keep `data/hunts/` owner-only: whoever can write there decides what the gateway searches.
- Hunts are read-only, limited to 30 a minute per session, and audited.
- User names stay masked in results, including inside command lines and paths.
- Reputation lookups (AbuseIPDB, VirusTotal) are off by default and only exist in the `lab` profile. Internal addresses are never sent.

## Hunt shell

The hunt shell is remote code execution by design.

- It is off unless `SIEMXR_SHELL=1`.
- It needs its own grant (`--shell`) and runs as the gateway user.
- That user can read `.env` and `data/`. Run the gateway as a dedicated account if shell users must not see SIEM credentials.
- Opening and closing are audited. Typed input is not.

Grant it only to headsets you would trust with an SSH key.

## Remote desktop

Only devices paired with `--rdp` can open the xrdp login screen. The connection goes to loopback only, and the peer is checked against the local xrdp certificate. Use a desktop account without production or response privileges. See [REMOTE_DESKTOP.md](REMOTE_DESKTOP.md).

## AI assistant

Only in the `lab` profile, and off until you add a provider key. Answers are advice only: the model has no tools and takes no actions. By default only the question leaves the gateway. Alert data is sent only if you set `SIEMXR_AI_ALERT_CONTEXT=case` and the analyst also chooses to share it. See [AI.md](AI.md).

## Splunk

- Use a dedicated user whose role has only the `search` capability and only the indexes it needs. `scripts/splunk-user.mjs` creates one and refuses a role with more.
- A token is preferred. A user name and password work where Splunk cannot create tokens.
- Splunk's default certificate authority ships with every Splunk install, so it proves little. The gateway warns about it. `scripts/splunk-cert.sh` creates your own CA and server certificate.

## Mixed reality and privacy

The headset composes passthrough itself. The page never receives camera images. Surface positions used to place the wall stay in the headset.

People near you see you working but not the windows. Casting and recording do show the windows.

## Installer

- `npm run package` builds from the last Git commit and never includes `.env`, `data/`, certificates, keys or `node_modules`. It refuses to build if it finds a private address or a home folder path.
- The checksum in the installer only detects damage. To prove who built it, sign it with `SIEMXR_SIGNING_KEY` and verify it as shown in [INSTALL.md](INSTALL.md#verify-a-signed-installer).
- `install.sh` creates `.env` and `data/` owner-only and never prints the admin token.

## Enterprise profile

`SIEMXR_ENTERPRISE=true` refuses to start with lab settings: synthetic data, masking off, Splunk's default certificate, no single sign-on, or pairing codes on.

## Known gaps

| Gap | Effect |
|---|---|
| Masking covers the alert's own users only | A name that appears only in free text, or in a file path, is not masked. |
| Single sign-on is tested against a mock provider only | Try it with your provider before using real data. |
| Every analyst sees every alert | There are no per-role source filters yet. |
| The EDR lab connector uses an admin token | That token can also change the EDR manager. |
| No independent review of this release | Have it reviewed before using production data. |

## Operating rules

- Use synthetic data until you have reviewed the setup. Do not point a lab machine at a production SIEM.
- Never commit `.env`, tokens, keys or certificates. `.gitignore` covers them.
- Revoke a device (`npm run revoke -- <id>`) as soon as a headset is lost, lent or reset.
- Turn off casting and recording while sensitive alerts are visible.

## Reporting a vulnerability

Please report security issues privately to the maintainer instead of opening a public issue.
