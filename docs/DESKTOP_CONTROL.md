# Desktop control page

`npm run control` opens a page on your computer to run the gateway, set up its sources and pair headsets, without editing `.env`. Linux only for now.

## Open it

```bash
npm run control
```

Then open `http://127.0.0.1:8790/` in your browser. If port 8790 is taken, another free port is used; `SIEMXR_CONTROL_PORT` sets a fixed one.

- A browser running under the same user account opens the page directly. On Linux, the page checks which account owns the browser's connection.
- From another account, use the one-time link printed in the terminal.
- Closing the page leaves the gateway running.

The page answers only on `127.0.0.1`, only to requests with its own header and Host, and only with its session cookie (`HttpOnly`, `SameSite=Strict`). Other websites in your browser cannot use it.

## What it does

The gateway state and the **Start**, **Restart** and **Stop** buttons stay at the top. Restart and Stop ask first, because headsets lose the connection.

| Tab | What it shows |
|---|---|
| Overview | Problems that need attention, most serious first, each linking to the tab that fixes it. Tiles for the gateway, SIEM sources, headset connection and security. |
| Sources | One card per SIEM. **Settings and credentials** opens a form with **Save**, **Test** and **Remove**. |
| Headset & network | **Generate pairing code** (also **Pair headset** in the top bar), the headset over USB, the gateway CA and a read-only network check |
| Settings | Listen address, port, TLS files, public origin, time window, reputation lookups. **Hunts and playbooks**: your own folders and the content repository (**Check repository** shows what would change, **Activate** applies it). **Hunt searches for this environment**: Splunk base searches, Elastic and Wazuh hunt indexes. A folder must be an absolute path to a folder of your account that other accounts cannot change. |

The page refreshes every 10 seconds without touching a form you are filling in.

## Pair a headset

**Generate pairing code** shows a one-time 8-digit code. Type it on the headset's pairing screen within 10 minutes. The code is for an analyst without remote desktop or shell access; use `npm run pair` with `--rdp`, `--shell` or `--lead` for more. The code is shown only on the page and never logged.

## From a terminal

```bash
npm run control -- status          # add --json for scripts
npm run control -- start           # or stop, restart
npm run control -- sources         # each source's state, count and newest alert
npm run control -- test wazuh      # test one source with the saved settings
npm run control -- quest           # headset status (read-only)
npm run control -- network         # network check (read-only)
```

## Source states

| State | Meaning |
|---|---|
| Receiving | The query worked and the newest alert is within the time window. |
| No recent data | The query worked but found no alert in the window. Check that the SIEM collects data and that the search or index is right. |
| Error | The test or the last poll failed. The hint says why: network, certificate, credentials, permission, time-out, settings or query. |
| Connected | The query worked, but the gateway is older than the page. Restart it. |
| Not checked | Saved, but the gateway has not polled since. Restart it. |

**Test** runs the source's real connector once, in a separate process, with the values in the form. It reports the state, the count and the newest alert time, never alert content.

## Where things are kept

- **Credentials** go to the encrypted credential store ([SECRETS.md](SECRETS.md)). Fields are write-only: a value is sent once, checked, and the field is cleared. No request ever returns a value.
- **Settings** go to `~/.config/siem-xr/settings.env` (owner-only; `SIEMXR_SETTINGS_FILE` to move it). It overrides `.env` and never holds a secret.
- Changes apply at the next gateway start. The page tells you when a restart is needed.

## Reputation lookups

Off by default. When turned on, each indicator you look up goes to that provider: AbuseIPDB receives public IP addresses; VirusTotal receives public IP addresses, domains and file hashes. Internal values are never sent. The page asks you to confirm before turning a provider on.

## Headset and network

These checks run only when you click their buttons.

- **Check the network** lists the computer's private addresses, what listens on the gateway port, and whether a firewall is active. In LAN mode, enter the headset's address to see a narrow firewall rule and the rule that removes it. You run them yourself. The page never runs root commands, never disables a firewall and never touches the router.
- **Look for the headset** lists the devices adb sees and explains `unauthorized` and `offline`.
- **The gateway CA** is checked before it can be copied: it must be `gateway-ca.crt` from `scripts/gateway-cert.sh`, hold exactly one CA certificate with name constraints, and contain no private key.
- **Copy the CA to the headset** asks first, copies only that file, and compares its checksum on the headset. You install it on the headset yourself.
- **Forward port** runs `adb reverse` in loopback mode.

## Limits

- Linux with `systemd-creds` (systemd 256 or later).
- Run the page as the same user that runs the gateway.
- The headset and network sections have been tested with a simulated adb, not yet with every headset model.
