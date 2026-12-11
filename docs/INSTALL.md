# Install

SIEM XR has two parts:

| Part | Runs on | How you install it |
|---|---|---|
| Gateway | Your computer (Linux; macOS should work but is untested) | The installer from the release page, or a clone of this repository |
| App | Quest 3 browser | **Install app** in the browser menu, after the first connection |

The Quest app is a web app (PWA), not an APK. It gets its own icon in the app library, but it loads everything from the gateway each time. No alert data is stored on the headset.

## Requirements

- Node.js 22.9 or later
- `tar`, `base64` and `curl`
- `adb` to connect the Quest (on Ubuntu: `sudo apt install adb`)

There are no npm packages to install. three.js is included in the repository.

## 1. Install the gateway

**From a release.** Download `siem-xr-<version>-installer.sh` from the release page and run it:

```bash
bash siem-xr-<version>-installer.sh
```

It checks its own checksum, extracts into `~/siem-xr` and runs the setup. Use `--dir <folder>` to install somewhere else, or `--no-setup` to only extract.

**From source.**

```bash
git clone <repository-url> siem-xr
cd siem-xr
./install.sh
```

Either way, the setup checks Node.js, creates `.env` with a new admin token, creates `data/`, and runs the tests. `.env` and `data/` are owner-only. The admin token is never printed.

To update, run a newer installer on the same folder, or `git pull`. Your `.env` and `data/` are kept.

## 2. Prepare the Quest 3 (once)

1. Create or join a developer organisation on the Meta developer site.
2. In the Meta Horizon phone app, open the headset settings and turn on **Developer Mode**. Restart the headset.
3. Optional: run **Settings > Physical space > Space setup** on the headset. You need it to place the wall on a real wall or table.

## 3. Connect the headset and install the app

Connect the headset with a USB cable. Put it on and accept **Allow USB debugging** (tick "always allow"). Then, on the computer:

```bash
cd ~/siem-xr
./install.sh quest
```

This checks the headset, starts the gateway, forwards the headset's `localhost:8780` to the gateway, and prints a pairing code.

On the Quest:

1. Open the **Browser** and go to `http://localhost:8780`.
2. Enter the pairing code.
3. In the browser menu, choose **Install app**.
4. Press **Enter mixed reality**.

Next time, connect the cable, run `./install.sh quest`, and open **SIEM XR** from the app library.

To work without the cable, run `./install.sh wifi` once while the cable is connected. After the headset sleeps, run `./install.sh reconnect`.

You can also generate pairing codes from the desktop control page instead of the terminal ([DESKTOP_CONTROL.md](DESKTOP_CONTROL.md)).

## Commands

| Command | What it does |
|---|---|
| `./install.sh` | Setup. Safe to run again; keeps `.env`. |
| `./install.sh quest [name]` | Connect the headset, start the gateway, forward the port, print a pairing code |
| `./install.sh qr` | Show a pairing QR code |
| `./install.sh start` / `stop` | Start or stop the gateway in the background (log in `data/gateway.log`) |
| `./install.sh status` | Gateway, sources, paired devices, connected headsets |
| `./install.sh wifi [ip]` / `reconnect [ip]` | Use the headset over Wi-Fi adb instead of the cable |
| `./install.sh doctor` | Check the installation and print a fix for each problem |
| `./install.sh service` | Start the gateway with the computer (systemd user service) |
| `npm run control` | Open the desktop control page |
| `npm run devices` | List paired headsets |
| `npm run revoke -- <id>` | Revoke a headset |
| `npm run pair -- --name <device> --analyst <person>` | Create a pairing code. Add `--lead`, `--rdp` or `--shell` only when needed. |
| `npm run secrets -- list` | Show where each secret comes from ([SECRETS.md](SECRETS.md)) |
| `npm run package` | Build an installer into `dist/` from the last Git commit |

## Start with the computer

```bash
./install.sh service
```

This creates `~/.config/systemd/user/siem-xr.service`, enables it and starts it. The gateway then starts when you log in and restarts if it stops. The unit holds no secrets.

- To start at boot before anyone logs in, run `loginctl enable-linger $USER` once.
- Logs: `journalctl --user -u siem-xr`
- Remove it: `./install.sh service --remove`

On macOS or without systemd, use `./install.sh start`.

## Profiles

The default profile is `SIEMXR_PROFILE=v1`. The gateway talks only to your SIEMs. The AI assistant, reputation lookups and voice control are off and hidden.

`SIEMXR_PROFILE=lab` turns those features back on for testing.

A headset that sends nothing for `SIEMXR_IDLE_MINUTES` (30) is signed out.

## Connect a SIEM

Without a SIEM, the gateway shows a synthetic incident. To connect Splunk, Elasticsearch, Wazuh or Microsoft Sentinel:

1. Fill in the matching section of `.env` ([CONNECTORS.md](CONNECTORS.md)).
2. Move passwords and keys into the encrypted store: `npm run secrets -- migrate --all` ([SECRETS.md](SECRETS.md)).
3. Check with `npm run check` and `./install.sh doctor`.
4. Restart: `./install.sh stop` then `./install.sh start`.

Once a real source is set, synthetic alerts are refused. Three labelled examples remain, visible only in training mode.

## Verify a signed installer

The checksum inside the installer only detects a damaged download. Anyone who can change the installer can change the checksum too.

If the release includes a `.sig` file, get the signer's SSH public key through a separate channel and run:

```bash
echo "release $(cat signer.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I release -n siem-xr-installer \
  -s siem-xr-<version>-installer.sh.sig < siem-xr-<version>-installer.sh
```

Run the installer only if this prints `Good "siem-xr-installer" signature`.

## Uninstall

1. On the Quest, remove SIEM XR from the app library.
2. On the computer, revoke the headset (`npm run revoke -- <id>`), run `./install.sh stop`, and delete the folder. Copy `data/audit.jsonl` first if you need the audit log.
3. Run `adb reverse --remove-all` to drop the port forwarding.

## Troubleshooting

| Problem | Fix |
|---|---|
| `no headset found` | Turn on developer mode, connect the cable, accept USB debugging in the headset. |
| `not authorised` | Put the headset on and accept the USB debugging prompt. |
| The Quest says "gateway not reachable" | The cable or adb disconnected, or the headset slept. Run `./install.sh quest` again. |
| No **Install app** option | Open exactly `http://localhost:8780`. The app installs only from localhost or HTTPS. |
| Blank room, no 3D | Reload the page, then check `./install.sh status`. |
| `the gateway did not start` | Read `data/gateway.log`. Usually `.env` has an error or port 8780 is in use. `./install.sh doctor` names the problem. |
| AI assistant or voice missing | The `v1` profile hides them. Set `SIEMXR_PROFILE=lab` and restart. |
| Signed out after a break | The idle timeout ended the session. Pair again. |

For Wi-Fi over HTTPS without adb, see [QUEST_SETUP.md](QUEST_SETUP.md).
