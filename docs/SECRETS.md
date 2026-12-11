# Secrets

The gateway holds every credential: SIEM accounts, the admin token, and any API keys. Headsets never see them. This page shows how to keep them out of `.env`.

## What counts as a secret

`SIEMXR_ADMIN_TOKEN`, `SPLUNK_TOKEN`, `SPLUNK_PASSWORD`, `ELASTIC_API_KEY`, `WAZUH_PASSWORD`, `SENTINEL_CLIENT_SECRET`, `EDR_LAB_TOKEN`, `SIEMXR_OIDC_CLIENT_SECRET`, `SIEMXR_ABUSEIPDB_KEY`, `SIEMXR_VIRUSTOTAL_KEY`, `SIEMXR_CONTENT_TOKEN`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `SIEMXR_AI_CUSTOM_KEY`, and the lab loader keys `SPLUNK_HEC_TOKEN`, `SPLUNK_LOADER_TOKEN` and `ELASTIC_LOADER_API_KEY`.

They are marked `[secret]` in `.env.example`. Everything else (URLs, user names, CA paths, index names) stays in `.env`.

## Where the gateway looks

For each secret, the first place that has it wins:

1. **systemd credential:** `$CREDENTIALS_DIRECTORY/<NAME>`, when the gateway runs as a unit with `LoadCredentialEncrypted=`.
2. **Local store:** `~/.config/siem-xr/credentials/<NAME>.cred`, encrypted with `systemd-creds`. Change the folder with `SIEMXR_CREDENTIALS_DIR`.
3. **A file:** `<NAME>_FILE=/path`. The file must be readable by its owner only (mode 600).
4. **`.env` or the environment:** still accepted, with a warning at start.

The gateway logs names and sources, never values.

## The local store

`systemd-creds` (systemd 256 or later) encrypts each value with a key that belongs to your user. If the machine has a TPM2, the key is sealed to it, so a copied file will not decrypt elsewhere. No root access is needed.

Run these as the user that runs the gateway:

| Command | What it does |
|---|---|
| `npm run secrets -- list` | Shows where each secret comes from, never its value |
| `npm run secrets -- set SPLUNK_PASSWORD` | Reads the value without echo, stores it, and checks it |
| `npm run secrets -- migrate --all` | Moves secrets from `.env` into the store |
| `npm run secrets -- remove SPLUNK_PASSWORD` | Deletes one stored secret |

`migrate` first writes a backup, `.env.bak-<time>-secrets` (mode 600), then removes the moved lines from `.env`. Delete the backup once the gateway starts cleanly.

Restart the gateway after any change.

## systemd service

`./install.sh service` creates a user unit that reads the local store directly. Nothing else is needed ([INSTALL.md](INSTALL.md#start-with-the-computer)).

If you prefer systemd to pass the secrets in, encrypt each one for the service:

```bash
mkdir -p ~/.config/siem-xr/service
systemd-creds --user encrypt --name=SPLUNK_PASSWORD - ~/.config/siem-xr/service/SPLUNK_PASSWORD.cred
```

Then load them in the unit:

```ini
[Service]
WorkingDirectory=%h/siem-xr
ExecStart=/usr/bin/node --env-file-if-exists=.env services/gateway/src/server.mjs
LoadCredentialEncrypted=SPLUNK_PASSWORD:%h/.config/siem-xr/service/SPLUNK_PASSWORD.cred
Restart=on-failure
```

## Without systemd

On macOS or in a container, use a file:

```bash
install -m 600 /dev/null ~/.config/siem-xr/splunk.pass
```

Write the value into that file, then add `SPLUNK_PASSWORD_FILE=<full path to splunk.pass>` to `.env`. This also works with Docker secrets or a Vault Agent template.

## Limits

- Anyone who can run code as the gateway user can decrypt the store. It protects against a leaked `.env` or backup, not against a compromised account.
- This is a single-host design. For a team gateway with rotation and access reviews, use a secret manager and feed it in through `<NAME>_FILE`.
