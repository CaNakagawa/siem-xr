# Connectors

Each connector reads alerts with a read-only account, over HTTPS with certificate checks. Plain HTTP is allowed only to loopback, and credentials in URLs are refused.

After you fill in `.env`, run `npm run check` to see what the gateway gets.

## Real data only

As soon as `SPLUNK_URL`, `ELASTIC_URL`, `WAZUH_URL`, a Sentinel workspace or `EDR_LAB_URL` is set, the gateway runs in real-data mode (`SIEMXR_REAL_DATA_ONLY`). It then:

- refuses `SIEMXR_FIXTURES=true` and `SIEMXR_HUNT_FIXTURES=true`;
- reads Splunk Triggered Alerts by default;
- reads Elastic Security detection alerts by default;
- keeps the Splunk hunts off until you set `SIEMXR_HUNT_SPLUNK_*` ([HUNTING.md](HUNTING.md));
- shows at most three labelled example cards, and only in training mode. Set `SIEMXR_EXAMPLE_ALERTS=0` to hide them completely.

Set `SIEMXR_REAL_DATA_ONLY=false` only for a lab demo.

## Splunk

By default the connector reads Splunk's Triggered Alerts through the REST API (GET only). To use your own SPL instead, set `SPLUNK_ALERT_SOURCE=search` and `SPLUNK_SEARCH`.

### 1. Read-only role and user

1. **Settings > Roles > New Role**, for example `siemxr_read`:
   - do not inherit other roles;
   - capability: `search` only;
   - indexes: only the ones you want to show.
2. **Settings > Users > New User** with only that role.
3. **Settings > Tokens:** create a token for that user, with an expiry. Put it in `SPLUNK_TOKEN`.

`scripts/splunk-user.mjs` can create the role and user for you. It refuses a role with more than `search`.

If Splunk cannot create tokens, set `SPLUNK_USERNAME` and `SPLUNK_PASSWORD` instead.

For Triggered Alerts, the user must be able to read the saved searches that fired. For each alert, open **Settings > Searches, Reports, and Alerts > Permissions**, share it with the app, and give the role read access. If Splunk shows fired alerts but `npm run check` shows zero, check these permissions first.

### 2. Certificate

Keep verification on and trust Splunk's CA:

```ini
SPLUNK_URL=https://127.0.0.1:8089
SPLUNK_CA_FILE=certs/splunk-ca.pem
SPLUNK_TLS_SERVERNAME=SplunkServerDefaultCert
```

Splunk's default CA ships with every install, so it only suits a lab on loopback. The gateway warns about it. For anything else, create your own:

```bash
scripts/splunk-cert.sh splunk.example.test 192.0.2.10
```

It creates `certs/siemxr-ca.pem` and a server certificate, and prints the changes for Splunk and `.env`. With a certificate issued to the real host name, leave out `SPLUNK_TLS_SERVERNAME`.

### 3. How alerts are read

**Triggered Alerts (default).** The connector lists fired alerts, newest first, within `SIEMXR_LOOKBACK_MINUTES`. For each one, it reads up to 25 result rows of the search job and turns their fields into entities (up to 40 per alert).

- Only fields the saved search returns become entities. End your alert searches with fields such as `host`, `User`, `Image`, `ParentImage`, `SourceIp`, `DestinationIp`, `QueryName` or `Hashes`, for example `| table _time host User Image ParentImage`.
- If Splunk has already expired the job, the alert has no entities. Keep job retention at least as long as the lookback window.
- `_raw` is never copied. `CommandLine` is copied only as evidence, when `SIEMXR_ALERT_EVIDENCE` is on (see [Evidence on alerts](#evidence-on-alerts)).

**Custom search.** Set `SPLUNK_SEARCH` to a search that returns one row per alert, for example:

| Your alerts are in | `SPLUNK_SEARCH` |
|---|---|
| A summary index | `search index=alerts \| head 500` |
| One scheduled search | `\| loadjob savedsearch="nobody:search:My alert search"` |

### 4. Field mapping

The first field found wins.

| Alert field | Splunk fields |
|---|---|
| reference | `fired_alert_id`, `alert_id`, `id`, `event_id`, `_cd`, else a digest |
| title | `title`, `savedsearch_name`, `alert_name`, `signature`, `search_name`, `rule_name`, `description` |
| severity | `severity`, `urgency`, `priority` |
| risk score | `risk_score`, `risk_score_norm` |
| time | `_time`, `time`, `trigger_time` |
| techniques | `mitre_technique`, `annotations.mitre_attack`, `mitre_attack_id` |
| user | `user`, `user_name`, `src_user`, `User`, `TargetUserName`, `SubjectUserName`, `Account_Name` |
| host | `host_name`, `dest_host`, `dest`, `Computer`, `ComputerName`, `host` |
| process | `Image`, `ParentImage`, `process`, `process_name`, `process_path`, `parent_process`, `NewProcessName` |
| file | `file_path`, `file_name`, `TargetFilename` |
| hash | `file_hash`, `process_hash`, `sha256`, and the SHA256 in Sysmon `Hashes` |
| addresses | `src_ip`, `dest_ip`, `remote_ip`, `SourceIp`, `DestinationIp`, `IpAddress`, `src` |
| domain | `dest_domain`, `query`, `url_domain`, `QueryName` |

If your fields differ, rename them in SPL (`| rename signature AS title`) or extend `FIELDS` in `packages/connectors/splunk.mjs`.

## Elasticsearch

The connector calls `POST /<index>/_search` with an API key. It asks only for the fields it maps and filters to the lookback window.

### 1. API key

In Kibana **Dev Tools**:

```json
POST /_security/api_key
{
  "name": "siemxr-reader",
  "expiration": "90d",
  "role_descriptors": {
    "siemxr_read": {
      "indices": [
        { "names": [".alerts-security.alerts-*", ".internal.alerts-security.alerts-*"], "privileges": ["read"] }
      ]
    }
  }
}
```

Put the `encoded` value in `ELASTIC_API_KEY`.

### 2. Certificate

Elasticsearch 8 creates `config/certs/http_ca.crt` at install. Copy it and set:

```ini
ELASTIC_URL=https://127.0.0.1:9200
ELASTIC_CA_FILE=certs/http_ca.crt
```

### 3. Index

| `ELASTIC_INDEX` | Contents |
|---|---|
| `.alerts-security.alerts-default` (default) | Elastic Security detection alerts |
| Your own pattern, such as `logs-alerts-*` | Any ECS documents with `@timestamp` |

### 4. Field mapping

Nested and flat keys both work.

| Alert field | Elasticsearch fields |
|---|---|
| reference | `kibana.alert.uuid`, `event.id`, else `_id` |
| title | `kibana.alert.rule.name`, `rule.name`, `event.reason`, `message` |
| severity | `kibana.alert.severity`, `event.severity` |
| risk score | `kibana.alert.risk_score`, `event.risk_score` |
| status | `kibana.alert.workflow_status` |
| time | `@timestamp`, `kibana.alert.original_time`, `event.created` |
| techniques | `threat.technique.id`, `threat.technique.subtechnique.id` |
| description | `kibana.alert.reason`, `event.reason`, `message`, `rule.description` |
| user, host, process | `user.name`, `host.name`, `process.name` or `process.executable` |
| file, hash | `file.path`, `file.hash.sha256`, `process.hash.sha256` |
| addresses, domain | `source.ip`, `destination.ip`, `destination.domain`, `dns.question.name`, `url.domain` |

## Wazuh

Wazuh 4.x keeps alerts in the Wazuh indexer (OpenSearch), in `wazuh-alerts-4.x-*`. The connector searches the indexer (port 9200) with a read-only user. It never asks for `full_log`, and only reads alerts with `rule.level >= WAZUH_MIN_LEVEL` (default 5).

### 1. Read-only user

In the Wazuh dashboard, **Indexer management > Security**:

1. Create a role `siemxr_read` with index pattern `wazuh-alerts-*` and permission `read`. No cluster permissions.
2. Create an internal user `siemxr` with a long random password.
3. Map the role to the user.

Do not use `admin`. It can change and delete indices.

### 2. Settings

Copy the indexer's `root-ca.pem` to the gateway computer:

```ini
WAZUH_URL=https://<indexer host>:9200
WAZUH_USERNAME=siemxr
WAZUH_CA_FILE=certs/wazuh-root-ca.pem
```

Store the password with `npm run secrets -- set WAZUH_PASSWORD`. If the certificate names the node (for example `wazuh.indexer`) instead of the address, set `WAZUH_TLS_SERVERNAME` to that name.

### 3. Field mapping

| Alert field | Wazuh fields |
|---|---|
| title | `rule.description` |
| severity | `rule.level`: 12-15 critical, 8-11 high, 5-7 medium, 0-4 low |
| status | always open |
| time | `@timestamp`, `timestamp` |
| techniques | `rule.mitre.id` |
| user | `data.dstuser`, `data.srcuser`, `data.win.eventdata.targetUserName`, `data.win.eventdata.subjectUserName` |
| host | `agent.name`, `data.win.system.computer`, `manager.name` |
| process | `data.win.eventdata.image`, `data.audit.exe`, `data.program_name` |
| file, hash | `syscheck.path`, `syscheck.sha256_after` |
| addresses, domain | `data.srcip`, `data.dstip`, `data.win.eventdata.ipAddress`, `data.win.eventdata.queryName` |

## Microsoft Sentinel

The gateway reads the `SecurityAlert` table of the Log Analytics workspace behind Sentinel, signed in as an Entra ID app. The same sign-in runs the Sentinel hunts.

### 1. App registration

1. In the Entra admin center, **App registrations > New registration** (single tenant, no redirect URI). Note the tenant id and the client id.
2. **Certificates & secrets > New client secret.** Store it with `npm run secrets -- set SENTINEL_CLIENT_SECRET`.
3. On the Log Analytics workspace, **Access control (IAM) > Add role assignment**: give the app **Microsoft Sentinel Reader** or **Log Analytics Reader**, on that workspace only.
4. Note the **Workspace ID** (a GUID on the Overview page).

### 2. Settings

```ini
SENTINEL_TENANT_ID=<tenant id>
SENTINEL_CLIENT_ID=<client id>
SENTINEL_WORKSPACE_ID=<workspace id>
SENTINEL_MIN_SEVERITY=Low
```

For other Azure clouds, set `SENTINEL_LOGIN_URL` and `SENTINEL_API_URL`.

### 3. Field mapping

| Alert field | Sentinel column |
|---|---|
| title | `DisplayName`, else `AlertName` |
| severity | `AlertSeverity`: High is high, Medium is medium, Low and Informational are low |
| status | `Status`: New is open, InProgress is acknowledged, Resolved and Dismissed are closed |
| rule | `ProductName` and `AlertName` |
| techniques | `Techniques` |
| entities | `Entities` (account, host, ip, process, file, filehash, dns, url) and `CompromisedEntity` |

The query keeps the latest state of each alert. `ExtendedProperties` and raw events stay in the workspace. Sentinel incidents are not read yet.

## EDR lab manager

```ini
EDR_LAB_URL=http://127.0.0.1:8787
```

Store `EDR_LAB_TOKEN` with `npm run secrets`. The connector only sends `GET /api/v1/admin/overview`. The manager has a single admin token that can also change it, so keep the gateway on the same host.

## Synthetic data for a lab

With `SIEMXR_REAL_DATA_ONLY=false`, `npm run fixtures -- --apply` writes a synthetic incident of 12 alerts into Splunk (`index=siemxr`) and Elasticsearch (`siemxr-alerts`). This is the only command that writes to a SIEM.

- Splunk: set `SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN`, or `SPLUNK_LOADER_TOKEN` for a separate user that can write to `siemxr`.
- Elasticsearch: set `ELASTIC_LOADER_API_KEY` to a key that can write only to `siemxr-alerts`.

Never give these write rights to the reader accounts.

## Check the result

`npm run check` prints, for each source, the number of alerts, the newest alert's severity, title, entities and techniques, and a warning when alerts have no entities.

## Evidence on alerts

With `SIEMXR_ALERT_EVIDENCE` on (the default; off in the enterprise profile), the Splunk, Elastic and Wazuh connectors add up to six values that explain why a rule fired: command line, parent, target file, registry key, destination port and URL. `EVIDENCE_FIELDS` in `packages/schema/index.mjs` lists the field names for each SIEM. Values are cut at 400 characters, and user names in them are masked like titles. Sentinel adds none: its evidence stays in the workspace. With the setting off, no command line or path is copied into an alert.
