# Hunt files

Every hunt the headset can run on Splunk, Wazuh, Elasticsearch or Microsoft Sentinel is a file on the gateway. The built-in hunts ship in `hunts/`, a content repository can add its own (`SIEMXR_CONTENT_HUNTS_PATH`, see [PLAYBOOKS.md](PLAYBOOKS.md#content-repository)), and your own go in `data/hunts/` (or `SIEMXR_HUNTS_DIR`). All use the same layout:

```
hunts/                      built-in, shipped with the code
data/content/hunts/         the active commit of the content repository, if set
data/hunts/                 yours (SIEMXR_HUNTS_DIR)
  splunk/<id>.spl           SPL with a "# key: value" header
  wazuh/<id>.json           OpenSearch query DSL plus metadata
  elastic/<id>.json         Elasticsearch query DSL plus metadata
  sentinel/<id>.kql         KQL with a "// key: value" header
```

- **One id, one button.** `splunk/brute-force.spl` and `wazuh/brute-force.json` are a single "Brute force" button. It runs on every configured platform that has a file for it, and the rows are merged under the union of the columns, with a **Platform** column.
- **Yours win.** A file from the content repository replaces the built-in file with the same id and platform, and a file in `data/hunts/` replaces both. Its title and tactics are shown.
- **Live.** The gateway watches the built-in folder and yours. When you save a file, it is validated and loaded, and headsets refresh without a restart. The repository copy changes only when the owner activates a commit.
- **Only configured platforms count.** A hunt whose files are all for platforms the gateway has no credentials for is left out of the catalogue, so the headset never lists it.
- **Invalid files are skipped,** never half-loaded. The reason goes to the gateway log and to `GET /api/hunt` (`huntFiles.problems`).
- **Playbooks** that guide an investigation through these hunts are separate files (`playbooks/<id>.yaml`, usually with the same id as the hunt). See [PLAYBOOKS.md](PLAYBOOKS.md).
- **Gateway hunts stay in code:** `alerts` (alerts that hold the indicator), `process.tree` (it links records by process id), and the AbuseIPDB and VirusTotal lookups. Files cannot use those ids.

## Classifier: MITRE ATT&CK tactics

Hunts without an indicator are the **standard searches**. Each one names at least one ATT&CK Enterprise tactic, and the headset lists them in matrix order (Reconnaissance to Impact), ten per page, with the tactic code (for example TA0002 Execution) under each label. Hunts with an indicator are offered as hunt options for that indicator type (IP, host, user, process, hash, domain, file).

Tactic ids: `reconnaissance`, `resource-development`, `initial-access`, `execution`, `persistence`, `privilege-escalation`, `defense-evasion`, `credential-access`, `discovery`, `lateral-movement`, `collection`, `command-and-control`, `exfiltration`, `impact`. Techniques are optional (`T1110`, `T1059.001`).

## Metadata

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | Lower case, digits, `.` `_` `-`. The file name must be `<id>.spl`, `<id>.json` or `<id>.kql`. |
| `title` | yes | Button label, up to 80 characters. |
| `tactics` | for standard searches | ATT&CK tactic ids, comma-separated in SPL and KQL headers. |
| `techniques` | no | ATT&CK technique ids. |
| `indicator` | for hunt options | `ip`, `host`, `user`, `process`, `hash`, `domain` or `file`. Same in every platform file of the id. |
| `scope` | no | `internal` or `external`, for `ip` and `domain` hunts. |
| `hours` | no | A shorter window for this hunt, in whole hours (1 to 720), such as `1` for "the last hour". It never widens the gateway's `SIEMXR_HUNT_HOURS`. |
| `columns` | yes | 1 to 12 result columns. |
| `index` | no (JSON) | Index pattern instead of `SIEMXR_HUNT_WAZUH_INDEX` / `SIEMXR_HUNT_ELASTIC_INDEX`. |

**Columns** say which result field goes in which column, and which columns hold indicators (`ip`, `host`, `user`, `process`, `hash`, `domain`, `file`). Typed cells can be tapped to pivot, and `user` columns are masked when `SIEMXR_MASK_USERS=true`. A field can be a list of candidates (JSON), the first one with a value wins. Process columns show the executable name of a path, hash columns take the SHA256 out of Sysmon's `Hashes`, and time fields (`_time`, `@timestamp`, `first`, `last`) become ISO times, so platforms sort together.

## Tokens

The indicator reaches the query only through tokens, and the headset never sends query text.

| Token | Splunk | Wazuh / Elastic | Sentinel (KQL) |
|---|---|---|---|
| `$ip$`, `$host$`, `$user$`, `$process$`, `$hash$`, `$domain$`, `$file$` | The value, escaped and in double quotes: `host=$host$` becomes `host="WS-01"` | The value inside a JSON string. In `wildcard`/`prefix` it is escaped (`\`, `*`, `?`), so only your pattern is a pattern | A KQL string literal with `\`, `"` and line breaks escaped: `Computer =~ $host$` |
| `$user:short$` | The name after `DOMAIN\`, quoted | Same, unquoted | Same, as a string literal |
| `$<type>:endswith$` | `"*\value"` (a path ending: `Image=$process:endswith$`) | Not available | Not available (use `endswith strcat("\\", $process$)`) |
| `$<type>:contains$` | `"*value*"` | Not available | Not available (use `has` or `contains`) |
| `$base:processes$`, `$base:logons$`, `$base:connections$` | The base search from `SIEMXR_HUNT_SPLUNK_*` (control page **Settings ▸ Hunt searches**, or `.env`), in parentheses | Not available | Not available |

A file may use only the token of its own indicator. A hunt whose base search is not set is disabled, and the reason is shown on its button.

## What the gateway adds and refuses

- **Window and size:** every search runs over `SIEMXR_HUNT_HOURS` and returns at most `SIEMXR_HUNT_LIMIT` rows (`| head` in SPL, `size` in JSON). The panel shows the first 200 rows.
- **Splunk:** a search that does not start with `|` gets `search` in front. Refused commands anywhere in the pipeline, or at the start of a subsearch: `delete`, `outputlookup`, `outputcsv`, `outputtext`, `collect`, `mcollect`, `meventcollect`, `tscollect`, `sendemail`, `sendalert`, `script`, `run`, `runshellscript`, `map`, `rest`, `dbxquery`, `dbxoutput`, `dbxlookup`, `sendsnmptrap`, `summaryindex`. Keep the Splunk account read-only as well.
- **Wazuh and Elastic:** only `POST /<index>/_search`. The file gives `query`, `aggs` and `sort`, and the gateway wraps the query with the time range and sets `size` and `_source`. Refused anywhere: `script`, `script_fields`, `runtime_mappings`, `scripted_metric`, `stored_fields`, `pit`, `search_after`.
- **Sentinel:** the gateway sends the KQL with `| take <limit>` appended and the window as the query API's `timespan`. Refused outside quoted strings: lines starting with `.` (control commands), `externaldata`, `external_table`, `cluster()`, `database()`, `workspace()`, `app()`, `resource()`, `adx()` and the `evaluate` plugins `http_request`, `python`, `r`, `sql_request`. The query API runs read-only queries anyway; keep the app registration on a reader role too.
- **Repository hunts** run with the gateway's SIEM credentials, so read their queries before you activate a commit: the control page shows the new and changed ones. They cannot set `index`; the indexes, sourcetypes and base searches stay in your settings. The refused commands above are a backstop. The real limit is a read-only SIEM account that sees only the indexes analysts need.
- **Audit:** each run records the hunt id and every file used with its SHA-256 prefix (for example `custom/splunk/brute-force.spl@3f1c`).

## Aggregations (Wazuh and Elastic)

`aggs` work like Splunk's `stats`. Each level's first bucket aggregation groups, so you get one row per bucket: its key under the aggregation's name, and `count` with its documents. Metric aggregations (`min`, `max`, `avg`, `cardinality` and so on) add their value. A bucket aggregation with `"meta": { "list": true }` adds its keys as a list, like `values()`.

```json
"aggs": {
  "target": {
    "terms": { "field": "agent.name", "size": 100 },
    "aggs": {
      "sources": { "terms": { "field": "data.srcip", "size": 10 }, "meta": { "list": true } },
      "last": { "max": { "field": "@timestamp" } }
    }
  }
}
```

The rows of this example are `{ target, count, sources, last }`. Thresholds that need a script (`bucket_selector`) are not available: sort with `"order": { "_count": "desc" }` instead.

## Examples

`data/hunts/splunk/rdp-external.spl`:

```
# id: rdp-external
# title: RDP sign-ins from outside
# tactics: initial-access, lateral-movement
# techniques: T1133, T1021.001
# columns: _time Time | src_ip:ip Source | user:user User | host:host Host
index=main sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=10
| eval src_ip=Source_Network_Address, user=mvindex(Account_Name, -1)
| where NOT cidrmatch("10.0.0.0/8", src_ip) AND NOT cidrmatch("172.16.0.0/12", src_ip) AND NOT cidrmatch("192.168.0.0/16", src_ip)
```

`data/hunts/wazuh/ssh-from-ip.json`, a hunt option for IPs:

```json
{
  "id": "ssh-from-ip",
  "title": "SSH sign-ins from this address",
  "indicator": "ip",
  "columns": [
    { "field": "@timestamp", "label": "Time" },
    { "field": "agent.name", "label": "Host", "type": "host" },
    { "field": ["data.dstuser", "data.srcuser"], "label": "User", "type": "user" },
    { "field": "rule.description", "label": "Event" }
  ],
  "query": { "bool": { "filter": [
    { "term": { "data.srcip": "$ip$" } },
    { "terms": { "rule.groups": ["sshd"] } }
  ] } }
}
```

`data/hunts/sentinel/rdp-external.kql`, the same search on Sentinel:

```
// id: rdp-external
// title: RDP sign-ins from outside
// tactics: initial-access, lateral-movement
// techniques: T1133, T1021.001
// columns: time Time | src_ip:ip Source | user:user User | host:host Host
SecurityEvent
| where EventID == 4624 and LogonType == 10 and not(ipv4_is_private(IpAddress))
| project time=TimeGenerated, src_ip=IpAddress, user=TargetUserName, host=Computer
```

Name the time column `time` (or `first`/`last`) so it becomes an ISO time and sorts with the other platforms.

The built-in files in `hunts/` show the field names for Sysmon, the Windows Security log (classic and Splunk Add-on), CIM, Wazuh decoders and ECS.
