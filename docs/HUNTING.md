# Hunting

From the room you can pivot on an alert's indicators and run standard SOC searches. **Hunt mode** turns the room into an investigation space where the graph grows with each result.

Every search is a read-only template on the gateway, called a hunt file. Built-in files are in `hunts/`; yours go in `data/hunts/` ([HUNT_FILES.md](HUNT_FILES.md)). The headset sends only a hunt name and an indicator, never a query.

![Hunt mode: console, investigation graph and results](img/visual/after-13-huntmode-graph.png)

## In the room

1. Select an alert. The hunt panel under the wall lists its indicators (user, host, process, IP, hash, domain, file).
2. Tap an indicator to see its hunt options. You can also tap a node in the graph to open its options beside it.
3. Tap an option. The gateway runs it and the panel shows the rows, as a table or as a tree for process trees.
4. Tap a row to pivot to one of its indicators, or to open the alert it refers to. **Back** walks back through your steps.

With nothing selected, the panel offers the standard searches and **Open Hunt mode**.

![Indicators of the selected alert](img/visual/after-13-indicators.png) ![Process activity on a host](img/visual/after-13-hunt-results.png)

## The graph

![Indicator icons in the graph](img/visual/after-14-graph-icons.png) ![Hunt options beside an indicator](img/visual/after-14-node-menu.png)

- **Icons** show the indicator type: person, envelope, workstation, server, terminal, file, hash, network, globe. The key above the graph lists them.
- **Sort** offers eight layouts: Hubs, Star, Constellation (3D), Tree, Linear, Circle, Type and Severity. Changing layout releases nodes you dragged.
- **+ Add indicator** lets you type a value and add it to the graph. The gateway validates it first.
- **Remove from graph**, in a node's menu, hides that indicator.
- **Direction:** each link has an arrowhead and sparks that travel from source to target. A user starts a process on a host; a process connects to an address; an address resolves a domain.

Added and removed indicators, and the layout, are saved on the headset until **Reset**.

## Around the alert, agents hidden, indicator details

- **The window follows the alert.** A hunt started from an alert or from a graph node of the room searches around the alert's time, not "now": processes and connections `SIEMXR_HUNT_AROUND_MINUTES` (default 30) either side; sign-ins, sessions and the device profile the 24 h before; "on which other hosts" the whole `SIEMXR_HUNT_HOURS`. Hunt mode lookups typed by hand keep the last `SIEMXR_HUNT_HOURS`. The results panel says which window was searched.
- **Monitoring agents are hidden.** A process row is dropped when both the process and its parent match `SIEMXR_HUNT_IGNORE_PROCESSES` (default: Splunk forwarder, Wazuh/OSSEC, Elastic Agent, Beats, osquery, MonAgent). The rule runs inside the query on Splunk, Elasticsearch/Wazuh and Sentinel, so agent rows do not use up the row limit, and again on the rows. A shell started by an agent, or a file named like an agent but started by anything else, still shows. The panel says how many rows were hidden; `none` turns it off. Process trees are never filtered.
- **The graph grows by at most 12 indicators per hunt**, nearest the alert's time first; the rest stay in the results table, and tapping a row adds its indicators.
- **Indicator details.** The node menu opens with *Indicator details*: a panel beside the node with what the SIEMs know (triage of that one indicator, with earlier verdicts on the host or user), the alerts that name it, what it is linked to in the graph, and the next hunts in investigation order with the question each answers. Hunts run from the menu show their results beside the node too.

## Hunt mode

Open it from the menu, the hunt panel, the toolbar or **H** on the desktop. Leave with **Exit Hunt mode**, **Esc** or **H** again. With an alert selected, Hunt mode investigates that alert.

- The alert wall, header and detail panel are hidden.
- The graph is in front of you. Each result adds its indicators. **Clear graph** resets it.
- The **console** is on your left: standard searches and a lookup box with a type selector.
- The **results** are on your right.
- On the desktop page, a bar under the toolbar holds **+ Note**, **Report**, **Timeline**, **Playbook**, **Alert history**, **Close case…**, **Searches** and **Clear graph**. Each turns the view to what it opens. The headset uses the console instead.

Leaving Hunt mode puts the room back as it was.

## What you can run

| Indicator | Hunt options |
|---|---|
| Any | Alerts with this indicator |
| IP, internal | Related devices, connections, sign-ins from this address |
| IP, external | Connections, sign-ins, AbuseIPDB\*, VirusTotal\* |
| Host | Device profile, process activity, network connections, sign-ins, sessions |
| User | Sign-ins, hosts used, processes started |
| Process | Process tree, hosts running it, its network connections |
| Hash | Hosts with this hash, VirusTotal\* |
| Domain | Hosts contacting it, VirusTotal\* |

\* External lookups. They only exist in the `lab` profile, need an API key, and never receive internal values.

A hunt that no configured source can answer is shown but disabled, with the reason under its label.

**Standard searches**, grouped by MITRE ATT&CK tactic:

- **Identity:** failed sign-ins (brute force, spraying).
- **Network:** network communications in the last hour, lateral movement, outbound connections to external addresses, possible beaconing.
- **Endpoint:** Office apps starting shells, encoded PowerShell, credential dumping (LSASS), new scheduled tasks, shadow copy deletion, rare processes.

Your own hunt files add more.

## Sources

On Splunk, Elasticsearch, Wazuh and Sentinel, each hunt runs the hunt file for that platform. The query in the file is exactly what the platform receives, plus the escaped indicator, the time window and the row limit.

The gateway runs each hunt on every configured source and labels the rows by source. The results panel shows each source's status and the queries that ran.

| Source | Settings |
|---|---|
| Splunk | Base searches `SIEMXR_HUNT_SPLUNK_PROCESSES`, `SIEMXR_HUNT_SPLUNK_LOGONS`, `SIEMXR_HUNT_SPLUNK_CONNECTIONS` |
| Elasticsearch | `SIEMXR_HUNT_ELASTIC_INDEX` (default `logs-*`), ECS fields |
| Wazuh | `SIEMXR_HUNT_WAZUH_INDEX` (default `wazuh-alerts-*`) |
| Sentinel | The same app registration as the alert connector |
| EDR lab manager | `EDR_LAB_URL` |
| Synthetic telemetry | `SIEMXR_HUNT_FIXTURES`, for demos only |

### Splunk with Windows and Sysmon

A base search is a search prefix without pipes. For example:

```ini
SIEMXR_HUNT_SPLUNK_PROCESSES=index=main source=*Sysmon* EventCode=1
SIEMXR_HUNT_SPLUNK_LOGONS=index=main sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
SIEMXR_HUNT_SPLUNK_CONNECTIONS=index=main source=*Sysmon* (EventCode=3 OR EventCode=22)
```

### Wazuh coverage

`wazuh-alerts-*` holds only events that matched a rule. For full process and network history, forward Sysmon to the Wazuh agent and, if the manager archives every event, set `SIEMXR_HUNT_WAZUH_INDEX=wazuh-alerts-*,wazuh-archives-*`.

### Other settings

- `SIEMXR_HUNT_HOURS`: the time window (default 24 hours).
- `SIEMXR_HUNT_LIMIT`: rows per fetch (default 2000). The panel shows the first 200.
- Windows users are matched as written and by the name after `\`.
- A process given as a full path is hunted by its file name.

## Safety

- **Fixed templates.** The headset can only choose from the catalogue. Indicators are validated per type and escaped for each SIEM.
- **Read-only and rate-limited.** No hunt changes anything. 30 hunts a minute per session, triage included: a triage reserves its whole plan before it starts and gives back what it did not run.
- **Audited.** Each hunt is logged with the device, hunt and indicator, except user names.
- **Masking holds.** User names come back masked, also inside command lines. A masked name can still be hunted: the gateway maps it back without revealing it.
- **External lookups are opt-in.** AbuseIPDB and VirusTotal need their key and, in the default profile, the provider's name in `SIEMXR_REPUTATION` (for example `abuseipdb,virustotal`). The control page sets both under Settings ▸ Reputation lookups; restart the gateway after saving. Only public addresses, hashes and public domains are sent, and each lookup sends the indicator to that company. Private addresses and names under `.local`, `.corp`, `.internal`, `.test` and similar are refused.

## Hunt shell

A terminal on the gateway computer, opened from **Shell** in the toolbar or **Hunt shell** in the menu.

![The hunt shell with its helpers](img/visual/after-13-shell.png)

- **Off by default.** Enable it with `SIEMXR_SHELL=1`. Only devices paired with `--shell` can open it.
- **What it runs:** `bash` with `shell/siemxr.bashrc`, as the gateway user, with only PATH, HOME, USER, LANG and TERM in its environment. `SIEMXR_SHELL_COMMAND` can replace it, for example with `ssh -t analyst@jumphost`.
- **Helpers:** `ip-info`, `dns-info`, `net-now`, `listening`, `ptree`, `logins`, `failed-logins`, `hash-file`, `recent-files`. `hunt-help` lists them.
- **Limits:** one shell per gateway. It closes after 30 seconds without the panel, 20 idle minutes, sign-out, revocation or gateway stop. Opening and closing are audited; typed input is not.

The shell has full access to the computer as the gateway user. Treat the `--shell` grant like an SSH key.

## Investigation

Start one from an alert with **Investigate ▶**, or select an alert and press **H**.

- The room switches to Hunt mode with the graph in the middle, the investigation panel on the left, results on the right, and the case timeline below.
- A case is opened for the alert.
- Up to four opening hunts run automatically: process activity on the host, the process tree, the user's sign-ins, and the address's connections.
- The investigation panel lists other alerts that share an indicator (**IOC**) or an ATT&CK technique (**IOA**). Tap one to add it to the investigation, investigate it on its own, or show it on the wall.
- When another open alert holds an indicator in the graph, a dashed line leads to a marker. Tap it to bring that alert in.
- **◀ Exit Hunt mode** returns to the room.

## Cases, timeline and report

A **case** keeps an investigation across sessions. Use the case row in the Hunt mode console:

| Button | What it does |
|---|---|
| New case | Opens a case, titled with the text in the lookup box or named after the alert. The graph on screen becomes its starting graph. |
| Cases… | Lists saved cases, newest first, to reopen one. |
| + Note | Adds the text in the lookup box as a note. Start it with `Conclusion:` to put it in the report summary. |
| Timeline | Shows or hides the timeline. |
| Report | Saves the case as Markdown in `data/reports/`. |
| Close case… | Asks how: close the case and its open alerts with one verdict and reason, close only the case, or put it away. The case stays saved. |

While a case is open, the gateway stores each hunt result in it (up to 60 hunts, 80 rows each).

The timeline has four lanes: alerts, events from hunt rows, the hunts themselves, and notes. Tap a marker to read it and highlight its indicators.

Other headsets with the same case open reload it when it changes.
