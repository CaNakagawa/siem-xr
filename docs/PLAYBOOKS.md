# Playbooks and the investigation journal

A playbook is a step-by-step guide for one kind of investigation: collect evidence, check sign-ins, decide, contain, conclude. SIEM XR shows the current step in the headset and runs its hunts. The case records every step and the path you took.

## The investigation journal

The journal works with or without a playbook. While a case is open, the gateway records each action as it happens:

- the case opened, renamed, closed or shared;
- alerts and indicators added;
- triage of the case's alerts;
- each hunt that ran;
- each playbook step;
- notes.

The report gets an **Investigation steps** section with everything numbered in order, plus a section for each playbook run. The gateway writes the journal itself, so a headset cannot forge it.

## Where playbooks live

```
playbooks/                   examples shipped with SIEM XR
data/content/playbooks/      copy of your content repository, if set
data/playbooks/              your own (SIEMXR_PLAYBOOKS_DIR)
  <id>.yaml                  one playbook per file, named after its id
```

- A playbook usually shares its id with a hunt, for example `soc.failed-logons`.
- A step names a hunt by id. It runs on every configured SIEM that has a file for it.
- For the same id, the repository copy replaces the example, and your folder replaces both.
- The gateway reloads when a file changes, and when the owner activates a repository commit.
- Invalid playbooks are skipped. The reason goes to the gateway log and to `GET /api/playbooks`.

## Format

```yaml
id: soc.failed-logons
title: Brute force and password spraying
version: 1
description: >
  Many failed sign-ins from one source or against one account.
author: SOC team
triggers:                       # suggests the playbook for alerts that do not name one
  rules: [brute force, password spray]
  techniques: [T1110]
  hunts: [soc.failed-logons]
steps:
  - id: scope
    hunt: soc.failed-logons
    title: See every failed sign-in
    help: Note the source addresses and the accounts tried.
  - id: account-logons
    hunt: user.logons
  - id: success
    ask: Did any sign-in succeed after the failures?
    options:
      - { label: Yes, next: contain }
      - { label: No, next: conclusion }
  - id: contain
    action: Disable the account and reset its password.
  - id: conclusion
    note: Write the conclusion.
    conclusion: true
```

Each step has an `id` and exactly one of these:

| Key | In the headset | Recorded as |
|---|---|---|
| `hunt: <id>` | Runs the hunt in the case and shows the rows. A pivot hunt takes its indicator from the alert or the graph. | `Hunt run` |
| `ask: <question>` with 2 to 6 `options` | One button per option | `Answered: <label>` |
| `action: <task>` | A **Done** button. SIEM XR never runs the action itself. | `Done` |
| `note: <prompt>` | A keyboard and **Save note**. `conclusion: true` saves it as the conclusion. | `Note written` |

- `title` and `help` are optional on every step.
- `next` names the following step. The default is the next one in the list; `end` finishes.
- Every step except a question can be skipped.

A playbook is refused if it has unknown keys, an unknown hunt, a `next` that does not exist, a step nothing reaches, a loop, a repeated id, or a file name that does not match its id.

## In the headset

1. **Offer.** Select an alert. The indicators panel offers a matching playbook with the reason, or **Choose a playbook**, the list of all of them (each row reads **Start: …**).
2. **Start.** The playbook runs in the open case that holds the alert, or in a new case. Starting one that is already running resumes it, also after a reload or from another headset.
3. **Steps.** The panel shows recent steps, the current step and its buttons. If two devices follow the same case, only the first tap on the current step counts.
4. **Changes.** If the playbook file changes during a run, the next step is refused. Starting it again begins the new version.

### The workflow window

During an investigation, a window next to the results shows the playbook as a flowchart.

- Steps run top to bottom. The border colour shows the kind: violet for a hunt, cyan for a decision, white for an action, mint for a note. None is a severity colour.
- Option labels sit on their arrows. Done steps are ticked and the walked path is gold. Steps the run can no longer reach fade out.
- Tap a step to see its help, its hunt, where each option leads and, once done, who did it and when.
- The current step has its buttons on the right: run the hunt, choose an option, done, write a note, or skip.
- Long playbooks (up to 40 steps) scroll around the current step.

## Naming the playbook in an alert rule

The rule carries only the id.

| SIEM | Where to put it |
|---|---|
| Any | A `playbook: <id>` line in the rule description |
| Splunk | `\| eval playbook="soc.failed-logons"` at the end of the search |
| Elastic Security | `playbook: <id>` in the rule description or investigation guide |
| Wazuh | `<group>playbook_soc.failed-logons,</group>` in the rule |
| Sentinel | `playbook: <id>` in the analytics rule description |

In a Sigma rule, add the line to the description too, because converters drop unknown fields:

```yaml
title: Brute force against one account
description: |
  Many failed sign-ins followed by attempts on the same account.
  playbook: soc.failed-logons
playbook: soc.failed-logons
```

Without an id, the playbook's `triggers` suggest it.

## Content repository

The gateway can read the playbooks, and the hunts when `SIEMXR_CONTENT_HUNTS_PATH` is set, from one commit of a GitHub, Forgejo or Gitea repository. The headset never contacts the repository. Set it on the control page (**Settings ▸ Hunts and playbooks**) or in `.env`:

```ini
SIEMXR_CONTENT_REPO=https://github.com/<owner>/<repo>
SIEMXR_CONTENT_REF=v1.0.0          # a tag, branch or commit, required
SIEMXR_CONTENT_PATH=playbooks      # playbooks folder in the repository (default)
SIEMXR_CONTENT_HUNTS_PATH=hunts    # hunts folder (<platform>/<id>.<ext>); empty: no hunts
SIEMXR_CONTENT_CA_FILE=/path/ca.pem   # for a server with its own CA
```

For a private repository, store a read-only token with `npm run secrets -- set SIEMXR_CONTENT_TOKEN` (on GitHub, a fine-grained token with Contents: Read).

- **Pinned to a commit.** The gateway turns the ref into a commit id and keeps that commit. A tag or branch that moves later changes nothing until you check and activate the new commit.
- **Check, then activate.** **Check repository** on the control page downloads the commit to a staging folder, validates every playbook and hunt, and shows what would be new, changed or removed, with the query text of new and changed hunts. **Activate** puts that commit in use, and headsets reload at once. Both are audited.
- **First start:** when nothing is active yet, the gateway checks the ref at start and activates it if every file is valid.
- **Fail-safe:** a commit with any problem (an invalid file, a link, a file too large, a repository hunt that sets `index`, a repeated id) cannot be activated, and a failed check keeps the active copy.
- **Rollback:** set `SIEMXR_CONTENT_REF` to the previous commit id, then check and activate it.
- It only reads, over HTTPS (plain HTTP only to loopback). Only the owner can change the repository; a headset can reload the active copy, never fetch or activate a commit.

## API

| Request | Answer |
|---|---|
| `GET /api/playbooks` | Summaries, problems and repository status |
| `GET /api/playbooks/<id>` | One playbook with its steps |
| `GET /api/playbooks/suggest?alertId=` | Up to three suggestions with reasons |
| `POST /api/playbooks/sync` | Reload the active repository copy (no network) |
| `POST /api/cases/<id>/playbooks` | Start or resume a run |
| `POST /api/cases/<id>/playbooks/<runId>` | Complete the current step |

## Supported YAML

The gateway has no dependencies, so it reads a subset of YAML and refuses the rest with a line number.

- **Supported:** block maps and lists, one-line `[a, b]` and `{a: b}`, plain and quoted text, `|` and `>` blocks, comments, one leading `---`.
- **Refused:** anchors, aliases, tags, `?` keys, `<<` merges, tabs in indentation, duplicate keys, several documents, files over 64 KB.
- `yes`, `no`, dates and versions such as `1.2.3` stay text.
