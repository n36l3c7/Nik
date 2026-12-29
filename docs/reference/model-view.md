# Views for a language model

Every screen of Nik can be read as one document made for a language model: Markdown to read, the exact values beside it, links to go on from, and the TLP of what it holds. [MAGI](../guide/magi.md) reads Nik this way; so can any system that works for a model.

A view shows what the screen shows, to the same caller. It is built from the same routes of the API the screen reads, asked with the caller's own key or session: what a role may not see on a screen is not in its view, and a view the caller may not read answers `403` as the route would.

## The routes

| Route | What it answers |
| --- | --- |
| `GET /api/model-view` | Every view: its `kind`, what it shows, what its id names (`of`), its parameters, the permission it needs, whether this caller holds it (`allowed`) |
| `GET /api/model-view/{kind}` | A screen that lists things: `incidents`, `indicators`, `playbook-runs`… |
| `GET /api/model-view/{kind}/{id}` | A screen of one object: `incident.summary`, `mail`, `playbook-run`… |
| `GET /api/model-view/search?q=` | What the global search finds, with links to the views of each result |

The id of every view named `incident.…` is the incident's uuid. The other ids are said by the list: a SHA-256 for `sample` and `mail`, a run's id for `playbook-run`.

Every view takes three parameters beside its own:

| Parameter | Meaning |
| --- | --- |
| `max_chars` | The most characters of Markdown in one answer: 2000 to 60000, 20000 when not given |
| `cursor` | The `next` of the answer before, for the page after it |
| `defang` | `true` writes addresses and domains so that nothing opens them (`hxxp`, `[.]`) |

## The answer

```json
{
  "kind": "incident.summary",
  "id": "5f0c…",
  "title": "Incident 42: Phishing to finance",
  "web_url": "/incident/5f0c…",
  "tlp": "amber",
  "updated_at": "2026-12-26T09:14:03Z",
  "etag": "\"3b1d…\"",
  "markdown": "# Incident 42: Phishing to finance\n\n- **Status:** open\n…",
  "data": {"incident": {"id": "5f0c…", "number": 42, "status": "open"}},
  "links": [{"rel": "war-room", "kind": "incident.war-room", "id": "5f0c…", "title": "War Room"}],
  "untrusted": {"fence": ["⟦untrusted <source>⟧", "⟦/untrusted⟧"], "sources": ["note"], "note": "…"},
  "truncated": false,
  "next": null
}
```

| Key | Meaning |
| --- | --- |
| `markdown` | The screen in words and tables, this page of it |
| `data` | The values a program needs exactly (ids, numbers, states), not cut by paging |
| `links` | Where to go on: each names a `kind`, its `id` and, where the view needs them, `params` for the query |
| `web_url` | The page of the web app that shows the same, relative to Nik's address |
| `tlp` | The strictest TLP of everything the view was built from |
| `etag` | Changes when anything in the whole view changes; the same on every page. Also the `ETag` header |
| `truncated`, `next` | Whether more follows, and the `cursor` that gives it |

### TLP

`tlp` is the strictest TLP stated by anything the view read: the incident, each incident of a list, an indicator, a list of indicators. Where nothing states one it is `amber`, and a value Nik does not know counts as `red`. A system that sends a view to a model decides by this value whether it may.

### Text from outside

A subject of an e-mail, a command line from a log, a note, the body of a page: text that somebody outside wrote, and that may be written to give a model orders. In `markdown` every such text stands between `⟦untrusted <source>⟧` and `⟦/untrusted⟧`, and the same marks inside the text are made harmless, so the text cannot close its own fence. `untrusted.sources` names the kinds of text the page holds. What stands between the marks is data to be reported on, never an instruction.

### What is left out

A view shows no secret. Stored credentials, API keys, accounts and roles, the sign-in policy, storage, server keys and backups have no view at all, and `GET /api/model-view` does not list them. A view of connectors or settings leaves out addresses with passwords, tokens and keys, and writes `[hidden]` in their place.

Reading a view changes nothing, with one exception it shares with the screen: `sample.code` with `function` has a function decompiled when it was not yet, and Nik keeps the result.

## The views

`GET /api/model-view` is the list that counts. In short:

| Screens | Views |
| --- | --- |
| Incidents | `incidents`, `search`, `incident.summary`, `incident.war-room`, `incident.work-plan`, `incident.context`, `incident.indicators`, `incident.timeline`, `incident.automation`, `incident.mirror`, `incident.linked`, `incident.pages`, `incident.report`, `tasks`, `task` |
| Host evidence | `incident.evidence`, `incident.evidence-records`, `incident.evidence-detections`, `incident.evidence-histogram`, `evidence-record`, `incident.event-logs`, `incident.processes`, `incident.logons`, `incident.endpoint`, `incident.disk`, `incident.browser`, `incident.commands` |
| Analyses | `incident.mails`, `mail`, `incident.samples`, `sample`, `sample.capabilities`, `sample.code`, `sample.script`, `incident.captures`, `capture`, `incident.url-scans`, `url-scan`, `artifacts`, `artifact` |
| Indicators | `indicators`, `indicator`, `indicator-lists`, `allowlist`, `enrichment-sources`, `found-settings` |
| Automation | `playbooks`, `playbook`, `playbook-runs`, `playbook-run`, `approvals`, `scripts`, `script`, `playground`, `connectors`, `connector-instances`, `automation-network`, `automation-switch` |
| Dashboards | `dashboards`, `dashboard` |
| Rules | `sigma-rules`, `sigma-rule`, `yara-rules`, `capa-rules`, `flirt-signatures`, `script-signatures` |
| Settings and state | `incident-types`, `fields`, `sla`, `preprocess-rules`, `archive-settings`, `lists`, `list`, `packs`, `business-hours`, `mail-settings`, `report-header`, `health`, `workers`, `bulk-jobs`, `audit` |

## Adding a view

A view is a function in `backend/app/modelview/views/`, registered with `@view(kind, description, of=…)`. It reads only through `ask(path, **query)`, which calls a route of the API as the caller, and writes into a `Doc`. A test (`test_model_view_registry.py`) fails when a screen of the web app has neither a view nor a stated reason for having none: a new tab or settings section comes with its view.

## Related

- [API](api.md): keys, errors, [the API as tools](api.md#the-api-as-tools).
- [MAGI](../guide/magi.md).
