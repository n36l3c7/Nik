# API

Drive Nik from a script or another system: the REST API under `/api` is the same one the web app uses.

## The interactive documentation

Open `/api/docs` on a running server (for example `https://localhost:8443/api/docs`) for the Swagger UI. It is always in step with the server and lists every route with its request and response shapes.

1. Press **Authorize** and paste an API key.
2. Every route gains **Try it out**.

The OpenAPI document is at `/api/openapi.json`. Generate a typed client from it, for example:

```sh
openapi-generator generate -i https://HOST/api/openapi.json -g python
```

## Authentication

A request carries either a browser session (cookie) or an API key in the `X-API-Key` header:

```sh
curl -H "X-API-Key: nik_XXXXXXXX…" https://localhost:8443/api/incidents
```

### API keys

An admin creates and revokes keys in **Platform settings › Access › API keys** (or `POST /api/keys` with `{ label, roles, expiresInDays }`). The key is shown once. It carries:

- **roles**, as an account does (a read-only key has the role `viewer`);
- an optional **expiry**; an expired key is refused.

Every change is in the audit log: a key appears as `api:<label>`, a session as its username. A key is never asked for a second factor, but a key with the Admin role is held to the administrators' networks.

### Roles and permissions

A route asks for a permission, never for a role. A caller may do what its roles grant together; without the permission it gets 403. `GET /api/auth/me` answers with `roles` and `permissions`, to a person and to an API key alike. A role given or taken away applies at the next request.

| Role | Grants |
| --- | --- |
| `viewer` | `read`: incidents, artifacts, indicators, analyses |
| `analyst` | `read`, `write` (change, upload, analyse), `automation.run` (run a playbook, answer an approval) |
| `playbooks` | `automation.run`, `automation.edit` (playbooks and scripts), `automation.debug`, `lists.manage` |
| `connectors` | `connectors.manage`: connectors, instances and their credentials |
| `rules` | `rules.manage`: YARA, capa, FLIRT rules, script signatures and Sigma rules |
| `audit` | `audit.read`: the audit log |
| `dashboards` | `dashboards.share` |
| `archive` | `incidents.archive`: archive a closed incident, take it out, the rule that archives by itself |
| `evidence` | `evidence.download`: download the original of a file of host evidence |
| `admin` | Every permission, among them `admin` (accounts, keys, webhooks, storage, backup, the settings that decide what leaves the server), `automation.open`, `incidents.configure`, `content.manage` |

### Sessions

| Route | Does |
| --- | --- |
| `POST /api/auth/login` | `{ username, password }`; 10 attempts a minute per address |
| `POST /api/auth/login/code` | `{ code }` or `{ recoveryCode }`, after a password that answered `secondFactor` |
| `POST /api/auth/logout` | Ends the session |
| `GET /api/auth/me` | The caller, its roles and permissions. A person gets `user`, `session` and `server`. An API key (7.5) gets `user` (the key itself: `id` and `username` are `api:<label>`, as in the audit log, and `key` is true), `apiKey` (its record, never the secret) and `server`, and no `session`: how an integration checks the key it was given |
| `GET /api/auth/bootstrap` | Whether any account exists. While none does, the first `POST /api/users` needs no authentication and creates an admin |

For an account with a second factor, the right password opens no session: the answer is `{ "secondFactor": { "kinds": ["totp"], "recoveryCodes": true, "seconds": 300 } }` and a cookie good only for `/api/auth/login/code`. After five failures in a row (per account and per address) attempts are answered 429 with `Retry-After`.

| Refusal (403) | `code` | Meaning |
| --- | --- | --- |
| Administrator without a second factor | `second_factor_required` | Administrators must have one; only `/api/auth/me`, `/api/auth/session` and the set-up routes answer |
| Outside the administrators' networks | `admin_network` | The caller holds Admin and is not on a listed network (keys too) |
| Sent by another site | `cross_site` | A change the browser marks as cross-site (`Sec-Fetch-Site`) |

## Conventions

| Topic | Rule |
| --- | --- |
| Ids | `{id}` of an incident is its uuid. Its `number` (`#00061`) is given by the server; `GET /api/incidents/by-number/{number}` finds it |
| Pagination | `limit` / `offset`; the total in `X-Total-Count` (incidents) or in the body |
| Lists at scale | `GET /api/incidents?view=summary` gives light rows; fetch one incident for its full document |
| Concurrency | `GET` returns an `ETag` (the incident's revision). Send it back as `If-Match` on `PATCH`: a stale write gets 412; read again, apply, retry |
| Conditional GET | `If-None-Match` answers 304 while nothing changed |
| Partial updates | `application/merge-patch+json` (RFC 7396): `{"flags": {"<key>": null}}` removes one flag. `application/json` replaces the given top-level fields |
| Idempotency | An `Idempotency-Key` header on any `POST` makes a retry safe ([below](#idempotency)) |
| Errors | Every answer that is not a 2xx has `code`, `message` and `details` ([below](#errors)) |
| TLP | An incident always states `tlp` (`clear`, `green`, `amber`, `amber+strict`, `red`): the field **TLP** when it is set, `amber` otherwise. It is written like any key of the incident (`PATCH` `{ "tlp": "red" }`) and goes through the field. `web_url` is the address of its page, from the address of the server |
| Verdict | An incident always states `verdict` (`false_positive`, `true_positive`, `undetermined`), `verdict_confidence` (a whole number from 0 to 100), `verdict_note` and `verdict_source`, each `null` when unset. The first three are written like any key of the incident and go through their fields; `verdict_source` is written by the server (a username, or `api:<label>`) when the verdict or its confidence changes, and what a client sends of it is dropped. The rows of `view=summary` hold the verdict and its confidence |
| Background jobs | `?async=true` on an upload answers `202 { jobId }`; poll `GET /api/jobs/{jobId}` |
| Work in progress | The state of a disassembly, capa, a capture, a scan or a mailbox carries `work`: `{state, attempts, interruptedAt, resumedAt, progress, note}` |
| Rate limit | 600 requests a minute per client address ([`RATE_LIMIT_DEFAULT`](configuration.md#RATE_LIMIT_DEFAULT)), 10 for sign-in; 429 beyond |
| Tracing | Every answer carries `X-Request-ID` |
| Background requests | A client holding a session can send `X-Nik-Background` on requests it makes by itself: they do not count as use of the session |
| Versioning | The current API is v1 under `/api`; a breaking change would ship under a new prefix |

## Errors

An answer that is not a 2xx has the same body whatever refused the request:

```json
{ "code": "not_found", "message": "Incident not found", "details": null, "detail": "Incident not found" }
```

| Key | Holds |
| --- | --- |
| `code` | A word a program compares. By status: `bad_request` (400), `not_authenticated` (401), `forbidden` (403), `not_found` (404), `conflict` (409), `precondition_failed` (412), `too_large` (413), `unprocessable` (422), `too_many_requests` (429), `server_error` (500). A route may give its own: `validation_error` (a value of the request was refused), `cross_site`, `admin_network`, `second_factor_required`, `zip_password_required`, `idempotency_key_reused`… |
| `message` | The same, as a sentence for a person |
| `details` | What a program may need beside, or `null`. For `validation_error`, the list of the values refused: `loc` (where), `msg`, `type` |
| `detail` | What Nik answered before 7.5, kept for clients written then: the sentence, or the list of `details` |

Whatever else a route adds to its refusal (`query` for a query that cannot be read, `archived`, `errors`) stays where it was and is also under `details`.

## Idempotency

A client that cannot tell whether its `POST` arrived sends it again with the same `Idempotency-Key` (1 to 200 characters, of its choosing: a playbook run and step, a uuid).

- The first 2xx answer is kept for a day. The same key from the same caller (the same API key, or the same session), to the same address and with the same body gets it back, with `Idempotency-Replayed: true`, and nothing is done twice.
- The same key with another body is refused: 422 `idempotency_key_reused`.
- While the first request is still being worked on the second gets 409 `idempotency_in_progress` with `Retry-After`.
- An answer that is not a 2xx is not kept: the request can be sent again and is tried again.
- Only JSON answers up to 256 kB are kept; an answer that is a file is not. The body of a multipart request (an upload) is not compared: the key alone tells it.

Webhooks by token (`/api/automation/hooks/…`) and the sign-in routes do not take the header.

## The API as tools

A system that drives Nik on behalf of a language model, such as [MAGI](https://github.com/n36l3c7/MAGI), builds one tool from each operation of `/api/openapi.json`. For that the document says of every operation (7.5):

- **`operationId`**: a stable name in `snake_case`, one for each operation (`create_incident`, `list_war_room_entries`). Before 7.5 it was the name FastAPI makes up (`create_incident_api_incidents_post`): a client generated from the document gets new method names when it is generated again.
- **`x-nik-tool`**:

    | Key | Holds |
    | --- | --- |
    | `kind` | `read` or `write`. A `POST` that only computes, checks or searches (`/api/query`, `…/validate`, `…/plan`, `…/try`) is `read` |
    | `permission` | The permissions that let a caller in: one of them is enough. `signed-in` is any key |
    | `changes_outside` | `true` when it may reach other systems: run a playbook or a command, look an indicator up at a source, visit an address, mirror, fetch |
    | `destructive` | `true` when it cannot be undone or stands for many changes: a `DELETE`, an archive, a bulk action, an import, a reset |
    | `safe_default` | What Nik suggests about running it without a person's approval: `true` only for a read an analyst may make, that reaches nothing outside and hands out no file. Whoever configures the other system has the last word |

    An operation that must never be a tool says only `{ "exclude": true }`: sign-in, keys, users and roles, credentials and the instances of connectors, backups and recovery, settings, webhooks and hooks, health and storage, and everything only a person's session may call.

- **Errors**: every operation answers `default` with the [error body](#errors).
- **`Idempotency-Key`** on every `POST`.

None of this is permission: a key does what its roles grant, whatever the document says of an operation.

### Screens as documents

`GET /api/model-view` and the routes under it give every screen as one document for a model: see [Views for a language model](model-view.md).

### Calls made on behalf of somebody

A system that calls with one key for many people says who asked in headers, and Nik writes them at the end of the audit entry of every change the call makes:

| Header | Says |
| --- | --- |
| `X-MAGI-Session`, `X-MAGI-Run` | The session of MAGI and the answer the call belongs to |
| `X-MAGI-On-Behalf-Of` | The person who asked |
| `X-MAGI-Approved-By` | For a change, the person who approved it |

```text
api:magi · incident.update · Updated status of "Phishing to finance" · MAGI session 5d6c…, run a41f…, for anna.b, approved by marco.r
```

They are read only beside an API key, cut to 120 characters each, and they are what the caller says: they are written down, never believed, and give nothing the key does not.

## Main routes

Swagger at `/api/docs` has every route and parameter. These are the ones most scripts use.

### Incidents

| Route | Does |
| --- | --- |
| `GET /api/incidents` | List. `q` (the [query language](query-language.md): `status:open severity:>=high`), `limit`, `offset`, `view=summary`, `fields=a,b` |
| `GET /api/incidents/{id}` | One incident, with its `ETag` |
| `POST /api/incidents` | Create (or upsert with an id) |
| `PATCH /api/incidents/{id}` | Change; honours `If-Match` |
| `DELETE /api/incidents/{id}` | Delete |
| `GET`, `PATCH /api/incidents/{id}/fields` | Read and set its fields by their registry names |
| `GET /api/incidents/{id}/context` | Its context |
| `POST /api/incidents/{id}/notes` | Add a note (`PATCH` / `DELETE …/{noteId}`) |
| `GET`, `POST /api/incidents/{id}/war-room` | Read the War Room; write a note |
| `POST /api/incidents/{id}/war-room/command` | What is typed in the War Room: `{ line, confirm? }` ([War Room commands](../guide/commands.md)) |
| `POST /api/incidents/{id}/report` | The report as PDF or HTML |
| `GET /api/incidents/{id}/iocs` | Its indicators |
| `GET /api/incidents/{id}/iocs/export` | `?format=` `csv`, `stix` or `misp` |
| `POST /api/incidents/{id}/iocs/found/scan` | Find indicators now |
| `PATCH /api/incidents/{id}/mirror` | Its mirroring |

### Evidence and artifacts

| Route | Does |
| --- | --- |
| `POST /api/incidents/{id}/upload` | A raw evidence file, kept and read by the server ([Uploads](#uploads)); `/api/uploads` for a file sent in parts ([Host evidence](#host-evidence)) |
| `GET /api/incidents/{id}/evidence/…` | The files, records, detections, processes and logons of host evidence ([Host evidence](#host-evidence)) |
| `POST /api/incidents/{id}/samples` | A malware sample. A Windows script is read and decoded without being run (`analysis.script`); the payloads it carries become samples too, returned as `embedded` |
| `GET /api/samples/{sha256}` | Its analysis; `…/download` in an AES-256 zip (`infected`), audited |
| `POST /api/incidents/{id}/mails` | An e-mail (`.eml`, `.msg`); `GET /api/mails/{sha256}` its analysis |
| `POST /api/incidents/{id}/captures` | A packet capture |
| `POST /api/artifacts/mailboxes` | A mailbox or PST |
| `GET /api/artifacts` | The registry of everything analysed; `POST /api/artifacts/files`, `/urls` analyse on their own |
| `POST /api/artifacts/archives` | `write`. Multipart `file` (a zip), optional `incident` and `password`: each file inside is analysed as what it is (e-mail, capture, file) and related to the zip, which is kept. Answers `archive`, `files`, `skipped`, `opened`. A protected zip is tried with `password`, then `infected`; else 422 with `code` `zip_password_required` or `zip_password_wrong`, and nothing is kept. A RAR archive (RAR 4, RAR 5) is taken apart the same way by the forensics worker; one protected by a password is refused with 422. An archive inside the archive is opened too, down to the last file (four deep, the same bounds for all together): `files` are the last files, each with `inside` (the artifact of the archive it was in), and `archives` counts the ones opened on the way |
| `POST /api/artifacts/{id}/links` | Link an artifact to an incident |
| `PUT /api/artifacts/{id}/tags`, `…/expiry` | Tags; a date to be deleted |
| `POST /api/artifacts/export` | Several artifacts in one protected archive |
| `GET /api/search?q=` | Global search; from 3 characters it also finds host evidence by the words of a record's summary (`evidence`, 20 at most, `evidenceCut` when it was stopped) |
| `POST /api/query` | Any entity by the [query language](query-language.md); `GET /api/query/schema`, `POST /api/query/aggregate` |

### Indicators

| Route | Does |
| --- | --- |
| `GET /api/iocs` | The Indicators page: `q`, `type`, `verdict`, `origin`, `list`, `expired`, `sort`, `offset`, `limit` |
| `POST /api/iocs/parse`, `POST /api/iocs` | Read text (free text, CSV, STIX 2.1, MISP, Nik JSON); add indicators |
| `GET /api/iocs/lookup?type=&value=` | Every incident it appears in |
| `POST /api/iocs/check` | A reputation check of a scope (`dryRun` for the plan) |
| `POST /api/iocs/export` | Download a scope |
| `GET`, `POST /api/iocs/lists` | Lists of indicators; `GET …/{id}/feed` serves one to machines (key or HTTP Basic) |
| `GET /api/enrichment?type=&value=` | What the sources said |

### Automation

| Route | Does |
| --- | --- |
| `GET`, `POST /api/automation/playbooks` | Playbooks |
| `PUT /api/automation/playbooks/{id}/enabled` | Turn on or off |
| `POST /api/automation/playbooks/{id}/run` | Run on an incident |
| `POST /api/automation/hooks/{token}` | Start a playbook **From outside**: no account, the token is the secret |
| `GET /api/automation/runs`, `…/{id}` | Runs; `POST …/{id}/steps/{step}/resolve` answers an interrupted step |
| `GET /api/automation/approvals` | Approvals waiting |
| `GET /api/automation/connectors`, `GET`, `POST /api/automation/instances` | Connectors and their instances; `POST …/instances/{id}/test` |
| `GET /api/automation/catalog` | The commands, with their arguments |
| `GET`, `PUT /api/automation/state` | The general switch (**Stop all**) |
| `GET /api/packs`, `POST /api/packs/import` | Content packs; `GET /api/packs/catalogue` |
| `GET /api/tasks`, `GET /api/lists`, `GET /api/dashboards`, `GET /api/fetch` | Tasks, lists, dashboards, fetch status |

### Accounts and settings

| Route | Does |
| --- | --- |
| `GET`, `POST /api/users` | Accounts (admin): `{ username, password, roles }`, the password 8 characters at least |
| `PATCH /api/users/{id}` | `{ username, roles, password, disabled, magiUsername }`; a new password, roles or disabling end its sessions. `magiUsername` is the person's username in MAGI when it differs (empty removes it), one account's alone; it can be given to `POST` too |
| `GET /api/users/lookup` | Whether one account exists (any key or account that reads): `?username=` or `?magi_username=`, not both, whatever the case. `{ "exists": false }`, or `exists`, `id`, `username`, `display_name`, `disabled`, `roles`, `magi_username` |
| `DELETE /api/users/{id}` | Never the caller's own nor the last admin |
| `PUT /api/users/me/password` | Change one's own password |
| `POST /api/users/{id}/second-factor/reset` | Take another account's second factor away (signed-in admin only) |
| `GET`, `PUT /api/auth/policy` | The sign-in policy |
| `GET`, `POST`, `DELETE /api/keys` | API keys |
| `GET`, `POST`, `DELETE /api/webhooks` | Webhooks ([below](#webhooks)) |
| `GET`, `PUT /api/settings` | Business hours (with their `tz`, an IANA name, UTC by default), allowlist, report header, mail and threat-intelligence options. The Sigma rules are under `/api/sigma/rules` |

### Backups, recovery and health

| Route | Does |
| --- | --- |
| `GET /api/backups` | Settings and state of the backups, and the list (admin) |
| `POST /api/backups/run`, `POST /api/backups/{id}/verify` | A backup now; test one again (an admin's key may) |
| `PUT /api/backups/settings`, `PUT /api/backups/passphrase`, `GET /api/backups/{id}/download`, `DELETE /api/backups/{id}?confirm={id}` | Signed-in admin only |
| `GET /api/backup/export`, `POST /api/backup/import` | [Export as one file](../admin/backups.md#export-as-one-file) |
| `GET /api/recovery`, `POST /api/recovery/base`, `POST /api/recovery/test` | Recovery to a moment: state, a base backup now, a test now; `PUT …/settings` signed-in admin only |
| `GET /api/health` | `{"status":"ok"}` to anybody (or `standby`, `promoting`, `checking`, `superseded`) |
| `GET /api/health/details` | The Health page (admin) |
| `GET /api/metrics` | Prometheus, for the bearer of the scrape token only |
| `GET /api/workers`, `GET /api/storage`, `GET /api/system/keys` | Workers, storage, keys |
| `GET /api/audit` | The audit log (`audit.read`), with `total`; `DELETE /api/audit?olderThanDays=N` signed-in admin |
| `GET /api/audit/chain`, `POST …/chain/verify` | The chain |
| `GET`, `PUT /api/audit/forwarding`, `POST …/test` | Forwarding to syslog |

No route restores a backup, recovers the database, promotes a standby or returns a key: those are commands on the host.

## Bulk jobs

The incidents, artifacts and indicators have the same two routes: `POST /api/incidents/bulk`, `/api/artifacts/bulk`, `/api/iocs/bulk`, and `…/bulk/plan` beside each.

```json
{
  "action": "set",
  "params": { "changes": { "status": "closed", "close_reason": "Duplicate" } },
  "query": { "q": "status:open tag:finance" },
  "confirm": { "count": 1284, "typed": "close 1284" }
}
```

1. **Select** by `ids` (incident ids, artifact ids, indicators as `type:value`) or by `query` (the filter of the list), never both.
2. **Plan**: `POST …/bulk/plan` with the same body changes nothing and answers `{count, applies, notes, typed, limit, over, inline, label, refs}`.
3. **Run**: send `confirm.count` (the plan's count; 409 if the selection changed) and, for `delete` and closing more than the typed threshold, `confirm.typed` (the plan's `typed`, e.g. `delete 12`).
4. **Follow**: up to 50 items are done before the answer (200); a larger job answers 202 and is polled at `GET /api/bulk/{id}`. It survives a restart.

| List | Actions (`params`) |
| --- | --- |
| incidents | `set` (`changes`: fields as `PATCH …/fields` takes them; closing is `status: closed` with `close_reason`) · `tags` (`add`, `remove`) · `delete` · `playbook` (`playbook`; `automation.run`) · `mirror` (`direction`: `in`, `out`, `both`, `none`; `out`/`both` need `automation.run`) · `find_indicators` |
| artifacts | `tags` · `reanalyse` · `link`, `unlink` (`incident`) · `expiry` (`expiresAt` or null) · `delete` |
| iocs | `check` (`force`) · `tags` · `tlp` · `list_add`, `list_remove` (`list`) · `allowlist` · `incident_remove` (`incident`) · `delete` |

Each item ends `done`, `skipped`, `refused` (with the sentence a single change would have answered) or `failed`. Nothing is rolled back. `GET /api/bulk/{id}/items` and `…/result.csv` give the items; `POST /api/bulk/{id}/cancel` stops after the current item; `POST /api/bulk/{id}/retry` makes a job of the items that failed. Refusals of the whole request: 403 (permission), 404 (a named playbook, list or incident), 409 (confirmation, or another job of the caller on that list), 422 (unreadable, or more than 5,000 items). See [Act on many at once](../guide/bulk.md).

## Host evidence

From 7.0 the records of host evidence (event logs, endpoint artifacts, browser data, command history, disks, Linux and macOS logs) are **not** in the incident document: `data.eventlogs`, `data.endpoint`, `data.browser` and `data.commands` are empty. They are read from these routes. Every route is under `/api/incidents/{id}/evidence` and needs `read`, unless it says otherwise. How to use them in the app: [Host evidence](../guide/host.md).

!!! note "Not on the old route"
    `POST /api/incidents/{id}/upload` still takes a file with the same parameters ([Uploads](#uploads)), and answers once it was kept and read. A script that read the records from the incident document must now read them here.

### Files: sources

A **source** is one file an incident holds, with its original (`sha256`), its state and its parse report. `kind` is the section: `eventlog`, `endpoint`, `browser`, `commands`, `disk`, `syslog`, `collection`.

| Route | Does |
| --- | --- |
| `GET …/sources?kind=` | The files, newest first, with their counts and without their reports |
| `GET …/sources/{sourceId}` | One file with its **parse report**: in the file, read, kept, duplicates, skipped with the reasons and where, notes, detections |
| `POST …/sources/{sourceId}/again` | `write`. Read the file again (a new parser, or a file that failed): its records are replaced, flags and notes stay. 409 for a file imported before 7.0 (it has no original), for a file being read; a collection is listed again |
| `POST …/sources/{sourceId}/seen` | `write`. `{ note }`: say a file read in part was looked at. 409 for another. Goes to the audit log and the War Room |
| `DELETE …/sources/{sourceId}/seen` | `write`. Take it back |
| `DELETE …/sources/{sourceId}` | `write`. Remove the file and its records; flags and notes stay; the original stays while an incident holds it. 409 while it is being read |
| `GET …/summary` | Per section: files, records, what needs a look, detections by level, `processes` and `logons` |
| `GET …/export` | What the export of the incident holds of its evidence: the files with their SHA-256, counts, reports, flags and notes (no records, no originals) |

A source says its `state` (while it waits or is read: `queued`, `parsing`; for a collection `listing`, `importing`), `read` (`complete`, `partial`, or `unknown` for a file imported before 7.0) and, when partial, why. `legacy: true` marks a file imported before 7.0.

### Records

`GET …/records` is one page of records, with the total of the first page (counted up to 100,001) and `next`, the cursor of the page after it (null at the end).

```sh
curl -H "X-API-Key: $KEY" \
  "https://localhost:8443/api/incidents/$ID/evidence/records?kind=eventlog&eventId=4625&level=3&limit=50"
```

| Parameter | Keeps |
| --- | --- |
| `kind` | One section; `kindNot` (comma-separated, 10 at most) leaves some out |
| `type` | A list of record types, comma-separated (40 at most) |
| `sourceId` | The records of one file |
| `source` · `sourcePrefix` | One source name (`windows.execution.prefetch`) · all that begin with it (`windows.`); a record can carry its own source |
| `profile` | A browser profile |
| `host` · `username` · `channel` · `eventId` | The columns of a record |
| `level` · `rule` | A detection of at least that level (1 informational … 5 critical) · of one Sigma rule (its id) |
| `flagged` | Flagged by an analyst |
| `dated` · `matter` | With a time (or without) · the events that matter |
| `dataKey` + `dataValue` | A key of the record's data equal to a value; repeat the pair, 4 at most |
| `dataHas` | `key:value`: a list in the data holds the value; 4 at most |
| `q` | Text in the summary (200 characters) |
| `from` · `to` | A time range, epoch milliseconds |
| `order` · `limit` · `cursor` | `time`, `-time` (newest first) or `file`; at most 500 (default 100); the `next` of the page before |
| `fields` | 1 to 12 keys of the data (comma-separated), given with each record under `data` |

| Route | Does |
| --- | --- |
| `GET …/records/{recordId}` | One record whole: its fields, its place in the original (`locator`), its file and its detections |
| `GET …/fields?kind=&type=&sourceId=` | The fields the records have (from the first 500) and how many have each |
| `PUT …/marks` | `write`. `{ key, flagged, note }`: flag a record and annotate it, by its **key**, which a new reading of the file keeps. No flag and no note removes the mark |

The filters of `/records` are the same ones `/histogram`, `/stack` and the detections read.

### Detections, the histogram and the stack

| Route | Does |
| --- | --- |
| `GET …/detections?kind=&sourceId=&source=&level=&limit=` | One row for each Sigma rule that matched: `ruleId`, `title`, `author`, `level`, `levelName`, `tags`, `count`, `firstTs`, `lastTs`, `hosts`; `total`, `detections`, `byLevel`. The records of a rule: `records?rule=<ruleId>` |
| `GET …/histogram?buckets=&gapMinutes=&burstFactor=` | The records of the filter per slice of time, the **gaps** with none (`gapMinutes`, default 120) and the **bursts** (`burstFactor`, default 5) |
| `GET …/stack?field=&order=rare\|common&limit=` | The values of a field with their counts and first and last time; 1000 at most |

### Processes, logons and the graph

| Route | Does |
| --- | --- |
| `GET …/processes` | Processes: `host`, `q` (image or command line), `user`, `image`, `level`, `parentId`, `roots=true`, `sourceId`, `from`, `to`, `order=time\|-time`, `limit` (500 at most), `cursor`. Each has its `parent` (a ghost parent when the log names one the evidence does not hold), `children` and `detections` |
| `GET …/processes/hosts` | The hosts that have processes, busiest first |
| `GET …/processes/{processId}/tree?up=&down=` | A process with its ancestors and descendants (capped at 500 nodes) |
| `GET …/logons` | Logons: `host`, `user`, `sourceIp`, `sourceHost`, `sourceId`, `logonType`, `outcome` (`success`, `failure`, `logoff`, `explicit`, `privileged`), `q`, `from`, `to`, paging as above |
| `GET …/logons/graph?from=&to=&logonType=&outcome=&user=&minCount=` | The lateral movement graph: `nodes` (hosts and addresses) and `edges` (counts, failures, users, first and last time); capped at 300 nodes and 1,500 edges, with `cut` |

### The original

| Route | Does |
| --- | --- |
| `GET …/records/{recordId}/view` | The place the record came from in its original, read by the worker: the XML of an event, the line of a text, the row of a database, the key of a hive. 503 when the worker is not configured |
| `GET …/sources/{sourceId}/page?offset=&length=&as=hex\|text` | Bytes of the original (`length` 1 MB at most; the app asks 64 KiB) |
| `GET …/sources/{sourceId}/find?q=&as=text\|hex&from=&limit=` | Where a text (UTF-8 and UTF-16LE, any case) or some bytes (hex) are, from an offset; `next` to go on, `cut` when the limit or the worker's clock stopped it |
| `GET …/sources/{sourceId}/download` | Needs **`evidence.download`**. The original in an AES-256 zip, password `infected`. Audited |

### Collections

A zip of a KAPE or Velociraptor triage is a source of `kind: collection`. The worker lists it without trusting its paths; the files you choose are imported as sources of their own kinds.

| Route | Does |
| --- | --- |
| `GET …/collections/{sourceId}?status=&kind=&q=&limit=&cursor=` | The files of the zip (`status`: `all`, `importable`, `imported`, `skipped`, `executables`, `unrecognised`) with the counts of each |
| `POST …/collections/{sourceId}/import` | `write`. `{ members: [n…] }` or `{ all: true }`, optionally `kinds`: 202 `{ selected }`. 409 when nothing is importable, the zip is not listed yet, it is already importing or there is no room |
| `POST …/collections/{sourceId}/analyse` | `write`. `{ member }`: send a program of the zip to Malware Analysis |
| `POST …/collections/{sourceId}/password` | `write`. `{ password }`: the password of an encrypted zip. It is kept sealed with the collection, in no answer, and the zip is listed again with it: 202. A password that does not open the zip is not kept (`report.collection.wrongPassword`). 409 while the collection is listed or imported |

### Uploads in parts

`/api/uploads` is what the app uses to send a file of host evidence: a part at a time, resumable. All routes need `write`.

1. `POST /api/uploads` `{ incidentId, fileName, size, sha256?, params }` opens a session and answers `{ id, chunk }`. `params.kind` is a section, or `auto` (or nothing): the server then recognises the file when it is whole, and a zip is a collection. `source`, `host`, `user`, `profile` and `fileTime` (the file's own date in milliseconds, which gives syslog lines their year) are optional. The free room is checked first; a file over [`EVIDENCE_MAX_MB`](configuration.md#EVIDENCE_MAX_MB) (a collection: [`COLLECTION_MAX_MB`](configuration.md#COLLECTION_MAX_MB)) is refused.
2. `PUT /api/uploads/{id}?offset=N` with the raw bytes from `N` on, at most `chunk` (8 MB) at a time. A part that does not start where the last ended is refused with `received`. `GET /api/uploads/{id}` says how much arrived, to go on after a cut.
3. `POST /api/uploads/{id}/complete` checks the SHA-256, keeps the original and has it read: 202. Poll `GET /api/uploads/{id}` until `state` is `complete`; it then names the `sourceId`, `kind` and `source`, whether the file was `duplicate` (already held) and, for a file nothing reads, `recognised: false` with a sentence in `error`.
4. `DELETE /api/uploads/{id}` gives it up. A session nobody wrote to for a day expires.

### Archive

| Route | Does |
| --- | --- |
| `POST /api/incidents/{id}/archive` | Needs `incidents.archive`. Archive a **closed** incident: read-only, out of the lists, its records out of the database; originals, reports, flags and notes stay. 409 for an incident that is not closed, is already archived or has a file being read |
| `DELETE /api/incidents/{id}/archive` | Take it out: writable again, its files are read again |
| `GET`, `PUT /api/settings/archive` | `{ enabled, days }` (1 to 3650, default 180, off): archive the incidents closed for more than that. `admin` or `incidents.archive` |

An archived incident has `archivedAt` and `archivedBy`. The list of incidents leaves archived incidents out unless asked (`Archived: only` or `include` in the app).

## Sigma rules

Under `/api/sigma/rules`. `GET` needs `read`; everything else needs `rules.manage`. A rule is a Sigma YAML document; `level` is 1 to 5 beside `levelName`.

| Route | Does |
| --- | --- |
| `GET /api/sigma/rules` | List: `q`, `pack` (`nik`, a pack id, or `-` for the rules written here), `level` (at least), `status`, `enabled`, `supported`, `product`, `category`, `service`, `kind`, `limit` (500 at most), `offset`, `order` (`title`, `level`, `-level`, `-updated`) → `{ rules, total, limit, offset }` |
| `GET /api/sigma/rules/summary` | Totals: enabled, supported, **`unchecked`**, by level, products, packs, and whether the worker is configured |
| `POST /api/sigma/rules/validate` | `{ source }`: the rules the text holds and the errors, with line and column. Nothing is stored |
| `POST /api/sigma/rules/try` | `{ source, incidentId, kind?, sourceId? }`: run the rules over the records of an incident and answer the matches, with the rules Nik could not evaluate and why. Needs `read` too |
| `POST /api/sigma/rules` | `{ source, enabled? }`: add one or more rules (all or nothing; an id that exists is 409) |
| `GET`, `PUT`, `PATCH`, `DELETE /api/sigma/rules/{id}` | One rule; replace its text; `{ enabled }` (409 for a rule Nik cannot run); delete (409 for a rule of a pack) |
| `POST /api/sigma/rules/{id}/reset` | Give back the text of a pack to a rule that was changed (409 when it was not) |
| `POST /api/sigma/rules/bulk` | `{ enabled, ids }` or `{ enabled, filters }` |
| `POST /api/sigma/rules/recheck` | 202. Have the worker check every rule again |

The text of a rule is read by the worker, never by the backend: a rule that is not YAML Nik can read, or too large, answers 400 with `errors`. Without the worker the routes that need it answer 503.

## What 7.0 removed from the API

- `keywords` in `GET /api/settings` (`PUT` ignores it), and the list of suspicious keywords.
- `data.eventlogs`, `data.endpoint`, `data.browser` and `data.commands` of an incident: they are emptied. A `PATCH` that writes them is moved to the tables.
- `detections` in the request of the PDF report: the server reads them.

## Uploads

`POST /api/incidents/{id}/upload` takes a multipart file plus query parameters that route it to the right parser. Since 7.0 the server **keeps the file as it was given** and has the forensics worker read it; the records are in [Host evidence](#host-evidence), not in the incident document. A file over [`ARTIFACT_MAX_MB`](configuration.md#ARTIFACT_MAX_MB) (500) is refused with 413; for larger files, and for a file whose section you do not know, use [the uploads in parts](#uploads-in-parts).

```sh
# Browser history (Chromium History SQLite)
curl -H "X-API-Key: $KEY" -F file=@History \
  "https://localhost:8443/api/incidents/$ID/upload?tab=browser&browser=chrome&source=history"

# Shell history
curl -H "X-API-Key: $KEY" -F file=@.bash_history \
  "https://localhost:8443/api/incidents/$ID/upload?tab=commands&shell=bash"

# Endpoint artifact (a cron file)
curl -H "X-API-Key: $KEY" -F file=@crontab \
  "https://localhost:8443/api/incidents/$ID/upload?tab=endpoint&category=persistence&source=cron"

# Windows event log, parsed in the background
curl -H "X-API-Key: $KEY" -F file=@Security.evtx \
  "https://localhost:8443/api/incidents/$ID/upload?tab=eventlogs&async=true"
```

| `tab` | Needs |
| --- | --- |
| `browser` | `browser` (`chrome`, `firefox`, `edge`, `brave`, `opera`, `safari`) and `source` (`history`, `bookmarks`, `shortcuts`, `places`; Safari: `history`, `downloads`, `bookmarks`); optional `profile` (default `Default`) |
| `commands` | `shell` (`bash`, `zsh`, `fish`, `powershell`) |
| `endpoint` | `category` (`execution`, `persistence`, `fileaccess`, `usb`) and `source` |
| `eventlogs` | Nothing: the channel comes from the `.evtx` file |

The answer is `{ target, rows, format, sourceId, read, kept, duplicates, skipped, alreadyImported }`: `read` is `complete` or `partial` (the parse report of the source says what was not read), and a file the incident already holds is not read again (`alreadyImported`). A file that could not be read at all is answered 400 with the reason. With `async=true` the call answers 202 `{ jobId }` at once. A job cut by a restart ends in error with a sentence asking to upload the file again.

## Webhooks

An admin subscribes an address with `POST /api/webhooks`. Each delivery is signed with HMAC-SHA256 in `X-Nik-Signature`. Events: `incident.created`, `incident.updated`, `incident.deleted`, `note.added`, `upload.completed`, `ioc.watch_hit`, `mail.analysed`, `file.analysed`, `code.analysed`, `capabilities.analysed`, `capture.analysed`, `url.analysed`, `ioc.verdict_changed`, `storage.low`, `sla.breached`, `artifact.expiring`, `artifact.expired`. See [Events](events.md).

!!! warning
    A webhook sends what the event holds (senders, subjects, file names) to the address an admin gave, without the checks a playbook's nodes go through. Subscribe only addresses you trust with that.

## Related

- [Query language](query-language.md) — the `q` of every list
- [Events](events.md) — what webhooks and triggers carry
- [Security](security.md#accounts-sessions-and-the-audit-log) — how accounts and keys are protected
- [Accounts, roles and sign-in](../guide/accounts.md) — making keys in the app
- [Act on many at once](../guide/bulk.md)
- [Host evidence](../guide/host.md) — the screens these routes serve
- [Detection and rules](../guide/detection.md) — Sigma rules in the app
