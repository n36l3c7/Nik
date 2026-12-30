# MAGI

[MAGI](https://github.com/n36l3c7/MAGI) is a knowledge engine for security
teams: a language model that searches your documents, reads an incident of
Nik and answers about it. This connector lets a playbook ask it: start a
session on an incident, wait for the answer and the verdict, ask again.

The other direction, MAGI reading and changing Nik, needs no connector: MAGI
calls Nik's API with a key of Nik.

## Set it up

In Nik, for MAGI to work on incidents: create an account for it (for example
`magi`, with the role `analyst`; not an administrator) and an API key of that
account.

In MAGI, with the permission `integrations.manage`:

1. In the Nik integration give the address of Nik (HTTPS) and that key,
   choose the TLP of the data of Nik, test, refresh the operations and switch
   on those the model may use (all are off at first).
2. For playbooks choose a **service user**, a MAGI account made for this. It
   needs `sessions.use`, `documents.read_shared`, `api_keys.use`,
   `integrations.nik.use`, `integrations.nik.write` and
   `integrations.nik.sessions`.
3. Create an API key of the service user with the single scope
   `integrations.nik.sessions`.
4. Set `MAGI_PUBLIC_URL`, the address in the links MAGI gives back. Raise
   `MAGI_CHAT_MAX_STREAMS_PER_USER` (3 by default) when more playbook runs
   than that ask at once: a run that waits for a person counts.

In Nik, **Settings › Connectors**: add an instance of this connector with the
address of MAGI (without a path) and, in the field **API key of the MAGI
service user (scope integrations.nik.sessions)** (the secret `token` in the
API of the instances), the key of the service user. **Test**
asks MAGI who the key is; it succeeds when what answers is MAGI, also when
the integration is off there.

MAGI needs a model to answer with: a default provider and model on the Nik
integration, or `provider` and `model` given to `start-session`; without
either it answers 422. An incident whose TLP does not admit the chosen
provider is refused with 409: that is the TLP policy of MAGI, so choose a
provider it admits. The session links are built from `MAGI_PUBLIC_URL`, which
must be the address people open MAGI at.

## Commands

| Command | What it does |
| --- | --- |
| `start-session` | A session about an incident, with its first question. Answers at once. |
| `ask` | Another question in a session a playbook started. |
| `wait-for-answer` | Looks every 15 seconds until the run is `done` or `stopped`, for an hour at most. Fails when it is `failed`. |
| `get-run` | The same outputs, now, without waiting. |
| `stop-run` | Stops a run. One that ended stays as it is. |
| `answer-question` | Replies to a question of the model, with `option` (from 0) or `text`. |

None of them asks a person in Nik before it runs. In a dry run none of them
is sent: each gives a made-up sample.

`playbook_run_id` (`{{ run.id }}`) and `playbook_step_id` (a name of the step,
different at each turn of a loop) make a start or a question the same one:
sent again, it gives back the first session (`created` is false). The same two
with anything else changed are refused (`request_conflict`).

`title` and `assignee` are names of an incident and of a person: the data
guard holds them until an admin opens **Incident names and tickets** and
**Internal names and addresses** in the playbook's settings. What a command
gives back is of the same classes as what it was given, so the commands after
it are judged alike. MAGI reads the incident itself, so they can be left out.

## What a run gives

| Output | |
| --- | --- |
| `status` | `running`, `waiting`, `done`, `failed` or `stopped` |
| `answer` | Markdown, once the run is done |
| `verdict` | `false_positive`, `undetermined`, `true_positive`, or empty |
| `verdict_confidence` | 0 to 100 |
| `severity` | `low`, `medium`, `high`, `critical`, or empty |
| `tlp` | `clear`, `green`, `amber`, `amber+strict` or `red` |
| `pending` | What the run waits for: `{call_id, kind, title, question, expires_at}` |
| `withheld` | The answer was made from material the service user may no longer read |
| `limit_reached`, `error` | A limit that ended the run · why it failed |
| `message` | Says that the run was stopped; empty otherwise |
| `steps`, `session_id`, `session_url` | Steps taken so far · the session |

`waiting` means a person has to act in MAGI: approve a change
(`pending[].kind` is `confirmation`) or answer a question (`answer`). The run
then goes on by itself, so keep waiting. A playbook can answer a question,
never approve a change, and MAGI tells the model that no person replied.

`tlp` is the strictest of the incident's and of everything the answer was
built from: what you write of the answer elsewhere has it.

## Limits

- MAGI takes 240 requests a minute of a key, 20 of them questions, and a
  limited number of answers at once. Past that it answers 429. Nik then
  leaves the instance alone for 15 minutes, whatever `Retry-After` says: give
  the node **Try again**, and it waits and goes on.
- A wait lasts an hour at most. For longer, follow it with a second
  `wait-for-answer` on the same run from the `error` port of the first.
- Leave **keep an answer** off in the instance: a kept answer would be given
  back instead of asking how a run goes.

## What was tried

Needs MAGI 0.26 or later. Run against MAGI 0.26 on 2026-12-30: `start-session`,
`ask`, `wait-for-answer`, `get-run` and `stop-run`; of `answer-question` only
its error answers. Its tests use recorded answers, and the connector still says
`verified: false`.
