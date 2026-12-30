# MAGI

Have [MAGI](https://github.com/n36l3c7/MAGI), a knowledge engine for security teams, analyse an incident from a playbook, and let its language model work on Nik with a person's approval for every change.

!!! note "You need"
    The permission `content.manage` to install the pack and to add an instance of its connector (**Admin**), and in MAGI `integrations.manage`.

## Both directions

| Direction | How | Who holds the key |
| --- | --- | --- |
| **MAGI works on Nik** | MAGI reads Nik's API description and offers its operations to the model as tools: reading incidents, writing notes… | MAGI, a key of Nik |
| **A playbook asks MAGI** | The blocks of the **MAGI** pack start a session on an incident and read its answer and verdict | Nik, a key of MAGI |

Each works without the other.

What MAGI needs from Nik is in [The API as tools](../reference/api.md#the-api-as-tools): the description of every operation, and the headers by which its changes are marked in the audit log with who asked and who approved. MAGI percent-encodes the values of those headers; Nik decodes them, so the audit log shows the names as they are written, accents included. An incident always states its `tlp` and its `web_url`; MAGI reads the incident again before each question and each step, so a TLP raised in Nik counts at once.

To read a screen, MAGI asks for its [view for a language model](../reference/model-view.md): the incident, its War Room, its evidence, an analysis, a run, each as one document with its TLP and with the text that came from outside marked as such.

## Set it up

1. In Nik, create an [API key](accounts.md#api-keys) for MAGI (for example `magi`) with the role `analyst`, not an administrator. A key is not an account: in the audit log its work is `api:magi`, and `GET /api/auth/me` tells MAGI so.
2. In MAGI, set up the Nik integration with Nik's address and that key, and switch on the operations the model may use.
3. In MAGI, for playbooks: choose a service user and create a key of it with the single scope `integrations.nik.sessions`; set `MAGI_PUBLIC_URL`.
4. In Nik, install the **MAGI** pack ([Content packs](packs.md)), then add an instance of the connector under **Settings › Connectors** with MAGI's address and, in the field **API key of the MAGI service user (scope integrations.nik.sessions)**, the key of step 3, and press **Test**.

Also needed in MAGI:

- A default provider and model on the Nik integration, or `provider` and `model` given to `magi.start-session`; without either MAGI answers 422.
- A provider the TLP policy admits for the incident: one it does not admit is refused with 409.
- `MAGI_PUBLIC_URL` set to the address people open MAGI at: the session links are built from it.

The permissions of the service user and the limits of MAGI are in the README of the connector, shown with it under **Settings › Connectors**.

## The blocks

| Block | What it does |
| --- | --- |
| `magi.start-session` | A session on an incident with its first question; answers at once |
| `magi.ask` | Another question in that session |
| `magi.wait-for-answer` | Waits for the answer, an hour at most; fails when the run failed, and ends with `status` `stopped` and a `message` when it was stopped |
| `magi.get-run` | How a run goes now |
| `magi.stop-run` | Stops a run |
| `magi.answer-question` | Replies to a question the model asked |

A start and the wait for its answer:

| Node | Argument | Value |
| --- | --- | --- |
| `start` (`magi.start-session`) | `incident_id` | `{{ trigger.incident.id }}` |
| | `question` | `What happened, and what is the scope?` |
| | `playbook_run_id` | `{{ run.id }}` |
| | `playbook_step_id` | `start` |
| `answer` (`magi.wait-for-answer`) | `run_id` | `{{ start.run_id }}` |

The steps after read `{{ answer.answer }}` (Markdown), `{{ answer.verdict }}`, `{{ answer.tlp }}` and `{{ start.session_url }}`. `playbook_step_id` must differ for each turn of a loop: the same run and step are the same question, sent again safely.

!!! warning "Names of the incident"
    Sending the incident's name (`title`) or its owner (`assignee`) needs those [classes of data](playbooks.md) opened for the playbook, for the commands after the start as well. MAGI reads the incident itself: the id is enough.

## The playbook of the pack

**MAGI analysis of a serious incident** arrives off. It runs on a new incident of high or critical severity, or by hand.

1. MAGI is asked for what happened, the scope, the verdict and a safe remediation, and goes on by itself.
2. Its answer becomes a note on the incident, headed by its TLP and the link to the session.
3. On an incident that has no verdict yet, MAGI's verdict and confidence are written in its [verdict fields](incidents.md); one that somebody gave is left as it is. These two nodes need Nik 7.5: on an older one the playbook stays a draft.
4. Then, by the verdict:

    | Verdict | What happens |
    | --- | --- |
    | **False positive**, confidence 80 or more | An approval **Close as false positive?**; approved, a task to record the close reason, then the incident is closed |
    | **True positive** | The severity is raised when MAGI rates it higher, never lowered; a task to review the remediation |
    | Anything else, or a run that failed or was stopped | A task **Review MAGI's analysis** |

The TLP of the run is written in the note only: the playbook does not set the incident's.

## TLP

The `tlp` of a run is the strictest of the incident's and of everything the answer was built from, the documents of MAGI included: it can be stricter than the incident's. The note of the sample playbook states it and does not change the incident's. Respect it wherever you send the answer on.

## Who approves what

| Change | Who approves |
| --- | --- |
| MAGI writing to Nik (a note, a status…) | A person, in MAGI |
| A playbook starting or asking a session | Nobody: it changes nothing in Nik |
| `magi.answer-question` | Never an approval: it chooses an option or writes text, and MAGI tells the model that no person replied |

A run that says `waiting` waits for a person in MAGI, and goes on by itself after that.

## Limits

- A wait lasts an hour at most; chain a second one for longer.
- MAGI limits requests and answers at once, and answers 429 past them: the instance is then left alone for 15 minutes. Give the MAGI nodes **Try again**, as the playbook of the pack does.
- A dry run sends nothing to MAGI: the blocks give made-up answers.
- The pack needs MAGI 0.26 or later. It was run against MAGI 0.26 on 2026-12-30: `start-session`, `ask`, `wait-for-answer`, `get-run` and `stop-run`; of `answer-question` only its error answers. Its tests use recorded answers and the connector is still marked as not verified: try it on a test instance first.

## Related

- [Connectors and mirroring](connectors.md)
- [Content packs](packs.md)
- [Playbooks](playbooks.md)
- [API](../reference/api.md)
