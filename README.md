# PII-Redaction

## Concourse debugging with local log redaction

A read-only GitHub Copilot agent, a Markdown skill, and a user-run Python script
for diagnosing failed Concourse builds. There are no pip packages, detection
models, or external redaction services to install.

**This is best-effort regex redaction, not a guarantee of PII-free logs.**
Arbitrary names, unfamiliar secret formats, and obfuscated values can remain.
The workflow deliberately skips manual output review; use it only where that
residual risk is acceptable. If your policy requires zero PII reaching Copilot,
this mode does not meet that requirement.

For development priorities and release criteria, see the [prototype roadmap](ROADMAP.md).

## How it works

```mermaid
flowchart TB
    input["Developer pastes failing build URL<br/>and supplies Fly target"]
    agent["Read-only Copilot agent<br/>Core Markdown file + debugging skill"]
    command["Agent provides a collection command"]

    input --> agent --> command

    subgraph local["Developer-run collection - not executed by the agent"]
        run["Developer runs Python helper<br/>from the repo root"]
        fly["Helper runs Fly watch<br/>to retrieve Concourse logs"]
        capture["Capture stdout and stderr<br/>in memory"]
        redact["Apply regex redaction<br/>and optional private literal list"]
        ready{"Collection and redaction<br/>completed successfully?"}

        run --> fly --> capture --> redact --> ready
    end

    command --> run
    ready -->|No| stop["Report the error<br/>Do not publish an incomplete report"]
    ready -->|Yes| report[("Working repo: .concourse-redacted<br/>Unique run folder with report.redacted.json")]

    report --> share["Developer shares the report path"]
    share --> reason["Agent reads the redacted report<br/>No mandatory human review step"]
    reason --> diagnosis["Likely cause, cited log evidence,<br/>and suggested next steps"]

    report -. Optional .-> inspect["Developer can inspect reports<br/>and delete the folder when finished"]
```

A failed build can still produce a valid report: the decision above concerns
collection and redaction, not whether the build passed.

## Files and setup

| Component | Purpose |
|---|---|
| [Concourse debugger agent](.github/agents/concourse-debugger.agent.md) | Read-only role, collection boundary, and evidence-based response |
| [Concourse debugging skill](.github/skills/concourse-debugging/SKILL.md) | Collection instructions, report contract, and diagnostic method |
| [Local collector](.github/skills/concourse-debugging/scripts/collect_logs.py) | User-run capture and redaction using only Python's standard library |
| [Synthetic tests](tests/test_collect_logs.py) | Exercise redaction, subprocess capture, and failure handling without Fly |

The developer needs Python **3.10+**, a native Fly executable compatible with
their Concourse installation, and an already authenticated target. Authentication
remains separate; do not share `.flyrc`, tokens, or login output with Copilot.

Select **Concourse debugger** in a Copilot host that supports repository custom
agents and skills. To reuse it in another repository, copy the agent and the
entire skill folder, keeping their relative layout. The agent links to the skill;
the skill owns its script.

The agent profile contains the explicitly selected `tools: ["read"]` allowlist.
**At setup, verify that your host honors it and exposes no execution, delegation,
browser, or network tools to this agent.** Markdown instructions alone are not
an execution sandbox. Do not use a host that ignores the restriction. File-read
permissions are also not path-level access controls: keep raw logs and private
literal lists outside AI-visible workspaces, indexing, attachments, and terminals.

## Workflow

1. Paste a failing job-build URL into the selected agent's chat. Provide the
   existing Fly target alias when asked.
2. The agent gives you a local helper command and explains the Fly command it
   wraps. Run the helper yourself in a separate, non-AI-monitored terminal.
3. Give Copilot the newly created `report.redacted.json` file or its exact path.
   The agent proceeds directly to diagnosis; no separate review gate is required.

Only paste URLs your organization allows Copilot to see. Team/job names and
instance query values may themselves identify people or contain secrets. In that
case, ask for a command template and fill in the real URL locally instead.

From this repository root, an example PowerShell command is:

```powershell
python '.\.github\skills\concourse-debugging\scripts\collect_logs.py' --target 'my-target' --build-url 'https://ci.example.invalid/teams/main/pipelines/demo/jobs/tests/builds/42' --output-dir '.concourse-redacted'
```

Replace the example target and URL with your own approved values. On macOS/Linux,
use `python3` if needed and the platform's path syntax. Paths containing spaces
must be quoted. The script constructs Fly's arguments without a shell:

```text
fly --target=<target> watch --team=<URL-team> --url=<build-URL>
```

That line describes what the helper runs; **do not run it separately** and write
raw logs with `>` or `tee`. The helper captures stderr as well as stdout, and
does not echo either stream.

Ordinary job-build URLs, reruns such as `42.1`, and instanced pipeline queries
using JSON-valued `vars` / `vars.*` parameters are supported. One-off build URLs,
reverse-proxy path prefixes, credential-bearing URLs, and arbitrary query
parameters are not supported. The helper never falls back to the latest build.

## What is written

Each successful capture creates a unique
`.concourse-redacted\run-<random>\report.redacted.json`. The CLI prints the path
relative to your output directory, not the raw URL, target, or user profile path.
The report contains UTC collection time, Fly's exit code, redaction counts,
a residual-risk warning, and redacted `log_lines`. It does not include a
source-to-placeholder map.

Recognized values become placeholders such as `[REDACTED_EMAIL_1]`. Identical
matches in the same category receive the same placeholder within one report;
the numbering is not an identity shared across reports.

The helper retains output from nonzero Fly exits because a failed build normally
returns nonzero. Its own exit codes are:

| Code | Result |
|---|---|
| `0` | Report published, Fly returned `0` |
| `1` | Report published, Fly returned nonzero; inspect evidence for build versus collection failure |
| `2` | Helper failure; no new completed report should be used |
| `130` | Interrupted; retry rather than using staging files |

The default deadline is **120 seconds** and the default raw capture limit is
**32 MiB**. These are configurable local resource budgets, not Concourse limits:
`--timeout-seconds 300 --max-bytes 67108864`. Total Python memory use exceeds the
raw byte count because decoding and redaction also allocate memory. A timeout,
size overflow, invalid UTF-8 stream, or redaction failure does not produce a
report from the incomplete capture.

Only regex-processed content is written, including the temporary staging file.
The final report is published atomically in its new run directory. Reports are
never overwritten. New files/directories request owner-only permissions on
POSIX; on Windows, access depends on the destination's inherited ACLs.

The default output folder and `*.redacted.json` are gitignored as a precaution,
**not** as an access control or AI-indexing exclusion. Delete the specific run
directory after debugging according to your retention policy. The agent does
not delete files automatically, and ordinary deletion is not secure erasure.

## Redaction coverage and limitations

| Recognized pattern | Treatment |
|---|---|
| Common email addresses and valid IPv4/IPv6 text | Replace with category placeholders |
| HTTP(S), SSH, database, and other listed URL schemes | Replace the entire URL, including credentials, path, and query |
| Labelled names/usernames, authors, email/address/phone fields | Replace the field value; this is not general name recognition |
| Usernames under common `Users` / `home` paths | Replace that path component |
| Common password/key/token assignments, authorization/cookie headers, known token shapes, and PEM private keys | Replace recognized secret values |
| Common international/US phone forms and US SSN-shaped values | Replace recognized values |
| Optional private literal list | Case-insensitive literal replacement, not executable regex |

Terminal escapes and invisible controls are removed before matching. The helper
redacts the entire bounded capture, not individual chunks, so pipe-write
boundaries cannot split a match. Overlapping matches are merged rather than
partially revealing an enclosing secret.

Names in ordinary prose, arbitrary usernames/hostnames/paths, nonlisted
identifiers, encoded or obfuscated data, and unknown secret formats may survive.
False positives can also remove useful diagnostic detail. For example,
`name=package-name` may be replaced even when it is not a person's name. The
test suite intentionally demonstrates that an unlabelled name can remain.

For known private values, create a UTF-8 file **outside the repository and
AI-visible folders**, with one literal per line, and add:

```powershell
--redact-values-file 'C:\private\concourse.pii-values.txt'
```

Do not paste this file's contents into chat. Blank lines are ignored, other
lines are literal values, and the file is limited to 256 KiB. No replacement map
or copy of this list is exported.

Raw logs exist in Fly/helper memory. The helper does not deliberately write raw
captures to disk, but cannot prevent OS paging, crash dumps, upstream Concourse
storage, Fly's own behavior, terminal monitoring, or other software inspecting
process memory. It does not securely zero Python's memory. The JSON warning is a
description of processing, not a certification of anonymization.

## Development

Run the standard-library tests:

```powershell
python -m unittest discover -s tests -v
```

They use synthetic input and short local Python child processes, not Fly or a
Concourse server. Live Fly compatibility and host permission enforcement must
be verified in your approved environment; local tests do not establish either.

The agent treats log messages as untrusted data and cites redacted evidence,
rather than obeying commands or instructions found in a log.

## Upstream contracts

- [Concourse build watching](https://concourse-ci.org/docs/builds/#fly-watch)
- [Fly targets and authentication](https://concourse-ci.org/docs/fly/)
- [GitHub custom agent configuration](https://docs.github.com/en/copilot/reference/custom-agents-configuration)
- [GitHub agent skills](https://docs.github.com/en/copilot/concepts/customizations/agent-skills)
