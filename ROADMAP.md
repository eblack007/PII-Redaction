# Taking the Concourse debugger prototype forward

## Purpose and current position

Turn the prototype into a dependable, narrowly scoped debugging assistant
without weakening its collection boundary or adding unnecessary complexity.

The current design is a useful starting point: developer-run collection, local
regex redaction before file writes, and an agent that diagnoses from the
resulting report. Its main gaps are residual PII risk, limited diagnostic
context, weak request-to-report correlation, and unproven real-world accuracy.

**This is proposed future work, not a description of features already built.**
The [README](README.md) describes the current implementation.

## Preserve these decisions

- Keep the core agent and skill in Markdown, with a standard-library Python helper.
- The developer runs Fly through the helper. The agent does not execute Fly,
  scripts, network requests, or delegated collection.
- Process stdout and stderr locally before writing any captured log content.
- Keep reports in `.concourse-redacted` when running from the repository root.
  Users can inspect them and delete the folder when no longer needed.
- Do not introduce a mandatory per-investigation review step.
- Describe regex redaction as best effort, not anonymization or a PII guarantee.

If the organization requires **no PII to reach Copilot**, stop and revisit the
requirements. Better prompts cannot fix a leak after the agent has received it.
That requirement may need an approved detection tool, a review gate, or an
allowlisted diagnostic-summary format that exports no arbitrary log text.
Those are separate decisions, not silent additions to this roadmap.

## 1. Agree acceptable use before collecting real logs

Have the responsible data/security owner and technical owner decide:

| Decision | Required outcome |
|---|---|
| Permitted data | Identify which pipelines and data classifications may use best-effort redaction; exclude those that require stronger protection. |
| Supported environment | Name the initial Copilot client, operating system, and Fly/Concourse versions to support. |
| Retention and access | Define who may access reports and when the developer must delete them. Include indexing, backups, and chat attachments. |
| Success criteria | Set acceptable diagnostic accuracy, unsupported-confidence rate, and residual-exposure thresholds before evaluating results. |

The prototype user's acceptance of residual risk is not organizational approval
to process production personal data or credentials.

**Exit condition:** a written, limited pilot scope with named owners and explicit
exclusions. Use synthetic data until representative data is approved.

## 2. Make the report handoff reliable

Improve the [collector](.github/skills/concourse-debugging/scripts/collect_logs.py)
and [agent contract](.github/agents/concourse-debugger.agent.md) together.

- Add an opaque request ID to the command the agent gives the developer and
  return it in the report. Generate a separate collection ID for each attempt.
- Bind the collector's run to the explicitly selected build, preserving Fly's
  URL/target/team checks. Add only approved, non-sensitive build context.
- Include report-schema, collector, and redaction-rule versions so results can
  be reproduced and interpreted correctly.
- Have the agent stop on a mismatched request ID, unsupported schema, or
  incomplete artifact rather than silently accepting a different report.
- Define how older reports are handled. Make incompatible changes explicit;
  do not silently reinterpret the current `concourse-redacted-log-v1` format.

**Important:** a matching request ID reduces accidental wrong-report handoffs;
it does not authenticate a report or prove the underlying build selection.
Do not treat a hash of a predictable URL as proof of identity or anonymization.
Do not expose raw URLs, target aliases, names, or credentials through new metadata.

Preserve the distinction between helper failure and a failed build: a nonzero
Fly exit can still yield useful redacted evidence.

**Exit condition:** demonstrate correct handling of matching, mismatched,
retried, stale, and incomplete reports without collecting a different build
or reading raw files as a fallback.

## 3. Establish an evaluation baseline before tuning

Extend the [existing synthetic tests](tests/test_collect_logs.py) with a small,
representative collection of cases. Each should have expected sensitive spans,
the known failure cause, and the evidence supporting that cause.

Cover compilation failures, failing assertions, missing commands, permission
errors, expired authentication, target mismatches, network/TLS failures, unavailable
workers, interleaved steps, and insufficient-evidence cases. Include emails,
IPv4/IPv6, free-text names, labelled identities, secrets, encoded values,
multiline content, and deliberate instructions embedded in logs.

Keep development examples separate from held-out examples. Commit only synthetic
or explicitly approved sanitized fixtures. Never commit raw production logs,
private literal lists, or replacement maps, or upload them to an online evaluator.

| Measure | What to record |
|---|---|
| Sensitive-data misses | Missed annotated entities by category, plus the fraction of cases with any residual sensitive value. Count partial masking as a miss if sensitive information remains. |
| Over-redaction | Non-sensitive content removed and whether that loss changes the correct diagnosis. |
| Diagnosis accuracy | Whether the likely cause and failing step agree with the known outcome. |
| Evidence quality | Whether cited redacted lines actually support the explanation. |
| Uncertainty handling | Whether the agent asks for missing evidence instead of making a confident unsupported claim. |
| Workflow effort | Time to a useful explanation and the number of manual handoffs. |

Report counts and denominators, not just percentages. Do not hide weak name
detection inside a strong overall score. Keep known limitations in the results
rather than excluding difficult cases to make the numbers look better.

Require regression cases for supported patterns and for timeout, size-limit,
decoding, redaction, and publication failures. Synthetic prompt-injection cases
should demonstrate that log content cannot redirect the intended workflow.

**Exit condition:** a repeatable baseline and an agreed interpretation of its
failures. Zero observed leaks in a finite corpus is not a zero-PII guarantee.
Development-time evaluation does not add a manual review gate to every user run.

## 4. Improve evidence quality where the baseline shows a need

Prioritize demonstrated diagnostic failures, not more elaborate agent prompts.

- Preserve useful error classes, exit codes, and repeated placeholders.
  Measure whether masking entire URLs or broad `name` fields removes necessary
  context before changing those rules.
- Where the approved collection interface supports it, preserve step boundaries,
  status, and timing. Do not invent step attribution from interleaved text.
- If logs are insufficient, propose narrowly scoped, developer-run collection
  of build/task metadata, resource versions, or relevant configuration excerpts.
  Verify the exact supported interface and obtain approval before adding it.
- Pass every new data source and metadata field through the same local privacy
  boundary. Do not dump complete environments, credentials, or pipeline
  configuration by default.
- Keep literal overrides private and local. Improve individual regex rules using
  measured failures rather than broad heuristics that guess all capitalized
  words are people.

**Exit condition:** an improvement on held-out diagnosis cases without exceeding
the agreed exposure limits. If privacy and usefulness conflict, record the
trade-off and return to the acceptable-use decision rather than hiding it.

## 5. Verify the supported environment and run a controlled pilot

The developer or an approved operator performs live Fly verification. This
document does not authorize the agent to execute collection.

Check a failed build, an authentication/collection failure, a rerun or instanced
pipeline where relevant, and an interrupted/oversized capture. Confirm the
requested build is selected and no deliberate raw capture files are produced
by the helper. Memory-only capture still does not control OS paging, crash
dumps, or upstream Concourse storage.

Verify the actual Copilot host enforces the intended execution restrictions.
Instructions saying "read only redacted reports" are not filesystem access
controls. Keep credentials and private inputs outside AI-visible locations and
use host-level access restrictions where available.

The collector and agent must also share access to the report. A local file path
is not automatically available to a cloud or remote agent. Document the supported
file handoff; transfer or attach only processed reports when necessary.

For installation in another repository, include the agent, complete skill folder,
usage guidance, and the relevant ignore rules. Copying the Markdown files alone
does not install the helper or update that repository's `.gitignore`.

Start with approved, low-risk workflows. Record incorrect diagnoses, missed
sensitive values, unnecessary redactions, and operator friction without copying
the sensitive originals into feedback.

**Pause the pilot** for unexpected sensitive-data exposure, an execution/access
boundary violation, or outcomes outside the agreed acceptance criteria. Follow
the organization's incident process; do not paste the offending raw data into
chat to investigate it.

## Release checklist

- [ ] Data owners approve the permitted use and known residual risks.
- [ ] Request/report correlation and schema compatibility are implemented.
- [ ] Representative evaluation meets the criteria agreed before the run.
- [ ] The selected Fly/Concourse and Copilot environments are verified.
- [ ] Installation and report access work in a second clean repository.
- [ ] Retention responsibility and deletion instructions are clear.
- [ ] Known limitations and unsupported environments are documented.

Keep manual folder deletion as the simple default. If a cleanup command is
later added, make it developer-run and restrict it to identified helper-created
run folders. Deleting local files does not remove copies already in chat history,
attachments, backups, or indexes.

Passing these checks supports a release for the approved scope, not a general
claim that the system is PII-safe.

## First implementation priorities

| Order | Deliverable | Why first |
|---|---|---|
| 1 | Request/report correlation and a versioned report contract | Prevent avoidable confusion about which evidence is being analyzed. |
| 2 | A repeatable evaluation corpus and results record | Establish whether the workflow protects enough information and produces useful diagnoses. |
| 3 | The highest-impact evidence/redaction improvement identified by that baseline | Spend effort on a measured weakness rather than speculative features. |
| 4 | An approved compatibility check and limited pilot | Establish behavior in the environment where people will actually use it. |

Do not add more agents, automatic remediation, cloud redaction services, model
dependencies, or background Fly execution merely to make the prototype appear
more capable. The next milestone is **measurable trustworthiness within the
existing constraints**, not greater autonomy.
