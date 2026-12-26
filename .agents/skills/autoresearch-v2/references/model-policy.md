# Model policy

This is the central model configuration for this skill and, when referenced by
the host repository's AGENTS.md, that repository. Apply it before every dispatch.
The user may change it explicitly. Installing the skill does not itself change
the running model; use supported session controls and verify their result.

```yaml
MAIN_MODEL: "gpt-6.3-astra"
MAIN_REASONING: "high"

SUBAGENT_MODEL: "gpt-6.1-terra"
SUBAGENT_REASONING: "high"

ESCALATION_MODEL: "gpt-6.1-sol"
ESCALATION_REASONING: "high"

LAST_RESORT_MODEL: "gpt-6.3-astra"
LAST_RESORT_REASONING: ["low", "medium"]

MAX_SUBAGENTS: 3
MAX_EXPERIMENTS: 1
```

## Main and worker responsibilities

- The main thread uses `MAIN_MODEL` / `MAIN_REASONING`. It primarily plans,
  decomposes work, sets acceptance criteria, coordinates, decides escalations,
  reviews evidence and integrates results. Keep its context and output concise.
- Workers use `SUBAGENT_MODEL` / `SUBAGENT_REASONING`. They can implement code
  and tests, run tests, diagnose failures, explore and review within an assigned
  scope. Do not escalate merely because a task involves implementation or tests.
- Use zero workers for trivial work. `MAX_SUBAGENTS` is a ceiling, not a target,
  in both experiment and research-only modes. Count all active descendants,
  reviewers, replacements still running, and escalated workers against it.
- Workers do not spawn children or choose their own escalation. They send a
  concise blocker report to the main thread. Stop or finish a replaced worker
  before launching its replacement; do not duplicate the investigation.
- One background eval process may run alongside workers when authorized and
  resources permit. It is not an extra agent slot. An agent managing an eval
  counts toward `MAX_SUBAGENTS`; research-only mode never gains a fourth slot.

## Escalation gates

1. Start workers at the default settings. The main thread may approve
   `ESCALATION_MODEL` / `ESCALATION_REASONING` when concrete complexity or a
   demonstrated blocker makes the assignment too difficult for that worker.
   Examples include difficult concurrency, unsafe code, architectural ambiguity
   or a debugging attempt that has isolated but not resolved a failure.
2. Use `LAST_RESORT_MODEL` only when a focused attempt with `ESCALATION_MODEL`
   has hit a real wall, and the main thread judges that proceeding requires it.
   Choose `low` first; use `medium` only if `low` is insufficient or the concrete
   difficulty justifies it. Never use high/max reasoning for a last-resort worker.
3. Record the action id, concise blocker, relevant evidence and attempted
   remedies, approved model/effort and bounded objective in the action log.
   Record outcomes and return later routine work to the default worker model.
   Experiment count, novelty targets, a plateau or impatience do not bypass gates.

The main thread's configured reasoning is independent of the last-resort worker
cap. For a host requiring this model family for UI work, keep UI on the main
thread. Delegated UI work must also satisfy the last-resort gate.

## Dispatch and token budget

- Verify available model ids and reasoning controls; explicitly set both.
  Do not silently inherit the main model or a worker preset with max effort.
- Use the native agent tool only when it can honor the required settings.
  In T3 Code, use `orchestrator_capabilities` before `delegate_task` and pass the
  supported `target.model` and `target.options.reasoningEffort`. Use native
  provider tools in other hosts when they support the requested settings.
- Give a focused objective, exclusive file ownership, relevant context,
  acceptance criteria and a concise result format. Do not pass entire logs or
  the full conversation when a short brief and file references suffice.
- Reuse completed evidence. Avoid redundant reviewers, busy polling and keeping
  expensive workers active for routine follow-up. Idle waiting is preferable to
  generating unnecessary analysis merely to keep the main thread occupied.
- If a requested setting cannot be selected, report the limitation and pause
  the affected dispatch. Do not silently substitute a model or reasoning level.
