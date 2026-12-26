# autoresearch-v2 — portable repository skill

Adapted from [AndrewK404/autoresearch-v2](https://github.com/AndrewK404/autoresearch-v2)
at commit `435f610e425e565c565a89c06195bc560d134695`. See `UPSTREAM.md` for
adaptations and `LICENSE` for the retained upstream MIT notice.

## Install in another project

The ZIP contains one `autoresearch-v2/` directory. From the target project root:

```powershell
New-Item -ItemType Directory -Force -Path .agents/skills | Out-Null
Expand-Archive -LiteralPath 'C:\path\to\autoresearch-v2.zip' -DestinationPath .agents/skills
```

On Linux/macOS, extract the same directory into `<project>/.agents/skills/`.
The result must be `.agents/skills/autoresearch-v2/SKILL.md`. Do not overwrite an
existing customized installation without reviewing it first.

The skill is available on the next turn in hosts that discover repository skills.
If the host requires explicit discovery, add this to the target `AGENTS.md`:

```markdown
When requested, load `.agents/skills/autoresearch-v2/SKILL.md`.
Before autoresearch planning or delegation, read and follow its central
`references/model-policy.md`, including model settings and escalation gates.
```

To apply the model policy to all work in the new project, say so explicitly in
that project's `AGENTS.md`, after reconciling any existing model instructions.
The current PACS repository already applies it globally.

## Use

```text
run autoresearch-v2 <task description, context, scope and metric>
```

Installation does not start research or a baseline. Setup collects only missing
information and establishes an approved contract before any run. Host scope,
branch rules, sample protection and user cancellations always take precedence.
No examples, experiment histories, credentials or production data are bundled.

## Model configuration

`references/model-policy.md` is the single configuration source: the main thread
plans and coordinates; capable default workers implement code/tests and run them.
Escalation is main-approved and narrowly scoped. The concurrency ceiling includes
reviewers, descendants and escalated workers in both operating modes.

These instructions do not automatically switch a host's model. Use supported
session controls to select and verify the main model and each worker's settings.
If a requested model/effort cannot be selected, report it and pause affected work.
