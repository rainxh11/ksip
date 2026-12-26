# Source and local adaptations

- Source: https://github.com/AndrewK404/autoresearch-v2
- Pinned revision: `435f610e425e565c565a89c06195bc560d134695`
- Retrieved: 2026-12-26 using the Codex skill-installer download workflow.
- License: upstream MIT notice retained verbatim in `LICENSE`.
- Included upstream sources: `SKILL.md` and the three setup/interview/file-layout
  references. Their experiment, research-only, frozen-contract and evidence loops
  remain, with the changes below. This is a customized copy, not an upstream release.

## Adaptations

- Added the central model policy requested by the user, including bounded
  concurrency, default capable workers and strictly gated expensive escalation.
- Adapted host-specific agent/question APIs for Codex and compatible hosts.
- Resolved generic worktree defaults against host current-branch requirements;
  preserve unrelated edits and use explicit file ownership for implementation.
- Removed the research-only fourth-worker default and mandatory minimum workers.
- Replaced mandatory busywork and private-deliberation logging with useful work,
  event-driven waits and concise evidence-based decision summaries.
- Apply host cancellation, commit/progress, container cleanup and sample rules.
  The canceled PACS RAM staging/work-buffer benchmark remains prohibited.
- Use supported secret-entry controls; avoid a duplicate contract approval.
- Replaced the upstream marketing README with portable installation instructions.
- Excluded marketplace metadata and worked examples/research artifacts. The ZIP
  contains only this skill, references, installation guidance and the MIT notice.

Future upstream updates must be reviewed and reapply these adaptations; blindly
reinstalling upstream would replace the custom policy.
