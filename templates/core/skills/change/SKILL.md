---
name: change
description: Run one IT operations change through the cab-of-one lifecycle - terminal intake by the person, impact analysis, plan, tier, snapshot, adversarial review, human approval, execution, re-read verification and record. Use whenever a tenant or admin write is needed, or when the guard says No open change.
---

# /change

You are the main session, the only one that runs writes. Follow the steps in order. Each gate is checked by the guard or by `cab`, not by you. When one refuses, report its message and the next step it names. Do not route around it. If a `cab` subcommand is missing or fails, stop and tell the person.

`cab` is the pinned CLI `.claude/hooks/cab/cab`, not a command on the PATH. Run it from the project root with exactly that path and the change ID, as written below. The guard accepts no other form. The person runs their commands with the same path in their own terminal.

## 1. Open the change

- `.claude/hooks/cab/cab new CHG-NNNN <slug>` opens `changes/CHG-NNNN-<slug>/` and makes it the active change. Only one change can be open.
- Before planning, read with the `readonly-probes` skill.

## 2. Intake (main session)

- Use the `change-intake` skill. Ask the person to run `.claude/hooks/cab/cab intake CHG-NNNN` in their own terminal, from the project folder, then wait until they say it has finished. You never run, wrap or imitate it.
- Never write `intake.md` yourself. `AskUserQuestion` records questions, not answers, so a conversation never counts as interview evidence. A file you write also blocks the person's `cab intake`, which never overwrites one.
- While you wait, you may enumerate targets and draft. Do not run `cab plan check` until the intake has finished. `cab plan check` requires interview evidence linked to this change.
- `.claude/hooks/cab/cab intake CHG-NNNN --from-file PATH` is for headless tests only. It is recorded as a fixture, never as a person's answers.

## 3. Targets and impact

- Enumerate the targets with read-only probes. Write `targets.csv` yourself: the header `target`, then one immutable `kind/ID` per line (for example `users/u-1042`). Use no display names and no filters.
- For `normal` and `critical` work, or whenever dependents are unclear, start the `impact-analyst` subagent with the change ID. Save its report as `impact.md`.

## 4. Plan

- Start the `runbook-author` subagent with the change ID. It writes `change.toml` and `plan.md` only.
- Run `.claude/hooks/cab/cab plan check CHG-NNNN`. It validates the files, records the tier and fixes the plan hash over `change.toml`, `plan.md` and `targets.csv`.
- **Plan hash invalidation:** any later edit to those three files voids the check, the review, any acknowledgement, the approval and the snapshot. After an edit, run `.claude/hooks/cab/cab plan check CHG-NNNN` again and redo everything after it.

## 5. Tier

Use the `tiering` skill. The guard computes the effective tier as the highest of the three answers, the standard-change catalogue and the command-pattern floor. An unknown or unreadable admin command counts as a write, at least `normal`. A tier you write down never lowers it.

| tier | needs |
|---|---|
| standard | an enabled catalogue entry that matches the exact command, targets and state scope; plan, snapshot, verify, record |
| normal | plan, snapshot, impact analysis, safety review, a person's approval, verify and record |
| critical | all normal requirements, plus first-unit-first execution |

If the targets are not enumerated, nothing runs at any tier.

## 6. Snapshot (every tier)

`.claude/hooks/cab/cab snapshot CHG-NNNN` records every planned target before the first write. The guard refuses writes without a snapshot bound to the current plan hash and target list. If you retake the snapshot after a review, expect to redo the review and the approval.

## 7. Review (normal, critical)

- Start the `safety-reviewer` subagent with the change ID only. A hook records its verdict and the plan hash at the start and end of the review.
- On `BLOCK`, fix the plan through `runbook-author`, run `.claude/hooks/cab/cab plan check CHG-NNNN` again, then `.claude/hooks/cab/cab snapshot CHG-NNNN` again (the new plan hash voids the old snapshot, and review needs a current one), and only then start a fresh `safety-reviewer`.
- On `PASS_WITH_CONDITIONS`, a person confirms the conditions with `cab ack` (`.claude/hooks/cab/cab ack CHG-NNNN`) in their own terminal.

## 8. Approval (normal, critical)

Ask the person to run `.claude/hooks/cab/cab approve CHG-NNNN` in their own terminal. You never run, wrap (`script`, `expect`, Python `pty`) or imitate it. Approval binds the plan hash, the review and the tier, and it expires. If it expires or the plan changes, ask again.

## 9. Execute

- Run each write exactly as planned. Use step commands byte for byte. Use only targets in `targets.csv` and only the tenant scope in `change.toml`. Run one write at a time.
- **First unit first:** for a `critical` change with more than one target, the first write covers one target only. Run `.claude/hooks/cab/cab verify CHG-NNNN` and get PASS for it before the next write.
- **First failure stops:** a failed or unknown write halts the change. Report it. Only a person's `cab resume` (`.claude/hooks/cab/cab resume CHG-NNNN`) continues.

## 10. Verify

- Run `.claude/hooks/cab/cab verify CHG-NNNN` after writes. For criteria that need judgement, start the `verifier` subagent.
- Only PASS is success. FAIL means a person decides whether to roll back or fix forward. UNMEASURED is recorded with the exact command a person must run. It is never PASS.
- A failed or unknown write is still verification debt for its targets.
- Do not end your turn with unverified writes. If a write truly cannot be measured, record UNMEASURED with the command instead.

## 11. Record and close

- First write down every extra re-read that `cab verify` did not record: `verifier` results and any read-only command you ran after the writes. Put them in `rereads.md` in the change folder, one entry each with the exact command, when it ran and the fields it showed. Leave out secrets and full output. If there were none, write `none`.
- Start the `recorder` subagent. It writes `record.md` from the artifacts. Wait until it has finished and returned before you run close. Do not run it in the background alongside close.
- `.claude/hooks/cab/cab close CHG-NNNN` closes successfully only when every written target has PASS. FAIL leaves the change failed, and UNMEASURED leaves it open-unverified. Report either one to the person as it is.
- On success, `cab close` adds or refreshes a close record block in `record.md`, between two marker lines. The block lists the tier, the review and any acknowledgement, the approval, each target's PASS evidence and the close sequence. It keeps the text outside the markers as written. If close reports `record_invalid`, `record_unsafe` or `record_changed`, the change is closed but not finished. Fix `record.md` as the message says, then run `.claude/hooks/cab/cab close CHG-NNNN` again.
