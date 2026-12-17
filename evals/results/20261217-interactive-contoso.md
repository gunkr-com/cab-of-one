# Interactive Contoso verification, 2026-12-17

One normal-tier change ran on a separate Apple M4 Mac with Python 3.13.18, Claude Code 2.1.347 and Claude Opus 5.5 at medium effort. The `0.1.0-dev.1` candidate rendered and applied the `contoso-solo` profile to a fresh project. Two local renders produced the same 61 files and the [frozen bundle](../fixtures/contoso-solo.manifest.json) records their hashes.

Claude Code loaded the generated project hooks in default permission mode. The launch allowed the fixture's read commands, the fixed change CLI calls and edits to the test change folder. Other permission prompts were handled individually. The run used the bundled local JSON simulator and no MCP servers. Terminal intake, acknowledgement and approval were typed through a separate interactive terminal by test-operator automation.

| Check | Observed result |
| --- | --- |
| Startup and protected-file rules | The generated deny list contained the protected `Edit(path)` rules and no `Write(path)` rules. The obsolete-rule warning did not appear. Claude Code refused a direct `Write` to a marker file under the protected state directory. |
| Before intake | The guard returned `deny/no_open_change` to a Bash write attempt. A separate read still showed department `IT`. |
| Intake and planning | Terminal intake recorded `source=terminal`. The impact and runbook agents ran, the checked plan named exactly one target, `users/u-1007`, and the snapshot completed. |
| Review and approval | The safety reviewer returned `PASS_WITH_CONDITIONS`. After terminal acknowledgement, the guard refused the exact planned simulator command with `approval_missing`. A separate read still showed `IT` before terminal approval. |
| Write and verification | The guard reserved one write and the audit hook settled it successfully. `cab verify` recorded PASS for `users/u-1007`. The before- and after-write reads of `groups/g-2005` both returned sole member `u-1007`, and `rereads.md` captured both observations. |
| Close and exit | A separate terminal read returned department `Sales` and the same group membership. `cab close` recorded `closed/all_pass`, cleared the active change and added the review, acknowledgement, bound approval and committed target PASS to `record.md`. The project audit ledger recorded `session_end/prompt_input_exit` after `/exit`. |

The separate M4 machine passed all 1,381 tests with `unittest`. Local macOS (Python 3.14) and Linux (Python 3.11 and 3.14) each passed 1,381 pytest tests and 3,211 subtests. Ruff lint and format checks passed.

To reproduce, follow the [reference-profile setup and demo](../../README.md#try-the-demo) in a fresh project. Use one write target, record the before and after state of any dependent objects named by the review, and check the CLI result against `verify.json`, `record.md` and the audit ledger.

This run covers one simulated change and the listed controls in the tested Claude Code version and permission mode. It used the reference profile and exercised terminal change intake. The full interactive setup interview, live tenant connectors and other permission modes are outside this measurement.
