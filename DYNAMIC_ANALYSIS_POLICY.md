# Dynamic Analysis Policy

TTP fuzzes its parsers with **Hypothesis** and with **ClusterFuzzLite/Atheris**. Both run the same properties, in `fuzzing/parsers.py`, on the production code.

## Scope

The fuzzer exercises the following attack surfaces:

- bridge lines
- DNS tool output
- replies of the external Tor check
- the settings snapshot of a session
- serialized diagnostics

## Process for Vulnerabilities Found by the Fuzzer

1. **Triage**: When the fuzzer identifies a crash or a logic error, the issue is assigned a `P1` (Critical) priority in the issue tracker.
2. **Remediation**: A fix for the vulnerability **must** be committed and merged within **7 days** of confirmation.
3. **Verification**: After a fix is applied, the fuzzer **must** run successfully on the updated codebase (running the test suite with a high number of examples, e.g., `max_examples=10000`) to confirm the vulnerability is resolved.
4. **Documentation**: For every confirmed vulnerability, an entry must be added to `CHANGELOG.md` under a "Security" subsection, detailing the issue and the fix.

## Assertions

Python assertions (`assert`) are enabled during all test and fuzzing runs. The `-O` (optimize) flag is **never** used in CI/CD environments to ensure `__debug__` remains `True` and all assertions are active.

## Automation

`.github/workflows/fuzzing.yml` (Hypothesis) and `.github/workflows/clusterfuzzlite.yml` (Atheris) run on pull requests and weekly. This policy applies to the findings of both.
