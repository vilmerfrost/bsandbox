# bsandbox

Follow [AGENTS.md](AGENTS.md) for Blood 0.0.30, the C11 boundary, public
repository hygiene and both operating system gates. See [README.md](README.md)
for policy precedence, platform limits, result semantics and verification.
Keep [example.toml](example.toml) executable when the policy changes.
In 1.2.0, a blocked nested run must report the OS sandbox and exit 78.
Keep ordinary permission errors distinct and never retry without isolation.

Test `--allow-secret` with overlapping denials, read-only parents and the
Linux broker. Preserve the compiled bsafe name checks during root inspection.
Compare file and loopback probes with unrestricted controls. On Linux, check
Landlock ABI, seccomp and the separate listener result in `doctor --json`.
Verify JSON previews, launch errors, supervisor signals and private temp
cleanup on both targets.
