# bsandbox

Follow [AGENTS.md](AGENTS.md) for Blood 0.0.26, the C11 boundary, public
repository hygiene and both operating system gates. See [README.md](README.md)
for policy precedence, platform limits, result semantics and verification.
Keep [example.toml](example.toml) executable when the policy changes.
In 1.0.2, a blocked nested run must report the OS sandbox and exit 78.
Keep ordinary permission errors distinct and never retry without isolation.

Test `--allow-secret` with overlapping denials, read-only parents and the
Linux broker. Verify JSON previews, launch errors, doctor capabilities,
supervisor signals and private temp cleanup on both targets.
