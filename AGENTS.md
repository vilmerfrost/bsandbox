# bsandbox engineering

Use Blood 0.0.28. Before editing, run `blood guide`, `blood guide std`,
`blood guide packages`, `blood guide ffi`, `blood guide list`, `blood show` on
the affected symbols and `blood map --hotspots`.

- Keep policy and test logic in Blood. Keep each function at or below 450 lines.
  Keep the target-scoped C11 shim at or below 200 lines. Use only system libraries.
- Keep host provisioning in main and tests. Keep bsafe 0.4.0 at Fs only.
  Reuse one CompiledFence across the root walk. Check the broker path and
  parent with the same default policy. Keep exact exceptions separate.
- Reject ambiguous input. Never fall back to an unrestricted process. Preserve explicit
  denials across canonicalization, parent grants, secret exceptions and brokered opens.
- Keep fixtures disposable. Count a negative probe only when the program reports
  EPERM or EACCES. A failed launch cannot prove enforcement.
- Keep permission errors distinct from missing or invalid entries.
  Use inherited restrictions only to explain a denial. Test nested inspection
  and setup with the kill switch off. Require exit 78 and no command marker.
  Only the child sets its process group before exec. A concurrent parent
  setpgid can race on Darwin. Accept EPERM only for an already correct group.
- In 1.2.0, preserve read-only ancestors, full credential paths and explicit
  denials, including dangling names and `/dev/null`. Keep `--allow-secret` and
  TOML exceptions on the same validation path. Test JSON errors separately
  from real child exits. Keep the Linux listener probe separate from base availability.
  Check Landlock ABI >= 3 and seccomp. Compare unrestricted, allowed and
  denied operations on the same disposable file and live loopback port.
- Wait on kqueue or pidfd events. Reset interruption and broker state for each run.
  Preserve the received signal and the child status across private temp cleanup.
- Update the README, example, CLI help and relevant comments with behavior changes.
  Keep credentials, personal paths and private identifiers out of the repository.
  Leave the license unchanged.

Run the verification commands in README.md on macOS arm64 and Linux x86-64.
Check `doctor --json`, system-only linkage with `otool -L` or `ldd`, a clean
privacy scan, zero lint findings and zero scan hazards. Report timings separately
from correctness results.
