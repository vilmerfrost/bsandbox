# bsandbox engineering

Use Blood 0.0.26. Before editing, run `blood guide`, `blood guide std`,
`blood guide packages`, `blood guide ffi`, `blood guide list`, `blood show` on
the affected symbols and `blood map --hotspots`.

- Keep policy and test logic in Blood. Keep each function at or below 450 lines.
  Keep the target-scoped C11 shim at or below 200 lines. Use only system libraries.
- Keep host provisioning in main and tests. Preserve the bsafe revision and its Fs grant.
- Reject ambiguous input. Never fall back to an unrestricted process. Preserve explicit
  denials across canonicalization, parent grants, secret exceptions and brokered opens.
- Keep fixtures disposable. Count a negative probe only when the program reports
  EPERM or EACCES. A failed launch cannot prove enforcement.
- Update the README, example, CLI help and relevant comments with behavior changes.
  Keep credentials, personal paths and private identifiers out of the repository.
  Leave the license unchanged.

Run the verification commands in README.md on macOS arm64 and Linux x86-64.
Check `doctor --json`, system-only linkage with `otool -L` or `ldd`, a clean
privacy scan, zero lint findings and zero scan hazards. Report timings separately
from correctness results.
