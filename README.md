# bsandbox

Run a command with filesystem and network restrictions on macOS arm64 or Linux x86-64.
The CLI, TOML parser, policy compiler and tests use Blood 0.0.28. A small C11 shim
calls the operating system. The executable needs only system libraries.

## Start here

Use this instead of raw sandbox-exec / uncontained commands.

```sh
bsandbox run --env-clean --timeout 2s -- /usr/bin/true
```

Use `--help` alone or after `run`, `check`, `doctor` or `torture-check`.
`bsandbox --version` prints `bsandbox 1.2.0`.

Build with Blood 0.0.28 and Clang. Use the checked-in dependency lock.

```sh
blood pkg fetch
blood build --release
./bsandbox doctor --json
./bsandbox check --policy example.toml --show-profile
./bsandbox run --policy example.toml -- /bin/sh -c 'echo ok > "$TMPDIR/result"'
./bsandbox run --env-clean --timeout 2s --json -- /usr/bin/true
```

For untrusted work, start with a small, isolated directory. Grant only the inputs
and output directory the program needs. This example leaves the input read-only.

```sh
mkdir -p input output
./bsandbox run --ro input --rw output --deny output/hooks --no-net \
  --env-clean -- /bin/sh -c 'echo result > output/report'
```

## Policy

Use a flat TOML table. [example.toml](example.toml) lists all fields.
The CLI appends to lists and overrides scalar settings. Unknown keys, wrong
types, malformed input, unsupported flags and unresolved grants stop the run.
Only `--ro`, `--rw`, `--deny`, `--allow-secret` and `--keep-env` can repeat. Choose at most
one network flag. A single CLI value still overrides the corresponding TOML value.
Use `./` before a relative filename that starts with `--` or equals `-h`.

| TOML | CLI | Default and behavior |
| --- | --- | --- |
| `cwd` | `--cwd DIR` | Current directory. Relative grants and denials resolve here. |
| `rw` | `--rw DIR` | Empty list grants the working directory. An explicit list replaces that default. |
| `ro` | `--ro PATH` | Extra read-only directories or regular files. Read-only takes precedence over writable. |
| `deny` | `--deny PATH` | Block a path and its descendants, including missing names. Overrides every grant. |
| `allow_secret` | `--allow-secret PATH` | Exact existing single-link files exempt from automatic protection inside a grant. |
| `network` | `--no-net`, `--allow-localhost`, `--allow-net` | `"none"` by default, `"localhost"` for outbound loopback TCP, `"all"` for network access. |
| `timeout` | `--timeout 500ms` | No deadline by default. Positive integer with `ms`, `s` or `m`, up to 24 hours. |
| `env_clean` | `--env-clean` | False. When true, set a system PATH and discard other variables. |
| `keep_env` | `--keep-env NAME` | Preserve named variables in clean mode. Repeat to keep more. |
| `private_tmp` | `--private-tmp` | False. Create a per-run writable directory, set TMPDIR and remove it after the run. |

Use `~/` for the caller's home. The policy filename is relative to the caller.
Existing paths are canonicalized, including macOS temporary directory aliases.
Spaces and quotes in paths are supported. Control characters such as newlines
are rejected in policy values and resolved paths.
The filesystem root cannot be a working directory or a user grant.
Writable roots must be directories. A read-only file or secret exception must
be a single-link regular file. For example, `--allow-secret .env.test` exempts
one fixture within an existing grant. A read-only rule still prevents writes,
and an explicit denial always wins. A protected or explicitly denied dangling
symlink keeps its name in the deny list. Access errors still stop inspection.

`check` and `run --dry-run` print the generated plan without launching a command.
`--show-profile` is an alias for `--dry-run`. Use only one. Every `run`
requires `-- COMMAND`, even in preview mode. Arguments after the separator
belong to the child. Use `check` to preview without a command. Linux builds
the printable plan only for previews. Use `--json` for machine-readable
plans or diagnostics. A preview of private temporary storage uses a disposable path.

`check --json` returns the `backend`, `cwd`, `network`, raw `profile`, resolved
`rw`, `ro`, `deny` and `exceptions` lists, `timeout_ms` (zero for no deadline)
and `broker`. The latter is true when Linux needs the broker for file creation
or loopback connections. `doctor --json` reports the CLI `version`, inherited
`restricted` status and `broker_available` alongside backend availability.
On Linux, look for `landlock_abi` of at least 3 and `seccomp: true`.
`available` checks that the base profile installs. Policies that need a broker
also require `broker_available`. That probe installs a notification filter
and duplicates its listener through a pidfd. On macOS, `broker_available`
is false because Seatbelt handles the rules directly.

## Results

By default, the child inherits standard input, output and error. In JSON mode
both child output streams go to stderr. Stdout carries one receipt with
`exit_code`, `elapsed_ms`, `backend`, `timed_out` and `killed_signal`.
Elapsed time includes policy compilation and execution. A signal number of zero
means no terminating signal. If the supervisor receives SIGHUP, SIGINT or
SIGTERM, it reports that original signal and returns 129, 130 or 143.
After a private temp run, cleanup retries with owner access on directories
without following symlinks. Any remaining failure warns on stderr and
preserves the command status.

In JSON mode, input, policy, setup and launch errors produce a single object
with `error`, `exit_code`, `denied` and `restricted` on stdout. A command that
itself returns 78, 126 or 127 still gets a normal receipt. Place `--json`
before `--` to request this behavior.

Normal exit codes pass through unchanged. Signal exits use 128 plus the signal.
A timeout kills the process group and returns 124. Invalid input returns 2.
Usage errors identify the offending input on stderr and show a valid example.
Help and version return 0. Failed torture checks return 1.
An unavailable backend or `BSANDBOX_OFF=1` refuses execution with 78.
Execution failures return 126 or 127. Use `doctor --json` to test enforcement
in the current environment.

If an outer sandbox blocks inspection or setup, the command never starts.
With an active Seatbelt profile or both inherited Linux `NoNewPrivs` and
seccomp, a permission denial returns 78 and reports this on stderr.

```text
bsandbox: already running inside an OS sandbox (nested sandboxing is blocked by the kernel)
```

These indicators alone do not reject a run. Without them, a denied inspection
reports a permissions error and a possible sandbox restriction (exit 2).
Missing or invalid entries remain input errors (exit 2). Setup failures always
return 78. Check the outer policy and access to the requested roots.

## Enforcement and limits

- macOS applies an in-memory Seatbelt profile before exec. The profile denies
  by default and includes path rules and a secret-name regular expression.
  The profile blocks renaming writable ancestors of read-only and denied paths.
  Apple has deprecated the Seatbelt initialization API. Check support on each OS version.
- Linux needs Landlock ABI 3 or newer, no-new-privileges, seccomp filters and
  `close_range`. The filter checks the syscall architecture and restricts
  tracing, mounts, process groups, module loading, BPF, io_uring and network operations.
  Loopback mode and file creation beside exclusions also require seccomp notifications,
  process memory reads and pidfd descriptor duplication by the parent.
  A blocking loopback connect waits for completion or the command deadline.
  Linux waits for child exit on a pidfd and macOS uses a kqueue process event.
- [Landlock grants accumulate](https://docs.kernel.org/userspace-api/landlock.html).
  At an ancestor of an exclusion the compiler grants directory listing and handles
  siblings separately. At these split directories, a supervisor can create ordinary
  files exclusively and [pass their descriptors](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html)
  for `openat`. Reopens require a recorded device and inode. The record buffer is
  64 KiB per invocation. The broker normalizes `./` and repeated separators,
  rejects parent traversal and checks the full credential path. Reads with
  an empty record buffer go straight to Landlock unless they request creation.
  Directory creation, removal, renames and alternative open
  APIs can be more restrictive there. Use a separate output directory for builds.
- At launch, bsandbox compiles the default bsafe 0.4.0 name policy once for
  all user-granted trees. Exact exceptions apply only after path resolution.
  It protects existing credentials, including `.ssh`, `.aws`, `.gnupg`,
  `.env*`, `*.key`, `*.pem`, `.kube/config`, `.docker/config.json` and
  `.config/gh/hosts.yml`. Multiply linked files are excluded.
  Linux rules cover the initial tree. New names in unrestricted writable subtrees
  do not trigger a new scan. Keep other writers out of the tree during setup and execution.
  Explicitly deny sensitive paths that may appear later.
- Installed runtime trees are trusted read-only inputs. These include available
  system binaries, libraries, frameworks, Homebrew, certificate stores and selected
  devices. Both platforms permit redirection to `/dev/null` unless denied.
  With `--allow-net`, Linux includes the available resolver files `/etc/hosts`,
  `/etc/resolv.conf` and `/etc/nsswitch.conf` for reading.
  Use `check` to inspect the exact list. Keep credentials out of these trees.
- The parent closes extra inherited descriptors in the child. Treat standard streams,
  the environment, network services you enable and all writable code as capabilities.
  Use `--env-clean` to avoid passing credentials. The sandbox does not virtualize
  metadata, isolate every IPC channel, cap memory or guarantee containment of
  descendants that leave a process group on macOS. Run as an unprivileged user.

## Local telemetry

`btelemetry` 0.4.0 appends a local JSON line with the tool, a known command
name, project directory name, elapsed time, peak RSS, stdout bytes written
by the CLI, estimated tokens and exit status.
The outcome distinguishes a policy refusal or disabled run (`refused`) from an expired deadline (`timeout`). A child that exits 78 or 124 on its own still counts as `error`. It records no arguments or
output content and sends nothing over the network. The optional variables
`BLOODTOOLS_TELEMETRY_MODEL`, `BLOODTOOLS_TELEMETRY_ACCOUNT` and
`BLOODTOOLS_TELEMETRY_PROVIDER` add validated labels to the local record.
Only the parent records after dispatch. The sandboxed probe skips telemetry.
Direct child output stays on its inherited descriptors and is outside the count.

The log defaults to `$XDG_CACHE_HOME/bloodtools/telemetry.jsonl` or
`~/.cache/bloodtools/telemetry.jsonl`. Set `BLOODTOOLS_TELEMETRY_FILE` to
choose a file. Set `BLOODTOOLS_TELEMETRY=0` or `BLOODTOOLS_NO_TELEMETRY=1`
to disable recording, including in sensitive project directories.

## Verify

```sh
blood check
blood lint
blood test
blood build --release
./bsandbox doctor --json
./bsandbox torture-check --all
bsynth scan --repo . --json
```

The torture suite checks CLI output and exit codes, quoted paths through symlinks,
inherited descriptor cleanup, blocked nested inspection and setup, secret-file
denials, ancestor renames, JSON diagnostics, kernel errno values, a live
loopback listener, supervisor signals, private temp and timeout cleanup in
disposable fixtures. It opens the same file for writing directly, under a
writable grant and under a read-only grant. It connects to the same loopback
listener directly, with networking disabled and with each network grant.
The denial probes require the child to report EPERM or EACCES and exit with
that errno. The suite also checks brokered file creation and reopening.
A one-second idle wait checks for fewer than 400 context switches to catch
millisecond polling. The suite measures 20 launches each
of the version command, bare `/usr/bin/true` and sandboxed `/usr/bin/true` in
an empty directory. Overhead is the difference of the last two means. Seatbelt
initialization and filesystem scanning can exceed 1 ms. Larger grants cost more.

MIT.
