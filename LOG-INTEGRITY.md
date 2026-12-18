# Watchkeep Log Integrity

A standalone SHA-256 integrity monitor for known append-only files on macOS and
Linux. It stores checkpoints and alert IDs in a private SQLite database. It
never executes, decodes, displays or transmits log contents. It opens regular
files read-only and passes bytes directly to SHA-256.

## Configure

Use a dedicated, unprivileged monitor account with narrowly scoped read access.
Place the state database in a dedicated mode-0700 directory owned by that
account. Protect the script, the configuration and log parent directories from
other users, and keep them outside the monitored writer's control. Configure
only known files. Use the actual OS file owner UID for each file. The optional
rotation path is for a known rename-and-reopen rotation policy retaining the
original inode. Copy-truncate, immediate compression and rotation that cannot
be matched to the checkpoint will produce alerts.

```json
{
  "security-audit": {
    "path": "/absolute/path/to/security-audit.log",
    "uid": 0,
    "rotated": "/absolute/path/to/security-audit.log.0"
  }
}
```

Inspect the initial logs before enrollment. Use the same arguments in the
scheduler and run `check` at the desired cadence.

```sh
python3 -I log-integrity.py enroll --config logs.json --state private/checkpoints.db
python3 -I log-integrity.py check --config logs.json --state private/checkpoints.db
python3 -I log-integrity.py alerts --config logs.json --state private/checkpoints.db --after 0
```

`check` exits 0 when all configured files pass, 2 when a file has an active
integrity finding, and 1 for a runtime error. Argument errors use argparse's
exit code 2 and emit an error on stderr. Alerts are newline-delimited JSON
containing an ID, UTC timestamp, configured label and reason. Pass the highest
delivered ID as `--after` on each run. Save that cursor only after the existing
notification channel accepts the alerts. Alert metadata can be added to a
Watchkeep digest or delivered separately. No Signal credentials or network
access are required by this script.

## What the alerts mean

- **Truncated or missing:** bytes disappeared or the expected pathname is gone.
- **Previous bytes changed:** the old portion differs, even if the size stayed
  the same or the writer appended additional bytes after the edit.
- **Unverified replacement:** the file was replaced and the previous checkpoint
  could not be matched to an approved rotated file.
- **Read or metadata violation:** the file is unreadable, has an unexpected
  owner, has group/other write permission, or is a symlink, hard link or
  non-regular file.
- **Changed during scan:** no stable snapshot was obtained after three attempts.
  Inspect recurring findings on busy logs and shorten rotation intervals or
  adjust the check schedule before treating them as evidence of tampering.

An unchanged file uses its existing digest if its metadata is unchanged. A
changed file is scanned in bounded memory to verify the existing prefix and
calculate the new checkpoint in one pass. Disk reads still scale with active
log size. Keep active logs small with known rename-based rotation. This is a
periodic check, so a change reversed between scans may go unnoticed.

A valid append proves only that the checked prefix survived. This cannot tell
whether a newly appended line is true or identify its writer. For attribution,
use a separate trusted OS audit source for file writes and process identity,
and forward security logs or signed checkpoints to a receiver that the
monitored host cannot rewrite. Protect the monitor state and alert on a missed
heartbeat there. This program does not watch the internals of macOS Unified
Logging. For that source, use supported OS collection or a protected append-only
export. Keep parsing of log text in the isolated report worker. This tool
receives no commands from log files and has no network client.

## Schedule on macOS

Test `enroll` and `check` manually with disposable logs first. Generate the
LaunchAgent under the dedicated account after enrolling the actual files. It
runs every five minutes by default and stores alert metadata in SQLite.

```sh
mkdir -p "$HOME/Library/LaunchAgents"
python3 -I make-launch-agent.py --config /absolute/path/logs.json \
    --state /absolute/path/private/checkpoints.db \
    > "$HOME/Library/LaunchAgents/org.macwatchkeep.log-integrity.plist"
plutil -lint "$HOME/Library/LaunchAgents/org.macwatchkeep.log-integrity.plist"
launchctl bootstrap "gui/$(id -u)" \
    "$HOME/Library/LaunchAgents/org.macwatchkeep.log-integrity.plist"
```

The user agent requires a logged-in desktop session. For continuous coverage
when nobody is signed in, provision a LaunchDaemon under a dedicated service
account with read-only access to the selected logs and write access to its own
state directory. Verify the job can read the files as that account before
enabling it.

```sh
python3 -B test-log-integrity.py
```
