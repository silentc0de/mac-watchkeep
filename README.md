# Mac Watchkeep

**A transparent macOS security watcher with restart-aware, 12-hour Signal digests.**

Mac Watchkeep samples a Mac you administer, writes structured security observations to private local storage, and optionally sends a bounded JSON Lines digest through an existing Signal account. A single, visible launchd job supervises the monitor. Its stable identity makes the service easier to inventory, audit, and troubleshoot.

## What it observes

| Source | Observations |
| --- | --- |
| macOS Unified Logging | Selected SSH, Screen Sharing, console, sudo, software update, installation, privacy, Gatekeeper, XProtect, and Santa events when available |
| Process and socket samples | Observed process starts, likely outbound connections, first-observed public IPs, and process identifiers reported by sockets but absent from two adjacent process snapshots |
| Integrity snapshots | Changes to selected SSH and firewall files, launchd directories, active PF rules, the Application Firewall state, and Santa extension status |
| Resources | Configurable per-process CPU and memory thresholds and system free-memory pressure |

Events contain metadata. The collector excludes raw command arguments, packet payloads, log messages, and credentials. Report attachments can still contain process names and IP addresses. Share them only with your intended recipient. An unfamiliar IP or a process-view discrepancy is a lead to investigate.

## Quick start

1. Use macOS with a root-owned Python 3.9+ interpreter. Download and review this source in a trusted directory.
2. Run the onboarding wizard.

   ```sh
   sudo /usr/bin/python3 onboard.py
   ```

   Substitute the absolute path to your root-owned interpreter if needed. The wizard sets sampling, reporting, thresholds, retention, watched paths, and optional Signal settings. It builds defaults from macOS system locations and stores all personal settings outside the repository.

3. Confirm the job is present.

   ```sh
   sudo launchctl print system/org.macwatchkeep.observer
   ```

By default it samples **every 60 seconds**, creates a report **every 12 hours**, and keeps local records for up to **90 days**, subject to a **256 MiB** cap. The launchd job runs once per interval, so each sample may have a new PID. The label and executable name are stable.

## Signal setup

The wizard uses an existing, authorized **signal-cli** account and an unprivileged sending user. Install signal-cli and register or link your account separately. Enter the sender number, recipient username, client path, and profile location when prompted. Leave Signal disabled to produce local reports only.

The wizard prints an optional test command. It sends one **synthetic** record with an attachment. Signal acceptance does not establish that the recipient read the message. Your firewall must permit the configured sender to reach Signal, including its attachment service. The watcher does not change firewall rules or open ports.

Signal receives a readable summary in the body and sanitized JSON Lines in the attachment. The report filter runs as an unprivileged subprocess with network and filesystem writes denied. It parses JSON as data, accepts only known fields, and holds back records containing suspicious constructs. This reduces exposure; it does not prove the underlying machine or message is safe. If the sandbox or filter fails, no digest is sent. The filter requires macOS `sandbox-exec` and `/usr/bin/python3`.

The sender saves its checkpoint **before** submitting a report. If it crashes or delivery is uncertain, the report stays local and is not retried automatically. This prevents automatic duplicate sends at the cost of a possible missed alert. A digest includes up to 3,000 recent records.

## Limits and maintenance

- Polling can miss activity between samples, including brief processes, transient TCP connections, and unconnected UDP traffic. Comparing visibility across APIs is a cross-check and cannot reveal everything hidden by a compromised OS.
- Santa must be installed, approved in System Settings, and granted Full Disk Access separately. Coverage depends on what Santa emits into Unified Logging and on macOS log visibility. KnockKnock is an independent on-demand inventory, not a source of live events in v1.
- A remote-only Mac still needs a verified recovery route. Keep monitoring visible so its absence can be detected independently. This service does not block processes, modify firewall rules, or disguise its identity.
- To stop monitoring, use `sudo launchctl bootout system/org.macwatchkeep.observer`. Keep the configuration, local reports, and cursor when reinstalling or investigating an incident.

## Roadmap

**v2 is planned after the release of AEGIS monitoring for Linux and macOS.** The v1 release runs independently.
