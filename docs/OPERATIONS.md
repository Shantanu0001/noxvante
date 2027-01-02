# Operations and response

Use this guide for a first investigation or a controlled deployment of NOXVANTE 1.0.1. Work as an ordinary Linux user. Process only data you have permission to examine. Keep inputs, configuration, reports and audit records in approved private storage outside the checkout.

[First run](#first-run) · [Sensor checks](#sensor-checks) · [Investigation](#investigate-a-review) · [Ongoing monitoring](#ongoing-monitoring) · [Packet capture](#packet-capture) · [Recovery](#audit-and-recovery)

## First run

Download the seven maintainer assets from the [release page](https://github.com/Shantanu0001/noxvante/releases/tag/v1.0.1) into an empty private directory. Verify the signing identity through an independent channel. Follow the [SSH signature and manifest procedure](SUPPLY_CHAIN.md) first. Stop on any failure. The signed manifest covers the named source ZIP, executable, public key, SBOM and release guide.

After successful verification, run this from the asset directory. It assumes `unzip`, Python 3.11+ with SQLite, OpenSSL, Unicode-enabled libpsl, a shell and a private temporary filesystem where test programs can execute.

```sh
(
  set -eu
  umask 077
  test ! -e NOXVANTE-1.0.1
  test ! -L NOXVANTE-1.0.1
  unzip -n NOXVANTE-1.0.1-source.zip
  cd NOXVANTE-1.0.1
  sh ci/verify.sh --source
  cmp dist/noxvante.pyz ../noxvante.pyz
  python3 -I -S dist/noxvante.pyz --version
)
```

Continue only if the block succeeds and reports `1.0.1`. The subshell leaves you in the asset directory. Run `cd NOXVANTE-1.0.1` before the remaining commands.

A verified checkout of the current development tree reports `1.0.2-dev`. Use its own rebuilt archive with the matching adapters and partition runner. Follow the [MISP migration instructions](CONTROLS.md) before importing indicators. A fresh ordinary clone or fresh extracted source avoids stale ignored executables. Version 1.0.1 checks an exact inventory and can reject linked worktrees with a `.git` file. Keep extra files outside the tree. Use the explicit `--source` option. The older no-argument verifier expects a different signature format.

## Sensor checks

When upgrading from 1.0.1 or an earlier development snapshot, rebuild the executable in a clean export and use the matching live, PCAP and partition adapters. Their integrity pins changed. Replay representative sensor samples in a private directory before switching. Check for unexpected names, conflicting response fields and non-integer opcodes. Compare accepted counts and NXDOMAIN totals, especially when a sensor sends RCODE3 or RCODE0. Keep the original data and confirm any translation with the sensor owner.

In a completed native summary, inspect `input.rejection_reasons`. The `rcode_conflicts` field on completed detection audit events counts only `conflicting_rcode` rows. Use the summary to distinguish unsupported names and invalid opcodes. Failed runs may have no summary or conflict count. Keep raw DNS records out of shared troubleshooting logs.

The packaged examples let you check the format, policy and output before handling operational data. Each block runs independently from the verified source root and creates a new private results directory. Use a protected home directory for these exercises.

### Zeek transactions

```sh
(
  set -eu
  umask 077
  out=$(mktemp -d "$HOME/noxvante-zeek.XXXXXXXX")
  printf 'Results in %s\n' "$out"
  python3 -I -S dist/noxvante.pyz detect examples/dns.jsonl \
    --config deploy/pilot.toml \
    --output "$out/noxvante_zeek001.jsonl" 2>"$out/audit.jsonl"
  tail -n 1 "$out/noxvante_zeek001.jsonl"
  cat "$out/audit.jsonl"
)
```

Expect 26 accepted transactions, one missing response, eight windows, zero reviews and exit 0. The example uses JSON lines. The usual tab-separated Zeek log needs a reviewed conversion or a JSON export. Check `ts`, `id.orig_h`, `query` and the response fields against the [input contract](METHODS.md).

### Historical DNS replay

After a local build, save the three [pinned CTU DNS text logs](../evidence/historical.md) as `N4.log`, `25-3.log` and `83-1.log` in a private directory outside the checkout. Use the original bytes. Keep raw names and addresses out of Git and shared logs. Obtain and retain data only under applicable access and usage terms.

From the project root, set `CTU_LOGS` to that directory and run the following as an ordinary user.

```sh
python3 -I -S ci/historical_replay.py "${CTU_LOGS:?Set CTU_LOGS to the private directory}"
```

The runner reads local files only. It checks the pilot configuration, rebuilt executable, SBOM, raw logs and converted inputs against fixed hashes. It deletes its temporary inputs and reports on normal exit. Remove the original downloads according to your retention policy. The ordinary test suite needs no external logs.

Expect two RESULT records and one WITHHELD record. The runner succeeds only when the third batch fails on missing replies without publishing a report. On a mismatch, stop and review the source, build and policy. Keep this pilot separate from the independently labeled evaluation described in [Methods](METHODS.md).

### Offline sensor comparison

The optional [sensor replay](../ci/sensor_replay.py) targets the [reviewed Kali amd64 lab](../evidence/sensors.md). Use a verified source tree and rebuild the executable first. Run as an ordinary user who already has authorized access to the local Docker daemon. Access to that daemon carries host administration privileges. Keep the Suricata service masked and inactive.

The runner expects the reviewed Docker CLI and the local Zeek 9.0.2 image identified in the evidence. It never pulls an image. The container uses a non-root UID, a read-only root filesystem, private temporary storage, no host mounts, no capabilities and loopback only. It receives only the fixed capture on standard input. No external capture path is accepted.

Run the Zeek checks alone or use the second command to include the same checks plus local Suricata and TShark.

```sh
python3 -I -S ci/sensor_replay.py offline
python3 -I -S ci/sensor_replay.py compare
```

For the paired input, expect four matched replies and one matching review window in comparison mode. The query-only test expects four missing responses and a managed quality refusal without a report. Both outcomes are required for success. Temporary data is removed on normal exit.

If an executable or image digest changes, review the replacement before updating the lab pins. The generated Suricata rule must still be within its validity period. Keep the test out of routine hosted CI. Standard regression tests use synthetic rows without Docker or installed sensors.

### Offline Suricata replay

From a verified source tree with a freshly built executable, run the optional [replay](../ci/suricata_replay.py) as an ordinary user. Use an approved Linux lab with Suricata 8 at `/usr/bin/suricata`, `getcap`, `prlimit` and private temporary storage. Set `SURICATA_SHA256` to the independently reviewed digest of the installed binary. The [recorded run](../evidence/suricata.md) identifies one tested package.

```sh
python3 -I -S ci/suricata_replay.py --engine-sha256 "${SURICATA_SHA256:?set the reviewed engine digest}"
```

The replay creates a temporary configuration with local EVE output, loads only the generated rule and reads two fixed captures. It accepts no interface, external PCAP or system configuration. It leaves the service state alone. Expect two exact matches and no negative-control alerts in each replay. The paired sample should yield one watchlist review and zero reviews with the managed profile. The sample indicator expires at the start of 2030 UTC. Investigate any failure before promoting rules.

### Suricata EVE v3 replies

```sh
(
  set -eu
  umask 077
  out=$(mktemp -d "$HOME/noxvante-eve.XXXXXXXX")
  printf 'Results in %s\n' "$out"
  python3 -I -S dist/noxvante.pyz detect examples/eve.jsonl \
    --config deploy/eve.toml \
    --output "$out/noxvante_eve001.jsonl" 2>"$out/audit.jsonl"
  tail -n 1 "$out/noxvante_eve001.jsonl"
  cat "$out/audit.jsonl"
)
```

Expect two accepted replies, one excluded request, one excluded non-DNS record, one window, zero reviews and exit 0. Check that `dns.version` is 3, the reply has a single question and `dest_ip` is the client at your sensor. Older or normalized feeds can use different address semantics. A request that never receives a reply is invisible to this profile.

As a negative control, running the Zeek example through the EVE profile should exit 2 and leave no new report. Keep the two audit streams separate.

### Your own closed file

For a first authorized run, arrange one closed, time-aligned Zeek JSON file at `$HOME/noxvante-input/zeek.jsonl` on approved storage. Adjust the input path for your installation. For EVE, replace both the path and the policy with the corresponding EVE file and `deploy/eve.toml`. Review the sample limits with the sensor owner before using them routinely.

```sh
(
  set -eu
  umask 077
  source_file="$HOME/noxvante-input/zeek.jsonl"
  test -f "$source_file"
  test ! -L "$source_file"
  out=$(mktemp -d "$HOME/noxvante-run.XXXXXXXX")
  printf 'Results in %s\n' "$out"
  python3 -I -S dist/noxvante.pyz detect "$source_file" \
    --config deploy/pilot.toml \
    --output "$out/noxvante_batch001.jsonl" 2>"$out/audit.jsonl"
  tail -n 1 "$out/noxvante_batch001.jsonl"
  python3 -I -S deploy/monitor.py --max-review-fraction 0.50 \
    < "$out/audit.jsonl"
)
```

On failure, inspect the audit file in the printed directory. The detector and the monitor have separate exit codes. The monitor's 0.50 is an illustrative ceiling on the share of windows that require review. It is independent of the detector's 0.50 NXDOMAIN fraction inside one window.

A successful native detection report contains one JSON object per reviewed window followed by a final `summary`. Check `input.accepted`, `input.rejected`, `input.excluded`, `missing_responses`, `fallback_events` and `windows` before interpreting `reviews`. Older terminal audits omit exclusion counts. Development audit schema 2 includes them for completed detection runs. Compare the summary with the upstream collector. Keep the original input available under the applicable retention policy.

## Investigate a review

1. **Check coverage.** Confirm the sensor, policy digest, input digest, timestamps and whether the window was complete. Inspect the reason codes. A matching hostname can produce a review with zero NXDOMAIN replies.
2. **Locate the observation.** The window includes `start` and excludes `end`, in UTC Unix seconds. The default report removes the client IP and sample names. More than one client may match the same time and counts. Use the protected source and, when approved, a separately authorized token or raw replay into a new restricted output. Do not infer a client from the row order.
3. **Resolve the device.** Correlate the original client IP with the DHCP lease, network translation or endpoint inventory at the observation time. An upstream resolver may represent many endpoints. Keep the case unassigned if the client cannot be established.
4. **Check competing explanations.** Review resolver health, search suffix expansion, software retries, recent configuration changes and other clients sharing the pattern. Compare exact matches against the approved list and its validity. The sample name and lowest SID are independent aggregates.
5. **Corroborate.** Look for process ancestry, endpoint DNS events and subsequent network connections on the same device. Record which evidence links a process to a query or a destination. A lookup alone does not establish an application connection.
6. **Record the disposition.** Classify the finding as explained, unresolved or escalated under the local incident procedure. A family attribution needs independent evidence such as a verified endpoint finding with supporting analysis. Never assign an incident label from the detector's own output alone.

**Example decision.** The supplied three-site replay flags one client after three failed sites in four replies. Another client hits the example watchlist after a successful reply. The first calls for checking the failure pattern. The second calls for checking the indicator, who queried it and what followed. Neither observation by itself authorizes containment.

## Ongoing monitoring

For a live environment with an existing sensor, start with a read-only pilot. The collector can run continuously. NOXVANTE processes a completed interval after the collector closes it. Expect the window duration, a late-data allowance and processing time to affect latency.

```mermaid
flowchart TD
    Z["Zeek DNS JSON"] --> C["Collector closes aligned files"]
    E["Suricata EVE v3"] --> C
    C --> J["One local job per sensor and partition"]
    J --> R["Private report"]
    J --> A["Job audit and coverage checks"]
    R --> H["Analyst investigation"]
    A --> H
    R -.-> S["Optional managed SIEM collector"]
```

### Delivery contract

- Choose one observation point per feed. Verify that the client address represents the device being investigated. Keep Zeek transactions separate from EVE replies and avoid double ingestion.
- Align files by event time to the policy window and offset. At the defaults, a partition could cover 12:00:00 UTC up to but excluding 12:05:00 UTC. Buffer late arrivals for an agreed period and record gaps. A partition may contain several whole windows. Never split one across two jobs.
- A client with ten eligible failed sites can trigger one review in a complete file and zero in each of two five-site fragments. Every invocation builds a new temporary database. Adding the resulting review counts cannot recover the missing decision.
- Deliver an immutable, closed regular file. The worker checks file identity and metadata during the read. It cannot establish collector completeness. A changing log is unsuitable for batch input.
- Have the scheduler retain the sensor instance, partition boundaries, input digest, policy digest, build identity, attempt ID and accepted output revision. A retry gets a fresh output path. Mark replacement results explicitly and count each logical partition once. The development monitor counts every completion and flags repeated input bytes within a single period.
- Budget private storage for input, SQLite, journals, temporary sorts and staged reports. A database page limit covers only the main database. Use a local filesystem supporting hard links and directory fsync. Monitor disk space, inodes, memory, latency and missed schedules.

### Optional single-window runner

The [partition runner](../deploy/partition.py) is available in this source checkout after a verified build. The 1.0.1 release ZIP predates it. The existing CLI, service template and monitor continue to run independently. To use the check, have the scheduler invoke the runner instead of calling the detector directly.

Use a trusted collector that can close one complete window per file. It must wait for late events, reconcile its input counters and declare the window complete only after resolving gaps. Supply the manifest separately through a protected channel. A digest computed by the receiver from an incomplete file cannot establish completeness. The runner cannot detect omissions already present in a trusted declaration, combine fragments, remove duplicate events within a file or detect a missing scheduled job.

This example uses the supplied Zeek fixture. From the verified checkout root, run the following block once.

```sh
(
  set -eu
  umask 077
  lab=$(mktemp -d "$HOME/noxvante-partition.XXXXXXXX")
  mkdir -m 700 "$lab/store"
  printf 'Private example directory %s\n' "$lab"
  cat > "$lab/manifest.json" <<'JSON'
{
  "schema": 1,
  "sensor_id": "lab01",
  "sensor": "zeek",
  "start": 1798329600,
  "end": 1798329900,
  "closed_through": 1798329900,
  "complete": true,
  "lines": 26,
  "input_sha256": "b50a02c4629c6283b5dbd1555667ac402ae21316de95f70be3b57e5bceca2a21",
  "config_sha256": "901a31346813b8721a0c3e7bd7e5fe366793f8fffa648eabb305dc8a2d4f28c3"
}
JSON
  python3 -I -S deploy/partition.py examples/dns.jsonl \
    --config deploy/pilot.toml --manifest "$lab/manifest.json" \
    --sensor-id lab01 --store "$lab/store"
)
```

Expect a single `partition_published` event with 26 accepted records, eight client windows and zero reviews. The private report contains review rows and a summary with a `partition` field. Keep the runner's events separate from the detector audit stream consumed by `monitor.py`.

For each real delivery, require all fields in the example. Use a stable opaque sensor ID of 1–48 ASCII letters, digits or underscores. The scheduler supplies the expected ID independently. Bind the manifest to the exact policy and input bytes by SHA-256. Count physical lines including ignored and excluded records. Set `start` and `end` to aligned UTC Unix seconds, including the start and excluding the end. The collector's `closed_through` means all events earlier than this time are final. It must reach the interval end without exceeding the worker's clock.

The runner supports redacted Zeek and EVE v3 pilot policies with the bundled suffix list and no watchlist, model or encryption recipient. It rejects malformed records even if a policy ordinarily tolerates some. Every accepted transaction or reply must fall inside the interval. EVE requests and non-DNS exclusions are counted separately and have no interval check. Empty or wholly excluded files fail. Allow space for a temporary report covering every client window, SQLite and the final report. Protect temporary storage and set a scheduler deadline.

Keep one persistent, initially empty, worker-owned `0700` directory per sensor and policy on a trusted local filesystem with directory locking, hard links and fsync. Exclude other writers and protect parent directories. The first delivery binds `feed.json` to the sensor and policy. A new policy needs a planned cutover at a non-overlapping boundary. Using multiple stores for one feed defeats replay protection.

- Count a partition once after exit 0 and a matching report. The run ID links the terminal event, reservation and summary. Retain the scheduler's independent record of expected intervals.
- Exit 2 or 3 means check the input, closure declaration, policy and build. Correct the source and deliver the complete interval. Never mark a fragment complete to force acceptance.
- Exit 6 means a reservation or report already exists. Compare the original and proposed digests. A renamed file or changed input for the same interval cannot replace an accepted report. For corrections, use a separately reviewed replay and record which result it supersedes.
- The runner writes `partition_<start>.json` before publishing the report. A reservation alone does not establish success. After interruption or storage failure, stop the worker and reconcile the reservation, report and scheduler record before authorizing recovery. Check for private temporary directories left after a forced stop.
- The retention helper can expire the report. Keep the feed identity and reservations for the entire replay horizon, subject to the approved retention policy. Archive or retire the store under operator control. Losing this state removes duplicate protection.

### Linux service pilot

The bundled [service template](../deploy/noxvante@.service) runs one offline job. It has no timer or live capture process. The administrator installs it only after review on the target host.

**Development template migration.** Use the template and `deploy/retention.py` from the same approved build. The 1.0.1 helper lacks the new instance check. Keep the published 1.0.1 unit paired with its own files. For a pilot of the development version, use a separate reviewed installation directory. Inventory scheduled IDs and old outbox names before switching. Correct future IDs in the scheduler and reconcile existing files separately under the retention policy. Restore the earlier unit, helper and scheduler settings together on rollback.

1. Provision a locked account named `noxvante`. Place each approved build in its own directory. For the published release use /opt/noxvante/releases/1.0.1. Set `/opt/noxvante/current` to the approved directory. Keep code and policy root-owned and read-only to the worker. Verify `/usr/bin/python3`, the executable digest and the required filesystem semantics.
2. Copy one reviewed policy to `/etc/noxvante/policy.toml`. The example uses the bundled suffix list and disabled watchlist. A custom list or suffix snapshot needs reviewed policy pins and matching absolute `--watch` or `--psl` paths in the invocation. Retest after each change.
3. Provision `/var/lib/noxvante/inbox` read-only for the worker and `/var/lib/noxvante/outbox` owned by the worker with mode `0700`. Exclude untrusted writers. The development template checks every instance ID against `noxvante_[A-Za-z0-9_]{1,100}` before starting the detector. Check the same ID before scheduling, for example with `python3 -I -S deploy/retention.py --check-instance=noxvante_zeek001`. This command validates the bare ID without opening an outbox. A rejected ID exits 2. Alert on service failures even when no detector audit appears.
4. Verify the unit using `systemd-analyze verify deploy/noxvante@.service`. Have the platform owner install the approved template and reload the manager. In staging, copy the fixture for the selected profile under the inbox name below. Start only the matching instance.
5. Confirm the journal shows a completed job and the outbox contains the expected report. Run a rejected fixture under a fresh ID and check for failure, absent output and operator notification. Rehearse recovery before enabling a schedule.

| Profile | Fixture | Inbox and outbox basename | Service instance | Expected windows / reviews |
| --- | --- | --- | --- | --- |
| Zeek | `examples/dns.jsonl` | `noxvante_zeek001.jsonl` | `noxvante@noxvante_zeek001.service` | 8 / 0 |
| EVE | `examples/eve.jsonl` | `noxvante_eve001.jsonl` | `noxvante@noxvante_eve001.service` | 1 / 0 |

From a clean source export after building the executable, run `python3 -B -S -m unittest -v test_retention` to exercise both profiles locally. The Zeek example accepts 26 records and EVE accepts two. Each switched input and policy pair must exit 2 without publishing a report. On the pilot host repeat these checks through the installed unit, using fresh IDs. Confirm an invalid instance such as `canary001` fails before detection.

The template uses a private network, limited writes, a 512 MiB memory limit, eight tasks and a 30-minute start timeout. Test these values against peak volume and control concurrency. Monitor missing jobs independently. A job that never runs emits no audit event.

### Forwarding and retention

For ECS-style or Splunk HEC-style files, follow [controls and output layouts](CONTROLS.md). A separate authorized collector handles credentials, transport and retry management. A successful zero-review export can be empty. Keep the terminal audit with the export. Older builds require a separate native summary for exclusion accounting.

### Monitor migration for 1.0.2-dev

Rebuild in a fresh source export. Deploy the detector, monitor and matching live, PCAP and partition adapters together. Start a fresh audit file per sensor instance, application build and policy. Send only JSON lines from detect, without journal prefixes. Keep older files separate. For rollback restore the previous matching set and rotate the audit file again.

Run this offline check from the development source directory after verification.

```sh
(
  set -eu
  umask 077
  lab=$(mktemp -d "$HOME/noxvante-audit.XXXXXXXX")
  python3 -I -S dist/noxvante.pyz detect examples/eve.jsonl --config deploy/eve.toml \
    --layout ecs --output "$lab/reviews.ndjson" 2>"$lab/audit.jsonl"
  python3 -I -S deploy/monitor.py --max-review-fraction 0.50 --require-current \
    --expected-runs 1 < "$lab/audit.jsonl"
)
```

Check the gauges with prefix `noxvante_batch_`. Expect four lines, two accepted replies, one excluded DNS request, one excluded non-DNS event and zero attention. A zero-byte reviews file is expected. Compare upstream volume independently. A reply stream cannot establish how many requests went unanswered.

- Completed inputs must balance. Physical lines equal accepted plus rejected plus ignored plus excluded DNS requests plus excluded non-DNS events. RCODE conflicts form a subset of rejected rows. Failed jobs provide no completion totals.
- The monitor counts each completed input digest once per invocation for lines, accepted, rejected, ignored, exclusions, conflicts, windows, reviews and missing responses. A repeated digest increments `repeated_inputs` and triggers attention. Conflicting counts or status for the same digest stop aggregation. Starts, completions, failures, qualification failures and elapsed time for completed attempts still count every run.
- Equal bytes can represent separate deliveries. Reordered or partially overlapping data can have different digests. Reconcile repeats against the scheduler and closed partition receipts. The monitor keeps no history between invocations. Never treat its totals as proof of unique activity across partitions.
- Set `--expected-runs` from an independent scheduler count for the period, including planned retries. The monitor reports `missing_starts` or `extra_starts` for a count mismatch. The `unfinished` gauge counts starts without a terminal event. A retry can mask a missing scheduled start when the counts balance. Verify individual partitions separately.
- Investigate attention on empty coverage, mismatched start counts, incomplete or failed runs, repeated inputs, failed qualification or excessive review share. Budget memory for the run IDs and input digests retained during one period. See [monitor controls](CONTROLS.md) for legacy compatibility and digest scope.

Preview [retention](CONTROLS.md) against the actual outbox and reconcile the eligible count with an independently reviewed list. Only suitable owner-only single-link files named with the required prefix and `.jsonl` or `.cms` qualify. The helper does not clean up source logs, backups, staging remnants, live history or SIEM copies.

## Packet capture

Read [SECURITY.md](../SECURITY.md) and verify the installed Wireshark packages and distribution fixes first. Use a patched TShark and only an approved capture scope. The adapters require the matching `dist/noxvante.pyz`. Both refuse to run as root.

### Check the adapters offline

Update both adapters together. Verify that TShark exposes `dns.resp.ext_rcode` and `dns.flags.rcode`. Earlier adapters could count extended errors as NOERROR or NXDOMAIN. Recheck affected windows from approved, retained inputs where available. Aggregate counts alone cannot reconstruct omitted extension bits. Inspect skipped rows and incomplete intervals before comparing totals.

```sh
python3 -I -S noxvante_pcap.py --self-test
python3 -I -S noxvante_live.py --self-test
```

Both self-tests use synthetic data and TShark. Neither exercises live capture permissions or measures actual coverage. The live adapter also needs accessible private scratch space under `/dev/shm`. For a closed file, pass its path to `python3 -I -S noxvante_pcap.py`. The saved-file adapter considers visible UDP or TCP replies from port 53. It stops above two million selected frames. Use an external processing deadline and resource budget because unselected frames can still take time to decode.

### Authorized foreground trial

Use an approved Linux test host, a private home directory, a stable clock and existing Dumpcap capture permission for the ordinary account. Both live modes use the Linux `any` interface. If authorization excludes any of those interfaces, use a narrower approved sensor feed instead.

1. Start `python3 -I -S noxvante_live.py --trial`. The trial lasts 45 seconds and selects UDP replies from source port 53 to destination port 53053.
2. If the lab authorizes an actual DNS lookup, run `dig -4 -b '0.0.0.0#53053' example.org` in a second terminal during the trial. Check local resolver behavior if no eligible response appears. The port filter cannot identify a process.
3. Inspect partial intervals, selected and accepted counts, skipped or rejected records and the final drop counter. A partial window establishes only the observed portion. Missing or positive drop counts degrade the result.
4. For a longer foreground pilot, `python3 -I -S noxvante_live.py --monitor --minutes 15` retains that same narrow port filter. Only when permission covers all visible UDP replies from port 53 may the operator add `--guest-dns`. An ordinary VM may see only its own traffic. TCP, encrypted DNS and traffic outside the sensor's view remain gaps.

The live process closes five-minute windows with five seconds of grace. The first interval and early final closes are partial. A bucket exceeding 25,000 converted events or 12 MiB stops the pilot. The monitor defaults to 60 minutes and accepts 1–1,440 minutes. Ctrl+C requests a final drain. No background service or capture replay is provided.

Both adapters select standard, non-truncated, single-question replies. They emit aggregates and use the default behavior rule without a watchlist or trained model. They read the four-bit DNS header response code. Check extended response-code handling before comparing categories to a log feed.

| Event | Interpretation |
| --- | --- |
| `running` | Cumulative progress. Avoid adding these counts to final totals. |
| `summary` or `review` | One interval with accepted data, possibly several clients. Use independent source logs for attribution. |
| `idle` or `no_data` | No usable observations for the period. Check visibility before drawing conclusions. |
| `degraded` or `error` | Investigate packet loss, skipped data, permissions, resource limits and clock stability. |
| `finished` | Session totals. Inspect partial intervals separately. |

Live history is opt-in with `--save`. The monitor creates a private locking directory even without saving. It writes no PCAP. The optional `~/.noxvante-live/windows.jsonl` holds up to 288 interval records from the preceding 24 hours, pruned only on saved starts and writes. It can persist while stopped and omits the terminal drop report. Protect memory, scratch space, swap and backups. The `--purge` option removes this monitor's saved history only.

## Before relying on the results

Run in observation mode first. Compare known test transactions, sensor totals and time alignment. Rehearse restart, packet loss, late delivery, duplicate processing and rollback. Agree on workload, response time and coverage limits with the team. Use independently confirmed cases and review an unflagged sample before making accuracy claims. Preserve human review for any response decision.

The [release evaluation](RELEASE.md) intentionally exits 7 on its synthetic labels. The illustrative support and accuracy requirements fail. A completed unlabeled job only establishes that processing finished.

## Audit and recovery

With `--config` or `--audit`, stderr receives JSON start and completion or failure events with a run ID and elapsed milliseconds. Completion records include input SHA-256 and accepted/rejected counts. Audit output omits client IPs and queried names. Keep digests restricted. Interactive errors and command-line argument parsing can include paths. Do not put secrets in arguments.

| Exit | Meaning | Action |
| --- | --- | --- |
| 0 | Job completed | Verify the expected digest, policy and terminal summary. Check qualification only when labels were supplied |
| 2 | Invalid input, options or policy | Correct the producer or configuration. Quarantine empty files |
| 3 | Changed input, digest mismatch or quality threshold exceeded | Stop ingestion of this partition. Inspect the feed before replaying |
| 4 | I/O or database failure | Check storage and permissions. Reconcile any complete target before retrying |
| 5 | Configured resource limit or memory error | Review workload and capacity. Split only at complete window boundaries |
| 6 | Destination already exists | Compare the file and run manifest. Preserve the original and use a new revision for corrections |
| 7 | Completed evaluation below criteria | Retain the diagnostic report. Withhold promotion and investigate failures |
| 130 / 143 | Interrupted or terminated | Check the native summary and job log. Use a new ID if a complete file exists |

Treat other exits, missing completion events or missing native detection summaries as failures. SIEM streams use the final audit event instead. Stage files start with .noxvante-. Publication uses a private file, flush, file fsync, a create-only hard link and directory fsync. A crash after link creation can leave a complete target with no success audit. A forced kill may also leave private staging files. Reconcile the job ID and hashes before any retry. Clean up only after confirming no worker owns the files. There is no exactly-once guarantee across renamed partitions.

### Rollback

Alert the operations owner on nonzero exits, unexpected review volume, missing scheduled partitions, increased fallback or rejection rates, or a new client concentration. Freeze alert forwarding during suspected regressions. Keep the original partition, application hash, policy and indicator snapshot. Restore the previously approved application and matching policy as a pair, rerun the canary and replay with a new ID. Retain both results. Restrict client-level output and apply the organization's evidence retention policy.
