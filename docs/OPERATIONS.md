# Operations and response

## Deployment contract

Use a local Linux filesystem supporting hard links and directory fsync. The scheduler must deliver one immutable, closed file for each sensor and time partition. A live log can change during processing. The program checks for replacement and metadata changes through the end of each read. It cannot prove completeness or identify all changes on network filesystems.

Each batch uses a temporary SQLite database, then publishes a private result. The process explicitly limits the main database page count. Journals, SQLite temporary files, sort space, input files and staged output are additional. Put temporary storage on a restricted encrypted volume with a quota. Monitor disk bytes, inodes, job runtime and memory. A database size cap alone cannot protect a full volume.

## Linux service pilot

The supplied deploy/noxvante@.service is a one-shot **template**. The systemd manager and target host must be tested before rollout. No timer is supplied because rotation and file-close times belong to the collector.

1. Have the administrator provision a locked service account named noxvante. Place the approved release under /opt/noxvante/releases/4.1.0rc2. Make the application and policy root-owned, read-only by the service user. Set /opt/noxvante/current to the approved release directory. Verify /usr/bin/python3 points to the tested interpreter.
2. Copy the reviewed Zeek or EVE policy to /etc/noxvante/policy.toml. This template assumes the bundled suffix list and disabled watchlist. To enable a local manifest or PSL, pin the reviewed hashes in the policy and add --watch or --psl with absolute paths to the service invocation. Run a new acceptance test after any change.
3. Provision /var/lib/noxvante/inbox as read-only to the worker and /var/lib/noxvante/outbox as mode 0700 owned by the worker. Keep input and output directories separate. Do not allow untrusted users to manipulate those directories. Set partition IDs using only ASCII letters, digits and underscores. One partition must cover complete aligned windows for a single sensor.
4. Inspect and verify the unit with systemd-analyze verify deploy/noxvante@.service. Have the platform owner install the approved template under /etc/systemd/system and reload the service manager. In staging, give the worker read access to a copy of examples/dns.jsonl as inbox/canary001.jsonl.
5. Start noxvante@canary001.service. Check the journal and outbox/canary001.jsonl. Require eight windows and zero reviews with the unmodified pilot profile. Repeat with a new ID using a rejected fixture. Verify no output, the expected failure event and a monitor notification. Repeat the valid input under another ID before switching any real feed into shadow mode.

The template isolates networking, restricts writes and sets an initial 512 MiB process memory budget, eight tasks and a 30-minute timeout. These are commissioning choices. Test them on your host. Limit the total number of simultaneous instances in the scheduler. Monitor job absence separately since a job that never starts produces no audit events.

## Audit and recovery

With --config or --audit, stderr receives JSON start and completion or failure events with a run ID and elapsed milliseconds. Completion records include input SHA-256 and accepted/rejected counts. Audit output omits client IPs and queried names. Keep digests restricted. Interactive errors and command-line argument parsing can include paths. Do not put secrets in arguments.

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

Treat other exits, missing completion events or missing native summaries as failures. SIEM streams use the final audit event instead. Stage files start with .noxvante-. Publication uses a private file, flush, file fsync, a create-only hard link and directory fsync. A crash after link creation can leave a complete target with no success audit. A forced kill may also leave private staging files. Reconcile the job ID and hashes before any retry. Clean up only after confirming no worker owns the files. There is no exactly-once guarantee across renamed partitions.

## SOC triage and rollback

In redacted mode, re-query the controlled local partition under an approved token or raw policy when attribution is needed. Check first for sensor loss, resolver failures, NAT, shared proxies, stale software settings or search-suffix expansion. Pull the complete sequence for the client and half-open time range. Check process ancestry and outbound connection records. A matching name can be legitimate or compromised. Escalate according to local incident policy and record the disposition independently of the rule.

Alert the operations owner on nonzero exits, unexpected review volume, missing scheduled partitions, increased fallback or rejection rates, or a new client concentration. Freeze alert forwarding during suspected regressions. Keep the original partition, application hash, policy and indicator snapshot. Restore the previously approved application and matching policy as a pair, rerun the canary and replay with a new ID. Retain both results. Restrict client-level output and apply the organization's evidence retention policy.
