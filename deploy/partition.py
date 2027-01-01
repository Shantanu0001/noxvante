"""Process one collector-closed DNS interval with the pinned NOXVANTE detector."""
import argparse
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile
import time
import uuid

APP = Path(__file__).resolve().parents[1] / "dist/noxvante.pyz"
EXPECTED = "4c09b2b456d39793ccad6d838e8524f637ba29b8a8692b85d5e052ba329c7698"


class Refused(Exception):
    def __init__(self, reason, code=3):
        super().__init__(reason)
        self.code = code


def require(condition, reason, code=3):
    if not condition:
        raise Refused(reason, code)


def validate(m, sensor_id, policy, digest):
    integers = {"schema", "start", "end", "closed_through", "lines"}
    fields = {"complete", "sensor", "sensor_id", "config_sha256", "input_sha256"}
    require(set(m) == fields | integers and all(type(m[k]) is int for k in integers)
            and m["schema"] == 1 and isinstance(m["input_sha256"], str)
            and re.fullmatch("[a-f0-9]{64}", m["input_sha256"]), "invalid_manifest", 2)
    require(re.fullmatch("[A-Za-z0-9_]{1,48}", sensor_id) and m["sensor_id"] == sensor_id
            and m["sensor"] == policy.sensor, "wrong_sensor")
    require(m["config_sha256"] == digest, "wrong_policy")
    require(policy.disclosure == "redacted" and policy.watch_sha256 == "disabled"
            and policy.model_sha256 == "disabled" and policy.recipient_sha256 == "disabled",
            "unsupported_profile", 2)
    start, end = m["start"], m["end"]
    require(0 <= start < end <= 253402300800 and end - start == policy.seconds
            and (start - policy.offset) % policy.seconds == 0, "unaligned_interval")
    require(m["complete"] is True and end <= m["closed_through"] <= int(time.time()),
            "interval_not_closed")
    require(0 < m["lines"] <= policy.max_lines, "invalid_line_count")


def check_windows(full, result, m):
    """Copy review rows into staged output and check all rows before publication."""
    windows = reviews = events = 0
    with full.open(encoding="utf8") as rows:
        for line in rows:
            row = json.loads(line)
            if row["kind"] == "summary":
                require(row == result and not rows.read(1), "unexpected_summary")
                break
            require(row["kind"] == "window" and row["start"] == m["start"]
                    and row["end"] == m["end"], "outside_interval")
            windows += 1
            events += row["events"]
            if row["review"]:
                reviews += 1
                print(line, end="")
        else:
            raise Refused("missing_summary")
    require(windows == result["windows"] and reviews == result["reviews"]
            and events == result["input"]["accepted"], "inconsistent_totals")


def process(args, scratch, run):
    # Import only from the private copy of the reviewed build. No source checkout imports.
    require(sys.flags.isolated and sys.flags.no_site, "use_python_isolated_no_site", 2)
    require(not APP.is_symlink() and APP.is_file(), "build_required", 2)
    with APP.open("rb") as source:
        data = source.read(2**20 + 1)
    require(sha256(data).hexdigest() == EXPECTED, "wrong_build")
    archive = scratch / "app.pyz"
    archive.write_bytes(data)
    tempfile.tempdir = str(scratch)
    sys.path.insert(0, str(archive))
    import dga
    import ops
    from telemetry import obj

    require("-" not in (args.config, args.manifest, args.input), "files_required", 2)
    policy_file = scratch / "policy.toml"
    try:
        policy_file.write_bytes(ops.bounded_read(args.config, 65536))
        policy, digest = ops.Policy.load(policy_file)
        m = obj(ops.bounded_read(args.manifest, 8192).decode("utf8"))
        validate(m, args.sensor_id, policy, digest)
        identity = dict(sensor_id=args.sensor_id, sensor=policy.sensor, config_sha256=digest)
        profile = args.store / "feed.json"
        receipt = args.store / f"partition_{m['start']}.json"
        report = args.store / f"noxvante_{args.sensor_id}_{m['start']}.jsonl"
        if os.path.lexists(profile):
            require(obj(ops.bounded_read(profile, 8192)) == identity, "different_feed")
        else:
            require(all(path == scratch for path in args.store.iterdir()), "uninitialized_nonempty_store")
        require(not os.path.lexists(receipt) and not os.path.lexists(report),
                "partition_already_reserved", 6)

        # Every accepted client window must be checked, including zero-review windows.
        full = scratch / "windows.jsonl"
        options = dga.parser().parse_args(["detect", str(Path(args.input).absolute()), "--strict",
                                          "--config", str(policy_file), "--all", "--output", str(full)])
        result = dga.process(options)
        counts = result["input"]
        require(result["config_sha256"] == digest and counts["sha256"] == m["input_sha256"]
                and counts["lines"] == m["lines"], "delivery_mismatch")
        metadata = dict(m, app_sha256=EXPECTED, run=run)
        with ops.publish(report):
            check_windows(full, result, m)
            dga.emit(dict(result, partition=metadata))
            # Reserve first. If publication fails, a retry must wait for reconciliation.
            if not os.path.lexists(profile):
                with ops.publish(profile):
                    dga.emit(identity)
            with ops.publish(receipt):
                dga.emit(metadata)
        return dict(metadata, accepted=counts["accepted"], windows=result["windows"],
                    reviews=result["reviews"],
                    excluded=counts["excluded"], ignored=counts["ignored"], rejected=counts["rejected"])
    except ops.StopBatch as exc:
        raise Refused(str(exc), exc.code) from None


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("input")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--store", required=True, type=Path)
    args = parser.parse_args()
    run = uuid.uuid4().hex
    try:
        fd = os.open(args.store, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            args.store = args.store.resolve(strict=True)
            require(os.path.samestat(info, args.store.stat()), "store_changed")
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "private_store_required", 2)
            fcntl.flock(fd, fcntl.LOCK_EX)
            with tempfile.TemporaryDirectory(dir=args.store) as tmp:
                result = process(args, Path(tmp), run)
        finally:
            os.close(fd)
        print(json.dumps(dict(event="partition_published", **result), sort_keys=True))
        return 0
    except Refused as exc:
        reason, code = str(exc), exc.code
    except (ValueError, OverflowError, RecursionError):
        reason, code = "invalid_input_or_manifest", 2
    except (OSError, sqlite3.Error):
        reason, code = "storage_error", 4
    except MemoryError:
        reason, code = "memory_limit", 5
    print(json.dumps(dict(event="partition_failed", run=run, reason=reason, status=code)),
          file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
