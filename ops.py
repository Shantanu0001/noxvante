"""Linux batch operation: input snapshots, strict policy and create-only publication."""
from contextlib import ExitStack, contextmanager, redirect_stdout
import signal
from dataclasses import dataclass, fields
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib


class StopBatch(Exception):
    def __init__(self, reason, code, **metrics):
        super().__init__(reason)
        self.code = code
        self.metrics = metrics


@contextmanager
def snapshot(path):
    """Read one immutable regular file. Refuse FIFOs, devices and final symlinks."""
    if path == "-":
        yield sys.stdin.buffer
        return
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise StopBatch("regular_file_required", 2)
        yield stream
        after = os.fstat(fd)
        if (before.st_size, before.st_ctime_ns, before.st_mtime_ns) != (
                after.st_size, after.st_ctime_ns, after.st_mtime_ns):
            raise StopBatch("source_changed", 3)
        if not os.path.samestat(after, os.stat(path, follow_symlinks=False)):
            raise StopBatch("source_replaced", 3)


def bounded_read(path, limit):
    with snapshot(path) as stream:
        data = stream.read(limit+1)
    if len(data) > limit:
        raise StopBatch("metadata_size_limit", 5)
    return data


@dataclass(frozen=True)
class Policy:
    schema: int
    sensor: str
    seconds: int
    offset: int
    min_sites: int
    min_ratio: float
    max_bytes: int
    max_lines: int
    max_db_mib: int
    max_rejected: float
    max_missing: float
    max_fallback: float
    psl_sha256: str
    watch_sha256: str
    min_positive: int
    min_negative: int
    min_precision_lower: float
    min_recall_lower: float
    max_fpr_upper: float
    disclosure: str
    model_sha256: str
    recipient_sha256: str

    @classmethod
    def load(cls, path):
        raw = bounded_read(path, 65536)
        try:
            data = tomllib.loads(raw.decode("utf8"))
        except (ValueError, RecursionError, OverflowError):
            raise StopBatch("invalid_toml", 2) from None
        if set(data) != {f.name for f in fields(cls)}:
            raise StopBatch("policy_keys", 2)
        for f in fields(cls):
            v = data[f.name]
            if f.type is float:
                if type(v) not in (int, float) or not 0 <= v <= 1:
                    raise StopBatch("policy_fraction", 2)
            elif type(v) is not f.type:
                raise StopBatch("policy_type", 2)
        p = cls(**data)
        if not (p.schema == 2 and p.disclosure in ("raw", "redacted", "token") and p.sensor in ("zeek", "eve3") and 0 <= p.offset < p.seconds <= 86400
                and 0 < p.min_sites <= p.max_lines <= 10**9
                and 1 <= p.max_bytes <= 2**40 and 1 <= p.max_db_mib <= 1048576
                and 0 < p.min_positive <= 10**9 and 0 < p.min_negative <= 10**9
                and p.min_ratio > 0 and p.max_rejected < 1 and p.max_missing < 1):
            raise StopBatch("policy_range", 2)
        if not re.fullmatch(r"[0-9a-f]{64}", p.psl_sha256):
            raise StopBatch("policy_digest", 2)
        for digest in [p.watch_sha256,p.model_sha256,p.recipient_sha256]:
            if not re.fullmatch(r"[0-9a-f]{64}", digest) and digest != "disabled":
                raise StopBatch("policy_digest", 2)
        return p, sha256(raw).hexdigest()

    def quality(self, report):
        data = report["input"]
        n, r = data["accepted"], data["rejected"]
        ratios = dict(rejected=r/(n+r), missing=report["missing_responses"]/n,
                      fallback=report["fallback_events"]/n)
        failures = [key for key, val in ratios.items() if val > getattr(self, "max_"+key)]
        if failures:
            raise StopBatch("quality_limit", 3, failed=failures, ratios=ratios)
        report["quality"] = ratios

    def qualify(self, result):
        metrics = result["combined"]
        checks = {"positive_support": metrics["tp"]+metrics["fn"] >= self.min_positive,
                  "negative_support": metrics["tn"]+metrics["fp"] >= self.min_negative}
        for key, threshold, upper in [
                ("precision", self.min_precision_lower, False),
                ("recall", self.min_recall_lower, False),
                ("false_positive_rate", self.max_fpr_upper, True)]:
            interval = metrics[key+"_wilson95"]
            checks[key] = interval is not None and (
                interval[1] <= threshold if upper else interval[0] >= threshold)
        return dict(passed=all(checks.values()), checks=checks, scope="labeled_windows_only")


def audit(event, **fields):
    print(json.dumps(dict(event=event, **fields), sort_keys=True, allow_nan=False),
          file=sys.stderr, flush=True)


@contextmanager
def defer_cancel():
    """Single-threaded worker. Register cleanup before pending signals can fire."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


@contextmanager
def scratch():
    with ExitStack() as cleanup:
        with defer_cancel():
            directory = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="noxvante-"))
        yield directory


@contextmanager
def publish(target, cert=None):
    """Publish a private, fsynced result atomically on a local Linux filesystem."""
    if target is None:
        yield
        sys.stdout.flush()
        return
    target = Path(target)
    if os.path.lexists(target):
        raise StopBatch("destination_exists", 6)
    with ExitStack() as cleanup:
        with defer_cancel():
            temp = cleanup.enter_context(tempfile.NamedTemporaryFile(
                mode="w", dir=target.parent, prefix=".noxvante-", encoding="utf8",
                newline="\n", delete=False))
            stage = Path(temp.name)
            cleanup.callback(stage.unlink, missing_ok=True)
        from privacy import encrypted
        with (encrypted(temp, cert) if cert is not None else redirect_stdout(temp)):
            yield
        temp.flush()
        os.fsync(temp.fileno())
        temp.close()
        try:
            os.link(stage, target, follow_symlinks=False)
        except FileExistsError:
            raise StopBatch("destination_exists", 6) from None
    fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
