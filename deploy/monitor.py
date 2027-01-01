"""Export aggregate gauges from one bounded period of trusted detect audit records."""
import argparse
import json
import re
import sys


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def invalid_constant(_):
    raise ValueError


def count(value):
    if type(value) is not int or not 0 <= value < 2**53:
        raise ValueError
    return value


def digest(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError
    return value


def envelope(record):
    version = record.get("version")
    if "version" in record and (not isinstance(version, str) or
                                not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-dev)?", version)):
        raise ValueError
    if "audit_schema" in record:
        if count(record["audit_schema"]) != 2 or version is None:
            raise ValueError
        return 2, version
    if {"build_kind", "build_sha256", "policy_sha256", "lines", "ignored", "excluded"} & record.keys():
        raise ValueError
    return 1, version


def stream_identity(record):
    sensor = record.get("sensor")
    if "sensor" in record and sensor not in ("zeek", "eve3"):
        raise ValueError
    config = digest(record["config_sha256"]) if "config_sha256" in record else None
    if sensor is None and (config or "audit_schema" in record):
        raise ValueError
    if "audit_schema" in record:
        kind = record.get("build_kind")
        if kind not in ("zipapp", "source"):
            raise ValueError
        return sensor, config, kind, digest(record["build_sha256"]), digest(record["policy_sha256"])
    return sensor, config, "input_sha256" in record


def coverage(record):
    values = {key: count(record[key]) for key in
              ("windows", "reviews", "accepted", "rejected", "missing_responses")}
    if not 0 < values["windows"] <= values["accepted"] or values["reviews"] > values["windows"]:
        raise ValueError
    if values["missing_responses"] > values["accepted"]:
        raise ValueError
    if "audit_schema" in record:
        excluded = record["excluded"]
        if not isinstance(excluded, dict) or set(excluded) - {"dns_request", "non_dns"}:
            raise ValueError
        if record["sensor"] == "zeek" and excluded:
            raise ValueError
        if record["sensor"] == "eve3" and values["missing_responses"]:
            raise ValueError
        values.update(lines=count(record["lines"]), ignored=count(record["ignored"]),
                      excluded_dns_request=count(excluded.get("dns_request", 0)),
                      excluded_non_dns=count(excluded.get("non_dns", 0)),
                      rcode_conflicts=count(record["rcode_conflicts"]))
        if values["rcode_conflicts"] > values["rejected"]:
            raise ValueError
        if values["lines"] != sum(values[k] for k in
                ("accepted", "rejected", "ignored", "excluded_dns_request", "excluded_non_dns")):
            raise ValueError
    return values


def measure(stream, maximum, expected_runs=None, require_current=False):
    if not 0 <= maximum <= 1:
        raise ValueError
    header = identity = None
    pending, finished, inputs = set(), set(), {}
    totals = dict(started=0, completed=0, failed=0, qualification_failed=0, windows=0,
                  reviews=0, accepted=0, rejected=0, missing_responses=0, elapsed_ms=0,
                  repeated_inputs=0, input_digests_available=0, coverage_available=0)
    for raw in stream:
        if len(raw) > 8192:
            raise ValueError
        record = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
        if not isinstance(record, dict) or record.get("command") != "detect":
            raise ValueError
        current = envelope(record)
        if (require_current and current[0] != 2) or (header is not None and header != current):
            raise ValueError
        header = current
        kind, run = record["event"], record["run"]
        if not isinstance(run, str) or not run or run in finished:
            raise ValueError
        if kind == "started" and run not in pending:
            pending.add(run)
            totals["started"] += 1
            continue
        if run not in pending or kind not in ("completed", "failed"):
            raise ValueError
        pending.remove(run)
        finished.add(run)
        totals[kind] += 1
        if kind == "failed":
            if current[0] == 2 and not 0 < count(record["status"]) < 256:
                raise ValueError
            continue
        profile = stream_identity(record)
        # A legacy unmanaged record gives no evidence of effective thresholds.
        if identity is not None and current[0] == 1 and profile[1] is None:
            raise ValueError
        if identity is not None and identity != profile:
            raise ValueError
        identity = profile
        status = count(record["status"])
        if status not in (0, 7):
            raise ValueError
        totals["qualification_failed"] += int(status == 7)
        totals["elapsed_ms"] = count(totals["elapsed_ms"] + count(record["elapsed_ms"]))
        values = coverage(record)
        totals["coverage_available"] = int(current[0] == 2)
        # Same bytes can recur under a fresh run ID. Count work on every
        # completion, but never silently inflate the reported input volume.
        if current[0] == 2 or "input_sha256" in record:
            key = digest(record["input_sha256"])
            totals["input_digests_available"] = 1
            if key in inputs:
                if inputs[key] != (status, values):
                    raise ValueError
                totals["repeated_inputs"] += 1
                continue
            inputs[key] = status, values
        for key, value in values.items():
            totals[key] = count(totals.get(key, 0) + value)

    totals["unfinished"] = len(pending)
    if expected_runs is not None:
        delta = count(expected_runs) - totals["started"]
        totals.update(missing_starts=max(delta, 0), extra_starts=max(-delta, 0))
    totals["review_ratio"] = totals["reviews"] / max(1, totals["windows"])
    totals["attention"] = int(not totals["windows"] or bool(pending) or totals["failed"] > 0 or
                              totals["qualification_failed"] > 0 or totals["repeated_inputs"] > 0 or
                              totals["review_ratio"] > maximum or
                              (expected_runs is not None and expected_runs != totals["started"]))
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--max-review-fraction", type=float, required=True)
    parser.add_argument("--expected-runs", type=int, help="scheduled starts in this period, including retries")
    parser.add_argument("--require-current", action="store_true", help="accept only audit schema 2")
    p = parser.parse_args()
    if not 0 <= p.max_review_fraction <= 1:
        parser.error("invalid review budget")
    if p.expected_runs is not None and not 0 <= p.expected_runs < 2**53:
        parser.error("invalid expected run count")
    try:
        stats = measure(iter(lambda: sys.stdin.buffer.readline(8193), b""), p.max_review_fraction,
                        p.expected_runs, p.require_current)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise SystemExit("Malformed or mixed audit stream")
    for metric, value in stats.items():
        print(f"# TYPE noxvante_batch_{metric} gauge")
        print(f"noxvante_batch_{metric} {value}")
    sys.exit(1 if stats["attention"] else 0)
