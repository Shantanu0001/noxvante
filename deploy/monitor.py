"""Export aggregate metrics from a trusted local batch audit stream. No individual identifiers."""
import argparse
import json
import re
import sys


def stream_identity(record):
    # Older example streams lack both fields. Never pool them with managed jobs.
    sensor = record.get("sensor")
    digest = record.get("config_sha256")
    if "sensor" in record and sensor not in ("zeek", "eve3"):
        raise ValueError
    if "config_sha256" in record:
        if sensor is None or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError
    return sensor, digest


def measure(stream, maximum):
    identity = None
    pending = set()
    finished = set()
    totals = dict(started=0,completed=0,failed=0,qualification_failed=0,windows=0,
                  reviews=0,accepted=0,rejected=0,missing_responses=0,elapsed_ms=0)
    for raw in stream:
        if len(raw)>8192:
            raise ValueError
        record=json.loads(raw)
        kind,run=record["event"],record["run"]
        if not isinstance(run,str) or not run or run in finished or record["command"]!="detect":
            raise ValueError
        if kind=="started" and run not in pending:
            pending.add(run)
            totals["started"]+=1
            continue
        if run not in pending or kind not in ("completed","failed"):
            raise ValueError
        pending.remove(run)
        finished.add(run)
        totals[kind]+=1
        if kind=="completed":
            current = stream_identity(record)
            if identity is not None and current != identity:
                raise ValueError
            identity = current
            if type(record["status"]) is not int or record["status"] not in (0,7):
                raise ValueError
            totals["qualification_failed"]+=int(record["status"]==7)
            for key in ("windows","reviews","accepted","rejected","missing_responses","elapsed_ms"):
                v=record[key]
                if type(v) is not int or not 0<=v<2**53:
                    raise ValueError
                totals[key]+=v
            if not 0 < record["windows"] <= record["accepted"]:
                raise ValueError
            if record["reviews"] > record["windows"] or record["missing_responses"] > record["accepted"]:
                raise ValueError
    totals["unfinished"]=len(pending)
    totals["review_ratio"]=totals["reviews"]/max(1,totals["windows"])
    totals["attention"]=int(not totals["windows"] or bool(pending) or totals["failed"]>0 or
                            totals["qualification_failed"]>0 or totals["review_ratio"]>maximum)
    return totals


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-review-fraction",type=float,required=True)
    p=parser.parse_args()
    if not 0<=p.max_review_fraction<=1:
        parser.error("invalid review budget")
    try:
        stats=measure(iter(lambda:sys.stdin.buffer.readline(8193),b""),p.max_review_fraction)
    except (ValueError,KeyError,TypeError,RecursionError):
        raise SystemExit("Malformed or mixed audit stream")
    for metric,value in stats.items():
        print(f"# TYPE noxvante_batch_{metric} gauge")
        print(f"noxvante_batch_{metric} {value}")
    sys.exit(1 if stats["attention"] else 0)
