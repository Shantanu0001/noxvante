"""Zeek JSON input, offline window aggregation and independent label evaluation."""
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from ipaddress import ip_address
import json
import math
import re
from domains import canonical, Invalid


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Invalid("duplicate_key")
    return obj


def reject_constant(_):
    raise Invalid("invalid_json_number")


def obj(line, *, parse_float=float):
    try:
        data = json.loads(line, object_pairs_hook=unique_fields,
                          parse_constant=reject_constant, parse_float=parse_float)
    except Invalid:
        raise
    except (ValueError, RecursionError, InvalidOperation):
        raise Invalid("invalid_json") from None
    if not isinstance(data, dict):
        raise Invalid("expected_object")
    return data


def client(value):
    if isinstance(value, str) and "%" not in value and len(value) <= 45:
        try:
            return str(ip_address(value))
        except ValueError:
            pass
    raise Invalid("invalid_client_ip")


# DNS header and extended RCODE names. Zeek also labels 3842 as BADSIG.
RCODES = {
    "NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "NOTIMP": 4,
    "REFUSED": 5, "YXDOMAIN": 6, "YXRRSET": 7, "NXRRSET": 8, "NOTAUTH": 9,
    "NOTZONE": 10, "DSOTYPENI": 11, "BADVERS": 16, "BADSIG": 16, "BADKEY": 17,
    "BADTIME": 18, "BADMODE": 19, "BADNAME": 20, "BADALG": 21, "BADTRUNC": 22,
    "BADCOOKIE": 23,
    **{f"UNASSIGNED-{n}": n for n in range(11, 16)},
}


def response(data):
    number, name = data.get("rcode"), data.get("rcode_name")
    if number is not None and (type(number) is not int or not 0 <= number <= 4095):
        raise Invalid("bad_rcode")
    if name is not None and name != "-":
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", name) or name.isdecimal():
            raise Invalid("bad_rcode_name")
        name = name.upper()
        expected = RCODES.get(name)
        if expected is None:
            # Preserve numeric extensions and the packet adapters' RCODE<n> notation.
            match = re.fullmatch(r"RCODE(0|[1-9][0-9]{0,3})", name)
            if not match or int(match[1]) > 4095:
                raise Invalid("unsupported_rcode_name")
            expected = int(match[1])
        if name == "BADSIG" and number == 3842:
            expected = 3842
        if number is not None and number != expected:
            raise Invalid("conflicting_rcode")
        number = expected
    if number is None:
        return "missing"
    if number == 3:
        return "nx"
    if number == 0:
        return "ok"
    return "other"


class Excluded(Exception):
    """Valid sensor records outside the selected response stream."""


def eve_response(data):
    if not isinstance(data.get("event_type"), str):
        raise Invalid("missing_eve_type")
    if data["event_type"] != "dns":
        raise Excluded("non_dns")
    dns = data.get("dns")
    if not isinstance(dns, dict) or type(dns.get("version")) is not int or dns["version"] != 3:
        raise Invalid("expected_eve_v3")
    if dns.get("type") == "request":
        raise Excluded("dns_request")
    if dns.get("type") not in ("response", "answer") or dns.get("qr", True) is not True:
        raise Invalid("bad_dns_direction")
    queries = dns.get("queries")
    if not isinstance(queries, list) or len(queries) != 1 or not isinstance(queries[0], dict):
        raise Invalid("expected_one_question")
    question = queries[0]
    if question.get("rrname_truncated") or dns.get("tc"):
        raise Invalid("truncated_dns")
    stamp = data.get("timestamp")
    try:
        if not isinstance(stamp, str) or len(stamp) > 40 or "T" not in stamp:
            raise ValueError
        parsed = datetime.fromisoformat(stamp)
        if parsed.tzinfo is None:
            raise ValueError
        ts = parsed.astimezone(timezone.utc).replace(microsecond=0).timestamp()
    except (ValueError, OverflowError, OSError):
        raise Invalid("invalid_eve_timestamp") from None
    if not dns.get("rcode") or dns["rcode"] == "-":
        raise Invalid("missing_eve_rcode")
    return {"ts": ts, "id.orig_h": data.get("dest_ip"), "query": question.get("rrname"),
            "rcode_name": dns["rcode"], "opcode": dns.get("opcode", 0)}


def event(line, psl, seconds, offset, sensor="zeek"):
    # Preserve decimal Unix seconds until flooring, even one ns below a boundary.
    data = obj(line, parse_float=Decimal if sensor == "zeek" else float)
    if sensor == "eve3":
        data = eve_response(data)
    opcode = data.get("opcode", 0)
    if type(opcode) is not int:
        raise Invalid("bad_opcode")
    if opcode != 0:
        raise Invalid("non_query_opcode")
    ts = data.get("ts")
    if type(ts) not in (int, float, Decimal) or not 0 <= ts < 253402300800:
        raise Invalid("invalid_timestamp")
    start = (int(ts) - offset) // seconds * seconds + offset
    ip = client(data.get("id.orig_h"))
    host = canonical(data.get("query"))
    if host.endswith((".in-addr.arpa", ".ip6.arpa")):
        raise Invalid("reverse_lookup")
    site, explicit = psl.site(host)
    return (start, ip, host, site, explicit, response(data))


def initialize(db):
    db.executescript("""
        CREATE TABLE watch(host TEXT PRIMARY KEY, sid INTEGER UNIQUE, rev INTEGER, since INTEGER, until INTEGER, owner TEXT, source TEXT) WITHOUT ROWID;
        CREATE TABLE truth(start INTEGER, ip TEXT, label INTEGER, PRIMARY KEY(start,ip)) WITHOUT ROWID;
        CREATE TABLE observations(
            start INTEGER, ip TEXT, host TEXT, site TEXT, known INTEGER,
            nx INTEGER, ok INTEGER, other INTEGER, missing INTEGER,
            PRIMARY KEY(start,ip,host)) WITHOUT ROWID;
    """)


def ingest(db, record):
    start, ip, host, site, known, code = record
    db.execute("""
        INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(start,ip,host) DO UPDATE SET
        nx=nx+excluded.nx, ok=ok+excluded.ok, other=other+excluded.other,
        missing=missing+excluded.missing
    """, (start, ip, host, site, known, code == "nx", code == "ok",
          code == "other", code == "missing"))


def truth_key(line, seconds, offset):
    row = obj(line)
    start, label = row.get("start"), row.get("label")
    if type(start) is not int or not -offset - seconds <= start < 253402300800 or (start-offset) % seconds:
        raise Invalid("unaligned_time")
    if type(label) is not int or label not in (0, 1):
        raise Invalid("expected_binary_label")
    return start, client(row.get("client")), label


QUERY = """
    SELECT o.start, o.ip, SUM(nx), SUM(ok), SUM(other), SUM(missing),
           COUNT(*), COUNT(DISTINCT CASE WHEN nx>0 AND known THEN site END),
           COUNT(DISTINCT CASE WHEN nx>0 AND NOT known THEN site END),
           COUNT(w.host), MIN(w.host), MIN(w.sid), MIN(CASE WHEN nx>0 AND known THEN o.host END),
           t.label
    FROM observations o LEFT JOIN watch w ON o.host=w.host AND o.start>=w.since AND o.start+?<=w.until
    LEFT JOIN truth t ON o.start=t.start AND o.ip=t.ip
    GROUP BY o.start, o.ip ORDER BY o.start, o.ip
"""


def windows(db, args):
    for row in db.execute(QUERY, (args.seconds,)):
        (start, ip, nx, ok, other, missing, names, sites, unknown, hits, hit, first_sid, sample, label) = row
        answered = nx + ok + other
        ratio = nx / answered if answered else None
        burst = sites >= args.min_sites and ratio is not None and ratio >= args.min_ratio
        reasons = []
        if burst:
            reasons.append("distinct_nxdomain_burst")
        if hits:
            reasons.append("watchlist_exact")
        yield dict(kind="window", client=ip, start=start, end=start + args.seconds,
                   events=answered + missing, answered=answered, nxdomain=nx,
                   noerror=ok, other_response=other, missing_response=missing,
                   distinct_hosts=names, distinct_nx_sites=sites, unlisted_nx_sites=unknown,
                   nx_fraction=ratio, nx_example=sample, exact_hosts=hits, exact_example=hit, lowest_matched_sid=first_sid,
                   review=bool(reasons), reasons=reasons), label


def wilson(success, total):
    if not total:
        return None
    p, z = success / total, 1.959963984540054
    den = 1 + z*z/total
    center = (p + z*z/(2*total))/den
    width = z * math.sqrt((p*(1-p) + z*z/(4*total))/total) / den
    return [max(0, center-width), min(1, center+width)]


class Evaluation:
    def __init__(self):
        self.counts = {k: Counter() for k in ("burst", "exact", "combined")}

    def add(self, row, label):
        hits = ("distinct_nxdomain_burst" in row["reasons"], row["exact_hosts"] > 0, row["review"])
        for table, hit in zip(self.counts.values(), hits):
            table[("t" if hit == bool(label) else "f") + ("p" if hit else "n")] += 1

    def metrics(self):
        out = {}
        for key, table in self.counts.items():
            tp, fp, tn, fn = (table[k] for k in ("tp", "fp", "tn", "fn"))
            result = dict(tp=tp, fp=fp, tn=tn, fn=fn)
            for name, a, n in [("precision", tp, tp+fp), ("recall", tp, tp+fn),
                               ("false_positive_rate", fp, fp+tn)]:
                result[name] = a/n if n else None
                result[name + "_wilson95"] = wilson(a, n)
            out[key] = result
        return out
