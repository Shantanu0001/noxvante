#!/usr/bin/env python3
"""NOXVANTE 1.0.2-dev — offline DNS review. Linux, Python 3.11+."""
import argparse
import os
import signal
import subprocess
import time
import uuid
from dataclasses import asdict
from research import ClientSample
import learning
from intel import convert, check_entry
from privacy import disclose, format_window, token_key, recipient
from ops import Policy, StopBatch, audit, publish, snapshot
from telemetry import Excluded
from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import sys
from ops import bounded_read, scratch

import idna
from domains import DEFAULT_LIST, Suffixes, Statistics, Invalid, canonical
from telemetry import Evaluation, event, ingest, initialize, truth_key, windows

VERSION = "1.0.2-dev"
MAX_LINE = 65536


def emit(data, pretty=False):
    print(json.dumps(data, ensure_ascii=True, allow_nan=False, sort_keys=True,
                     indent=2 if pretty else None))


def rows(path, parse, report, strict=True, policy=None):
    excluded = Counter()
    total = 0
    counts = Counter()
    errors = Counter()
    digest = sha256()
    first = []
    def track(chunk):
        nonlocal total
        total += len(chunk)
        if policy and total > policy.max_bytes:
            raise StopBatch("source_size_limit", 5)
        digest.update(chunk)

    with snapshot(path) as stream:
        while raw := stream.readline(MAX_LINE + 1):
            track(raw)
            counts["lines"] += 1
            if policy and counts["lines"] > policy.max_lines:
                raise StopBatch("line_count_limit", 5)
            try:
                if len(raw) > MAX_LINE:
                    while raw and not raw.endswith(b"\n"):
                        raw = stream.readline(MAX_LINE + 1)
                        track(raw)
                    raise Invalid("line_too_long")
                line = raw.decode("utf-8-sig" if counts["lines"] == 1 else "utf-8").strip()
                if not line or line.startswith("#"):
                    counts["ignored"] += 1
                    continue
                item = parse(line)
            except Excluded as exc:
                excluded[str(exc)] += 1
                continue
            except (Invalid, UnicodeDecodeError) as exc:
                why = "invalid_utf8" if isinstance(exc, UnicodeDecodeError) else str(exc)
                if strict:
                    raise ValueError(f"{path} line {counts['lines']}: {why}") from None
                errors[why] += 1
                if len(first) < 5:
                    first.append([counts["lines"], why])
                continue
            counts["accepted"] += 1
            yield item
    report.update(bytes=total, excluded=dict(excluded), lines=counts["lines"], ignored=counts["ignored"], accepted=counts["accepted"],
                  rejected=errors.total(), rejection_reasons=dict(errors),
                  first_rejections=first, sha256=digest.hexdigest())
    if not counts["accepted"]:
        raise ValueError(f"{path}: no usable records ({dict(errors)})")


def manifest(db, path, psl, audit, policy=None):
    def parse(line):
        parts = line.split("\t")
        if len(parts) != 7 or not all(re.fullmatch(r"[0-9]{1,12}",parts[i]) for i in (0,1,3,4)):
            raise Invalid("indicator_fields")
        sid,rev,host,since,until,owner,source = parts
        try:
            item = check_entry(int(sid),int(rev),host,int(since),int(until),owner,source,psl)
        except ValueError:
            raise Invalid("invalid_indicator") from None
        try:
            db.execute("INSERT INTO watch VALUES(?,?,?,?,?,?,?)", (item[2],item[0],item[1],*item[3:]))
        except sqlite3.IntegrityError:
            raise Invalid("duplicate_sid_or_host") from None
    for _ in rows(path, parse, audit, policy=policy):
        pass


def rules(db, args, psl, report):
    manifest(db, args.file, psl, report["input"])
    if db.execute("SELECT 1 FROM watch WHERE lower(source) LIKE 'misp:%' LIMIT 1").fetchone():
        raise StopBatch("misp_rules_export_disabled", 2)
    now = int(time.time())
    if db.execute("SELECT 1 FROM watch WHERE since>? OR until<=? LIMIT 1",(now,now)).fetchone():
        raise StopBatch("inactive_rule_indicator",3)
    print(f"# NOXVANTE {VERSION} | Suricata DNS | review only")
    print(f"# manifest_sha256={report['input']['sha256']} psl_sha256={psl.digest}")
    for host, sid, rev in db.execute("SELECT host,sid,rev FROM watch ORDER BY sid"):
        print(f'alert dns any any -> any any (msg:"NOXVANTE watchlist {host}"; '
              f'dns.query; content:"{host}"; nocase; bsize:{len(host)}; sid:{sid}; rev:{rev};)')


def analyze(db, args, psl, report):
    db.execute("CREATE TABLE names(host TEXT PRIMARY KEY,site TEXT,known INTEGER,n INTEGER) WITHOUT ROWID")

    def parse(line):
        host = canonical(line)
        site, known = psl.site(host)
        return host, site, known

    for item in rows(args.file, parse, report["input"], args.strict):
        db.execute("""INSERT INTO names VALUES (?,?,?,1)
                      ON CONFLICT(host) DO UPDATE SET n=n+1""", item)
    stats = Statistics()
    unlisted = 0
    for host, site, known, n in db.execute("SELECT * FROM names ORDER BY host"):
        label = site.partition(".")[0]
        h = stats.add(label)
        unlisted += not known
        if args.details:
            emit(dict(kind="hostname", hostname=host, site=site, label=label, occurrences=n,
                      suffix_rule="explicit" if known else "fallback", entropy=round(h, 4),
                      alabel=label.startswith("xn--"), length=len(label)))
    report.update(stats.summary(), unit="unique canonical hostname", fallback_hosts=unlisted,
                  duplicates=report["input"]["accepted"] - stats.count,
                  distinct_sites=db.execute("SELECT COUNT(DISTINCT site) FROM names").fetchone()[0])


def detect(db, args, psl, report):
    if not (0 <= args.offset < args.seconds <= 86400 and args.min_sites > 0 and 0 < args.min_ratio <= 1):
        raise ValueError("require 0 <= offset < seconds <= 86400, min-sites > 0, 0 < min-ratio <= 1")
    if args.bootstrap is not None and (not args.truth or not 200 <= args.bootstrap <= 10000):
        raise StopBatch("bootstrap_requires_labels_and_200_to_10000_replicates", 2)
    sample = ClientSample(args.bootstrap) if args.bootstrap else None
    if args.watch:
        manifest(db, args.watch, psl, report.setdefault("watch", {}), args.policy)
        if args.policy and report["watch"]["sha256"] != args.policy.watch_sha256:
            raise StopBatch("watch_digest_mismatch", 3)
    if args.truth:
        def insert(line):
            try:
                db.execute("INSERT INTO truth VALUES(?,?,?)", truth_key(line, args.seconds, args.offset))
            except sqlite3.IntegrityError:
                raise Invalid("duplicate_truth_key") from None
        for _ in rows(args.truth, insert, report.setdefault("truth", {}), policy=args.policy):
            pass
    def parse(line):
        return event(line, psl, args.seconds, args.offset, args.sensor)
    report["sensor"] = args.sensor
    report["response_coverage"] = "reply_only" if args.sensor == "eve3" else "transaction"
    fallback = 0
    for record in rows(args.file, parse, report["input"], args.strict or bool(args.truth), args.policy):
        fallback += not record[4]
        ingest(db, record)
    report["fallback_events"] = fallback
    if args.truth:
        missing = db.execute("""SELECT 1 FROM observations LEFT JOIN truth USING(start,ip)
                                WHERE label IS NULL LIMIT 1""").fetchone()
        extra = db.execute("""SELECT 1 FROM truth LEFT JOIN observations USING(start,ip)
                              WHERE host IS NULL LIMIT 1""").fetchone()
        if missing or extra:
            raise ValueError("truth keys must cover exactly the observed client windows")
    report["policy"] = dict(seconds=args.seconds, offset=args.offset,
                            min_sites=args.min_sites, min_ratio=args.min_ratio)
    if args.fit_until is not None and (args.fit_until - args.offset) % args.seconds:
        raise StopBatch("unaligned_split",2)
    trainer = learning.Trainer(args.fit_until) if args.fit_until is not None else None
    model = learning.load(args.model,report,args.model_pin) if args.model else None
    shadow = Evaluation()
    report.update(disclosure=args.privacy, layout=args.layout)
    counts = Counter(distinct_nxdomain_burst=0, watchlist_exact=0)
    evaluation = Evaluation()
    for row, label in windows(db, args):
        counts["windows"] += 1
        counts["reviews"] += row["review"]
        counts["missing_responses"] += row["missing_response"]
        counts["unlisted_nx_site_windows"] += row["unlisted_nx_sites"]
        counts.update(row["reasons"])
        if trainer:
            trainer.add(row,label)
        if model:
            row["shadow"] = learning.predict(model,row)
            counts["shadow_above_threshold"] += row["shadow"]["above_threshold"]
            if args.truth:
                shadow.add(dict(row,review=row["shadow"]["above_threshold"]),label)
        if args.truth:
            evaluation.add(row, label)
            if sample:
                sample.add(row, label)
        if not args.summary_only and (row["review"] or args.all):
            emit(format_window(disclose(row,args.privacy,args.secret),args.layout,args.sensor))
    report.update(counts)
    if args.policy:
        args.policy.quality(report)
    if trainer:
        report["trained_model"] = trainer.fit(report)
        return
    if args.truth and model:
        report["shadow_evaluation"] = shadow.metrics()["combined"]
    if sample:
        report["bootstrap"] = sample.intervals()
    if args.truth:
        report["evaluation"] = evaluation.metrics()
        if args.policy:
            report["qualification"] = args.policy.qualify(report["evaluation"])


def parser():
    root = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    root.add_argument("--version", action="version", version=VERSION)
    sub = root.add_subparsers(required=True)
    for func, help_text in [(analyze, "summarize hostnames, one per line"),
                            (detect, "review Zeek dns.log JSON lines by client and time"),
                            (convert, "convert reviewed STIX 2.1 or MISP JSON to a timed indicator TSV"),
                            (rules, "emit Suricata rules from a reviewed SID/revision/host TSV")]:
        p = sub.add_parser(func.__name__, help=help_text, description=help_text, allow_abbrev=False)
        p.set_defaults(func=func)
        p.add_argument("file", help="input path or - for stdin")
        p.add_argument("--psl", type=Path, default=DEFAULT_LIST, help="local Public Suffix List")
        p.add_argument("--output", type=Path, help="publish a new file atomically, no overwrite")
        p.add_argument("--audit", action="store_true", help="JSON status events to stderr")
        if func == convert:
            p.add_argument("--source", choices=["stix","misp"], required=True)
            p.add_argument("--owner", required=True)
            p.add_argument("--misp-approval", help="reviewed internal MISP approval JSON")
            p.add_argument("--audience-org", help="approved MISP destination organisation UUID")
            p.add_argument("--valid-from", help="MISP only, UTC timestamp")
            p.add_argument("--valid-until", help="MISP only, UTC timestamp")
        if func in (detect, analyze):
            p.add_argument("--strict", action="store_true", help="abort on first rejected row")
        if func == analyze:
            p.add_argument("--details", action="store_true", help="JSON lines with per-host records")
        if func == detect:
            p.add_argument("--privacy",choices=["redacted","token","raw"],help="default redacted")
            p.add_argument("--token-key",help="private 32-byte key file for linkable pseudonyms")
            p.add_argument("--layout",choices=["native","ecs","hec"],default="native",help="local SIEM files")
            p.add_argument("--recipient",help="RSA recipient certificate for encrypted report")
            p.add_argument("--recipient-pin",help="approved SHA256 of certificate PEM bytes")
            p.add_argument("--fit-until",type=int,help="fit a shadow model with a UTC epoch split and --truth")
            p.add_argument("--model",help="JSON shadow model, no effect on review")
            p.add_argument("--model-pin",help="approved SHA256 of shadow model bytes")
            p.add_argument("--config", type=Path, help="managed batch TOML policy, requires --output")
            p.add_argument("--sensor", choices=["zeek", "eve3"], help="Zeek JSON or Suricata EVE v3 replies")
            p.add_argument("--seconds", type=int, help="fixed window width (300)")
            p.add_argument("--offset", type=int, help="boundary offset in seconds (0)")
            p.add_argument("--min-sites", type=int, help="distinct explicit NX sites (10)")
            p.add_argument("--min-ratio", type=float, help="minimum NX / answered (0.5)")
            p.add_argument("--bootstrap", type=int, help="client-cluster resamples with --truth (200 to 10000)")
            p.add_argument("--watch", help="reviewed SID/revision/host TSV")
            p.add_argument("--truth", help="independently labeled windows, JSON lines. Forces strict mode")
            mode = p.add_mutually_exclusive_group()
            mode.add_argument("--all", action="store_true", help="include windows below review thresholds")
            mode.add_argument("--summary-only", action="store_true", help="omit per-client output")
    return root


def configure(args, report):
    args.policy = None
    args.cert = None
    if args.func != detect:
        return
    options = dict(sensor="zeek", seconds=300, offset=0, min_sites=10, min_ratio=0.5)
    if args.config:
        if any(getattr(args, key) is not None for key in (*options,"privacy","recipient_pin","model_pin")):
            raise StopBatch("policy_override", 2)
        if not args.output or "-" in (args.file, args.truth, args.watch, args.model, str(args.config), str(args.psl)):
            raise StopBatch("managed_files_required", 2)
        args.policy, digest = Policy.load(args.config)
        if (args.policy.watch_sha256 != "disabled") != bool(args.watch):
            raise StopBatch("watch_policy_mismatch", 2)
        args.privacy = args.policy.disclosure
        for name in ("recipient","model"):
            pin = getattr(args.policy,name+"_sha256")
            if (pin!="disabled") != bool(getattr(args,name)):
                raise StopBatch(name+"_policy_mismatch",2)
            setattr(args,name+"_pin",pin)
        report["config_sha256"] = digest
        report["config"] = asdict(args.policy)
    args.privacy = args.privacy or "redacted"
    if (args.privacy=="token") != bool(args.token_key):
        raise StopBatch("token_key_policy",2)
    args.secret = token_key(args.token_key) if args.token_key else None
    if args.layout!="native" and (not args.output or args.summary_only or args.all or args.truth):
        raise StopBatch("siem_requires_new_output_and_alerts_only",2)
    if args.fit_until is not None:
        if not args.truth or not args.output or args.model or args.all or args.bootstrap:
            raise StopBatch("training_requires_truth_and_new_output",2)
        args.summary_only = True
    if args.recipient_pin not in (None,"disabled") and not args.recipient:
        raise StopBatch("missing_recipient",2)
    if args.model_pin not in (None,"disabled") and not args.model:
        raise StopBatch("missing_model",2)
    if args.recipient and (not args.output or args.recipient=="-"):
        raise StopBatch("recipient_requires_new_output",2)
    args.cert = recipient(args.recipient,args.recipient_pin)
    for key, default in options.items():
        if getattr(args, key) is None:
            setattr(args, key, getattr(args.policy, key, default))


def process(args):
    report = dict(kind="summary", schema=4, command=args.func.__name__, version=VERSION,
                  idna=idna.__version__, input={})
    configure(args, report)
    psl = Suffixes(args.psl)
    if args.policy and psl.digest != args.policy.psl_sha256:
        raise StopBatch("psl_digest_mismatch", 3)
    report.update(psl_sha256=psl.digest, suffix_rules=psl.size)
    with publish(args.output, args.cert):
        with scratch() as directory:
            with closing(sqlite3.connect(Path(directory)/"batch.db")) as db:
                db.execute("PRAGMA cache_size=-8192")
                db.execute("PRAGMA trusted_schema=OFF")
                if args.policy:
                    size = db.execute("PRAGMA page_size").fetchone()[0]
                    pages = args.policy.max_db_mib*1024*1024//size
                    if db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] != pages:
                        raise StopBatch("database_limit_unavailable", 5)
                initialize(db)
                args.func(db, args, psl, report)
                if "trained_model" in report:
                    emit(report.pop("trained_model"))
                elif args.func in (detect, analyze) and getattr(args,"layout","native")=="native":
                    emit(report, pretty=args.func == analyze and not args.details)
    return report


def terminate(signum, _frame):
    raise StopBatch("interrupted", 128+signum)


def build_identity():
    """Identify installed bytes for audit grouping, independent of the version label."""
    archive = getattr(__loader__, "archive", None)
    if archive:
        return "zipapp", sha256(bounded_read(archive, 4 * 1024 * 1024)).hexdigest()
    # Direct source runs have no archive. Fingerprint the application modules
    # and bundled IDNA sources without reading arbitrary files in the checkout.
    root = Path(__file__).resolve().parent
    vendor = Path(idna.__file__).resolve().parent
    modules = ("dga", "domains", "ops", "telemetry", "research", "learning", "privacy", "intel")
    files = [root / (name + ".py") for name in modules]
    files.extend(sorted(vendor.glob("*.py")))
    digest = sha256(b"noxvante-source-v1\0")
    for path in files:
        digest.update(path.name.encode("utf8") + b"\0")
        digest.update(sha256(bounded_read(path, 4 * 1024 * 1024)).digest())
    return "source", digest.hexdigest()


def detection_metrics(args, report):
    """Bind actual defaults and data dependencies, excluding paths and secret keys."""
    data = report["input"]
    policy = dict(schema=1, sensor=report["sensor"], window=report["policy"],
                  config=report.get("config"), psl=report["psl_sha256"], idna=report["idna"],
                  watch=report.get("watch", {}).get("sha256"), model=report.get("shadow_model_sha256"),
                  disclosure=args.privacy, layout=args.layout, recipient=args.recipient_pin,
                  strict=bool(args.strict or args.truth), labeled=bool(args.truth),
                  fit_until=args.fit_until, bootstrap=args.bootstrap,
                  all_windows=args.all, summary_only=args.summary_only)
    encoded = json.dumps(policy, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return dict(policy_sha256=sha256(encoded.encode("ascii")).hexdigest(),
                lines=data["lines"], ignored=data["ignored"], excluded=data["excluded"],
                rcode_conflicts=data["rejection_reasons"].get("conflicting_rcode", 0))


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, terminate)
    p = parser()
    args = p.parse_args()
    if sum(getattr(args, key, None) == "-" for key in ("file", "watch", "truth")) > 1:
        p.error("stdin can only supply one source")
    logged = (args.audit or bool(getattr(args, "config", None))
              or getattr(args,"layout","native")!="native" or bool(getattr(args,"recipient",None)))
    job = uuid.uuid4().hex
    start = time.monotonic()

    context = {"audit_schema": 2} if args.func == detect else {}

    def log(event_name, **values):
        if logged:
            audit(event_name, run=job, version=VERSION, command=args.func.__name__,
                  elapsed_ms=round((time.monotonic()-start)*1000), **context, **values)

    log("started")
    details = {}
    try:
        if logged and args.func == detect:
            context["build_kind"], context["build_sha256"] = build_identity()
        result = process(args)
        status = 0 if result.get("qualification", {}).get("passed", True) else 7
        metrics = {k: result[k] for k in ("config_sha256", "windows", "reviews", "quality",
                                         "missing_responses", "sensor") if k in result}
        if logged and args.func == detect:
            metrics.update(detection_metrics(args, result))
        log("completed", status=status, accepted=result["input"]["accepted"],
            rejected=result["input"]["rejected"], input_sha256=result["input"]["sha256"], **metrics)
        return status
    except StopBatch as exc:
        reason, code, details = str(exc), exc.code, exc.metrics
    except KeyboardInterrupt:
        reason, code = "interrupted", 130
    except (ValueError, OverflowError, RecursionError) as exc:
        reason, code = ("invalid_input" if logged else str(exc)), 2
    except sqlite3.Error as exc:
        reason = getattr(exc, "sqlite_errorname", "database_error")
        code = 5 if reason == "SQLITE_FULL" else 4
    except (TimeoutError, subprocess.TimeoutExpired):
        reason, code = "timeout", 4
    except OSError as exc:
        reason, code = "io_error", 4
        details["errno"] = exc.errno
    except MemoryError:
        reason, code = "memory_limit", 5
    if logged:
        log("failed", reason=reason, status=code, **details)
    else:
        print(f"noxvante: {reason}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
