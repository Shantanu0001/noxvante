"""Offline import of reviewed STIX 2.1 exact domain indicators and MISP event attributes."""
from datetime import datetime
from hashlib import sha256
import re
from uuid import UUID
from domains import canonical
from ops import bounded_read, StopBatch
from telemetry import obj

TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}")
PATTERN = re.compile(r"\[\s*domain-name:value\s*=\s*'([^'\\]+)'\s*\]")


def timestamp(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.]0{1,6})?Z",value):
        raise ValueError("expected_utc_timestamp")
    t = datetime.fromisoformat(value)
    if t.microsecond:
        raise ValueError("validity_requires_whole_seconds")
    return int(t.timestamp())


def check_entry(sid, rev, host, start, end, owner, source, psl):
    if not all(isinstance(x,str) and TAG.fullmatch(x) for x in (owner,source)):
        raise ValueError("invalid_owner_or_source")
    if not (type(sid) is type(rev) is int and 1000000 <= sid <= 2147483647 and 0 < rev <= 2147483647):
        raise ValueError("invalid_rule_identity")
    if not 0 <= start < end < 253402300800:
        raise ValueError("invalid_validity_period")
    name = canonical(host)
    psl.site(name)
    return sid,rev,name,start,end,owner,source


def source_uuid(value):
    """Accept a non-nil hyphenated UUID and normalize case before deduplication."""
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("invalid_source_uuid")
    try:
        identifier = UUID(value)
    except ValueError:
        raise ValueError("invalid_source_uuid") from None
    if not identifier.int or str(identifier) != value.lower():
        raise ValueError("invalid_source_uuid")
    return str(identifier)


def stix(bundle):
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("expected_stix_bundle")
    seen = set()
    for item in bundle["objects"]:
        if not isinstance(item,dict) or item.get("type") != "indicator":
            raise ValueError("indicator_only_bundle_required")
        ident = item.get("id")
        if not isinstance(ident,str) or not ident.startswith("indicator--"):
            raise ValueError("invalid_indicator_id")
        ident = "indicator--" + source_uuid(ident[len("indicator--"):])
        if ident in seen:
            raise ValueError("invalid_or_multiple_indicator_versions")
        seen.add(ident)
        if item.get("spec_version") != "2.1" or item.get("pattern_type") != "stix":
            raise ValueError("expected_stix21")
        if item.get("revoked", False) is not False:
            raise ValueError("revoked_indicator")
        if item.get("object_marking_refs") or item.get("granular_markings"):
            raise ValueError("marked_indicator_requires_review")
        pattern = item.get("pattern")
        match = PATTERN.fullmatch(pattern) if isinstance(pattern,str) else None
        if not match:
            raise ValueError("exact_domain_pattern_required")
        yield (item.get("x_noxvante_sid"), item.get("x_noxvante_rev"), match[1],
               timestamp(item.get("valid_from")), timestamp(item.get("valid_until")),ident)


def distribution(node, *, attribute=False):
    # The reduced MISP profile uses canonical JSON strings. Group access needs live review.
    code = node.get("distribution")
    allowed = ("0", "1", "2", "3", "5") if attribute else ("0", "1", "2", "3")
    if (code not in allowed or node.get("sharing_group_id", "0") != "0"
            or node.get("Tag", []) != [] or node.get("deleted", False) is not False):
        raise ValueError("unsupported_misp_distribution_or_marking")
    return code


def misp(bundle, start, end, *, handling=None):
    event = bundle.get("Event")
    if set(bundle) != {"Event"} or not isinstance(event, dict) or not isinstance(event.get("Attribute"), list):
        raise ValueError("expected_misp_event")
    common = {"uuid", "distribution", "sharing_group_id", "Tag", "deleted"}
    if set(event) - common - {"Attribute", "Org", "Orgc", "Object"} or event.get("Object", []) != []:
        raise ValueError("restricted_misp_event")
    parent = distribution(event)
    for name in ("Org", "Orgc"):
        org = event.get(name)
        if not isinstance(org, dict) or set(org) != {"uuid"}:
            raise ValueError("expected_misp_organisation")
    audience = source_uuid(event["Org"]["uuid"])
    if source_uuid(event["Orgc"]["uuid"]) != audience:
        raise ValueError("unsupported_misp_ownership")
    event_id = source_uuid(event.get("uuid"))
    if handling is not None:
        handling.update(event_uuid=event_id, audience=audience, parent=parent, attributes={})
    fields = common | {"type", "value", "to_ids", "disable_correlation",
                       "x_noxvante_sid", "x_noxvante_rev"}
    for item in event["Attribute"]:
        if (not isinstance(item, dict) or set(item) - fields or item.get("type") not in ("domain", "hostname")
                or item.get("to_ids") is not True or item.get("disable_correlation", False) is not False):
            raise ValueError("unsupported_misp_attribute")
        child = distribution(item, attribute=True)
        ident = "misp:" + source_uuid(item.get("uuid"))
        if handling is not None:
            effective = parent if child == "5" else str(min(int(parent), int(child)))
            handling["attributes"][ident] = (child, effective)
        yield (item.get("x_noxvante_sid"), item.get("x_noxvante_rev"), item.get("value"),
               timestamp(start), timestamp(end), ident)


def approve_misp(args, digest, handling):
    """Match a separately reviewed record. Authenticating its issuer is an operator duty."""
    if not args.output or not args.misp_approval or args.misp_approval == "-" or not args.audience_org:
        raise StopBatch("misp_approval_audience_and_output_required", 2)
    raw = bounded_read(args.misp_approval, 8192)
    approval = obj(raw.decode("utf8"))
    expected = dict(schema=1, scope="internal-detection", source_sha256=digest,
                    audience_org=handling["audience"], owner=args.owner,
                    valid_from=args.valid_from, valid_until=args.valid_until)
    if (type(approval.get("schema")) is not int or approval != expected
            or source_uuid(args.audience_org) != handling["audience"]):
        raise StopBatch("misp_approval_mismatch", 2)
    return sha256(raw).hexdigest()


def convert(db,args,psl,report):
    if args.source=="stix" and (args.valid_from or args.valid_until):
        raise StopBatch("stix_validity_override",2)
    if args.source == "stix" and (args.misp_approval is not None or args.audience_org is not None):
        raise StopBatch("unexpected_misp_options", 2)
    handling = {}
    raw = bounded_read(args.file, 8*1024*1024)
    bundle = obj(raw.decode("utf-8-sig"))
    source = stix(bundle) if args.source == "stix" else misp(
        bundle, args.valid_from, args.valid_until, handling=handling)
    found, names, ids, references = [],set(),set(),set()
    for sid,rev,host,start,end,ident in source:
        row = check_entry(sid,rev,host,start,end,args.owner,ident,psl)
        if row[2] in names or sid in ids or ident in references:
            raise StopBatch("duplicate_indicator", 2)
        names.add(row[2])
        ids.add(sid)
        references.add(ident)
        found.append(row)
    if not found:
        raise StopBatch("no_indicators", 2)
    report["input"] = dict(accepted=len(found), rejected=0, sha256=sha256(raw).hexdigest())
    if handling:
        approval = approve_misp(args, report["input"]["sha256"], handling)
    print("# sid\trev\thost\tfrom_epoch\tuntil_epoch\towner\tsource_id")
    print("# source_sha256="+report["input"]["sha256"])
    if handling:
        print(f"# misp_scope=internal-detection audience_org={handling['audience']} approval_sha256={approval}")
        print(f"# event_uuid={handling['event_uuid']} event_distribution={handling['parent']}")
    for row in sorted(found):
        if handling:
            child, effective = handling["attributes"][row[-1]]
            print(f"# misp_sid={row[0]} attribute_distribution={child} effective_distribution={effective}")
        print(*row, sep="\t")
