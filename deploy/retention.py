"""Expire only approved reports in an exclusively controlled Linux outbox. Dry run by default."""
import argparse
import json
import os
import re
import stat
import time

INSTANCE = re.compile(r"noxvante_[A-Za-z0-9_]{1,100}")
REPORT = re.compile(INSTANCE.pattern + r"\.(?:jsonl|cms)")


def skip_reason(info, cutoff):
    if not stat.S_ISREG(info.st_mode):
        return "non_regular"
    if info.st_nlink != 1:
        return "links"
    if info.st_uid != os.geteuid():
        return "owner"
    if info.st_mode & 0o077:
        return "permissions"
    if info.st_mtime >= cutoff:
        return "within_retention"
    return None


def expire(directory, days, apply=False):
    if type(apply) is not bool:
        raise ValueError("apply must be a boolean")
    if type(days) is not int or not 1 <= days <= 3650:
        raise ValueError("days must be between 1 and 3650")
    cutoff = time.time()-86400*days
    scanned = eligible = removed = 0
    reasons = dict(name=0, non_regular=0, links=0, owner=0, permissions=0, within_retention=0)
    fd = os.open(directory,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        root = os.fstat(fd)
        if root.st_uid != os.geteuid() or root.st_mode & 0o077:
            raise PermissionError("use an owner-only dedicated outbox")
        for name in os.listdir(fd):
            scanned += 1
            if not REPORT.fullmatch(name):
                reasons["name"] += 1
                continue
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            reason = skip_reason(info, cutoff)
            if reason:
                reasons[reason] += 1
                continue
            eligible += 1
            if apply:
                current = os.stat(name,dir_fd=fd,follow_symlinks=False)
                if not os.path.samestat(info,current) or info.st_ctime_ns != current.st_ctime_ns:
                    raise RuntimeError("outbox changed during evaluation")
                os.unlink(name,dir_fd=fd)
                removed += 1
        if removed:
            os.fsync(fd)
    finally:
        os.close(fd)
    return dict(days=days, eligible=eligible, removed=removed, dry_run=not apply,
                scanned=scanned, skipped=sum(reasons.values()), skip_reasons=reasons)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("outbox", nargs="?")
    p.add_argument("--days", type=int)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--check-instance", help="validate one service instance without opening an outbox")
    args = p.parse_args()
    if args.check_instance is not None:
        if args.outbox is not None or args.days is not None or args.apply:
            p.error("--check-instance must be used alone")
        if not INSTANCE.fullmatch(args.check_instance):
            p.error("invalid service instance")
    else:
        if args.outbox is None or args.days is None or not 1 <= args.days <= 3650:
            p.error("supply an outbox and --days between 1 and 3650")
        print(json.dumps(expire(args.outbox, args.days, args.apply)))
