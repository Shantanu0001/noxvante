"""Expire only approved reports in an exclusively controlled Linux outbox. Dry run by default."""
import argparse
import json
import os
import re
import stat
import time


def expire(directory,days,apply=False):
    if not 1 <= days <= 3650:
        raise ValueError("days must be between 1 and 3650")
    cutoff = time.time()-86400*days
    eligible = removed = 0
    fd = os.open(directory,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        root = os.fstat(fd)
        if root.st_uid != os.geteuid() or root.st_mode & 0o077:
            raise PermissionError("use an owner-only dedicated outbox")
        for name in os.listdir(fd):
            if not re.fullmatch(r"noxvante_[A-Za-z0-9_]{1,100}\.(jsonl|cms)",name):
                continue
            info = os.stat(name,dir_fd=fd,follow_symlinks=False)
            if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                    and info.st_mtime < cutoff and not info.st_mode & 0o077):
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
    return dict(days=days,eligible=eligible,removed=removed,dry_run=not apply)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("outbox")
    p.add_argument("--days",required=True,type=int)
    p.add_argument("--apply",action="store_true")
    args = p.parse_args()
    print(json.dumps(expire(args.outbox,args.days,args.apply)))
