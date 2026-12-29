"""Disclosure policy, point-in-time SIEM records and CMS output protection."""
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import io
import os
import subprocess
from ops import snapshot, bounded_read, StopBatch


def token_key(path):
    if path is None or path == "-":
        raise StopBatch("private_key_file_required", 2)
    with snapshot(path) as src:
        info = os.fstat(src.fileno())
        if info.st_uid != os.geteuid() or (info.st_mode & 0o7777) not in (0o400, 0o600) or info.st_nlink != 1:
            raise StopBatch("key_permissions", 2)
        key = src.read(33)
    if len(key) != 32:
        raise StopBatch("expected_32_random_bytes", 2)
    return key


def disclose(row, mode, key):
    result = row.copy()
    if mode == "raw":
        return result
    for field in ("client", "nx_example", "exact_example"):
        value = result.pop(field)
        if mode == "token" and value is not None:
            prefix = "ip:" if field == "client" else "dns:"
            result[field+"_token"] = hmac.new(key, (prefix+value).encode(), "sha256").hexdigest()
    return result


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")


def format_window(row, layout, sensor):
    if layout == "native":
        return row
    if layout == "ecs":
        result = {"@timestamp": stamp(row["start"]), "event": {
            "kind": "alert", "category": ["network"], "type": ["info"],
            "dataset": "noxvante.dns", "start": stamp(row["start"]), "end": stamp(row["end"])},
            "network": {"protocol":"dns"}, "observer": {"product":sensor},
            "rule": {"name":"NOXVANTE DNS review"}, "noxvante":row}
        if "client" in row:
            result["client"] = {"ip":row["client"]}
        return result
    return {"time":row["start"],"sourcetype":"noxvante:dns","event":row}


def recipient(path, expected):
    if path is None:
        return None
    data = bounded_read(path, 65536)
    if not data or sha256(data).hexdigest() != expected:
        raise StopBatch("certificate_pin_mismatch", 3)
    return data


@contextmanager
def encrypted(dest, cert):
    """Stream plaintext to OpenSSL, leaving ciphertext only in the staged report."""
    if not cert:
        raise StopBatch("missing_encryption_certificate", 2)
    fd = os.memfd_create("noxvante-recipient", os.MFD_CLOEXEC)
    with os.fdopen(fd, "wb") as f:
        f.write(cert)
        f.flush()
        name = f"/proc/self/fd/{fd}"
        env = {"PATH":"/usr/bin:/bin", "LC_ALL":"C"}
        def execute(args, **kwargs):
            return subprocess.run(["/usr/bin/openssl", *args], pass_fds=(fd,), env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=10, **kwargs)
        if execute(["x509","-in",name,"-noout","-checkend","0"], stdin=subprocess.DEVNULL).returncode:
            raise StopBatch("expired_or_invalid_certificate", 3)
        args = ["/usr/bin/openssl", "cms", "-encrypt", "-binary", "-aes-256-gcm",
                "-outform", "DER", "-recip", name, "-keyopt", "rsa_padding_mode:oaep",
                "-keyopt", "rsa_oaep_md:sha256"]
        child = subprocess.Popen(args, pass_fds=(fd,), env=env, stdin=subprocess.PIPE,
                                 stdout=dest, stderr=subprocess.DEVNULL)
        try:
            with io.TextIOWrapper(child.stdin, encoding="utf-8") as writer:
                with redirect_stdout(writer):
                    yield
            if child.wait(timeout=60) != 0:
                raise StopBatch("encryption_failed", 4)
        except subprocess.TimeoutExpired:
            raise StopBatch("encryption_timeout", 4) from None
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
