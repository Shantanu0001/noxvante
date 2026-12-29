"""Offline hostname normalization, suffix lookup and descriptive statistics."""
from collections import Counter
from hashlib import sha256
from math import log2
from pathlib import Path
import re
import zipfile
from ops import bounded_read

import idna

DEFAULT_LIST = Path(__file__).resolve().with_name("public_suffix_list.dat")
LDH = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class Invalid(ValueError):
    """Fixed reason codes only. Never echo raw DNS input into logs."""


def canonical(value):
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise Invalid("invalid_hostname")
    try:
        if value.isascii():
            host = value.lower()
        else:
            host = idna.encode(value, uts46=True, std3_rules=True).decode("ascii")
        host = host.removesuffix(".")
        if not host or len(host) > 253:
            raise Invalid("hostname_length")
        for part in host.split("."):
            if not LDH.fullmatch(part):
                raise Invalid("invalid_label")
            if part.startswith("xn--"):
                idna.decode(part)
    except (UnicodeError, idna.IDNAError):
        raise Invalid("invalid_idna") from None
    if "." not in host or host.rsplit(".", 1)[1].isdigit():
        raise Invalid("single_label_or_numeric_suffix")
    return host


class Suffixes:
    """Longest matching rule with exception priority, including PRIVATE."""
    def __init__(self, path=DEFAULT_LIST):
        archive = getattr(globals().get("__loader__"), "archive", None)
        if archive and path == DEFAULT_LIST:
            with zipfile.ZipFile(archive) as bundle:
                data = bundle.read("public_suffix_list.dat")
        else:
            data = bounded_read(path, 4*1024*1024)
        self.digest = sha256(data).hexdigest()
        self.exact, self.wild, self.exceptions = set(), set(), set()
        markers = []
        for line in data.decode("utf-8-sig").splitlines():
            line = line.strip()
            if line.startswith("// ==="):
                markers.append(line)
            if not line or line.startswith("//"):
                continue
            s = line.split()[0]
            target = self.exact
            if s.startswith("!"):
                target, s = self.exceptions, s[1:]
            elif s.startswith("*."):
                target, s = self.wild, s[2:]
            # Prepend a dummy label to normalize one-label suffixes too.
            target.add(canonical("x." + s)[2:])
        expected = [f"// ==={edge} {kind} DOMAINS===" for kind in ("ICANN", "PRIVATE")
                    for edge in ("BEGIN", "END")]
        if markers != expected or not {"com", "co.uk", "github.io"} <= self.exact:
            raise ValueError("expected complete ICANN and PRIVATE suffix list")
        self.size = sum(map(len, (self.exact, self.wild, self.exceptions)))

    def site(self, host):
        labels = host.split(".")
        # The implicit wildcard allows local/unknown suffixes. Report these.
        n = 1
        explicit = False
        for i in range(len(labels)):
            tail = ".".join(labels[i:])
            if tail in self.exceptions:
                n, explicit = len(labels) - i - 1, True
                break
            if tail in self.exact:
                n, explicit = max(n, len(labels) - i), True
            if i and tail in self.wild:
                n, explicit = max(n, len(labels) - i + 1), True
        if len(labels) <= n:
            raise Invalid("suffix_only")
        return ".".join(labels[-n - 1:]), explicit


def entropy(label):
    return -sum((n / len(label)) * log2(n / len(label)) for n in Counter(label).values()) + 0.0


class Statistics:
    def __init__(self):
        self.count = self.no_vowels = self.total_length = 0
        self.entropy_sum = 0.0
        self.lengths, self.chars, self.pairs = Counter(), Counter(), Counter()

    def add(self, label):
        h = entropy(label)
        self.count += 1
        self.entropy_sum += h
        self.total_length += len(label)
        self.no_vowels += not any(x in "aeiou" for x in label)
        self.lengths[len(label)] += 1
        self.chars.update(label)
        self.pairs.update(label[i:i + 2] for i in range(len(label) - 1))
        return h

    def summary(self):
        n = self.count or 1
        return dict(count=self.count, avg_entropy=round(self.entropy_sum / n, 4),
                    avg_length=round(self.total_length / n, 2),
                    top_chars=self.chars.most_common(10), top_bigrams=self.pairs.most_common(10),
                    length_distribution=dict(sorted(self.lengths.items())),
                    no_vowel_ratio=round(self.no_vowels / n, 4))
