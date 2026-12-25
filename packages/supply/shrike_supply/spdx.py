"""Puts licence names and SPDX expressions into broad classes. The classes are Shrike's own simplification."""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import StrEnum

MAX_LENGTH = 1000
MAX_DEPTH = 20


class Class(StrEnum):
    """From least to most demanding for a proprietary product. `unknown` could be anything from weak to strong."""

    PERMISSIVE = "permissive"
    WEAK = "weak_copyleft"
    UNKNOWN = "unknown"
    STRONG = "strong_copyleft"
    NETWORK = "network_copyleft"
    RESTRICTED = "restricted_use"

    @property
    def rank(self) -> int:
        return list(Class).index(self)

    @property
    def label(self) -> str:
        return self.value.replace("_", " ")


KNOWN = {name: kind for kind, names in {
    Class.PERMISSIVE: """0bsd afl-2.0 afl-2.1 afl-3.0 apache apache-1.1 apache-2 apache-2.0 apache2 apache2.0 artistic-2.0 asl-2.0
        blueoak-1.0.0 boost-1.0 bsd bsd-1-clause bsd-2 bsd-2-clause bsd-2-clause-patent bsd-3 bsd-3-clause bsd-3-clause-clear
        bsd-4-clause bsd-source-code 2-clause-bsd 3-clause-bsd new-bsd modified-bsd simplified-bsd bsl-1.0 bzip2-1.0.6 cc-by-3.0
        cc-by-4.0 cc0 cc0-1.0 cc0-1.0-universal curl ecl-2.0 expat ftl hpnd icu ijg isc isc-iscl libpng libpng-2.0 mit mit-0
        mit-cmu mit-expat mit-x11 mulanpsl-2.0 ncsa openssl postgresql psf psf-2.0 public-domain python-2.0 python-2.0.1
        python-foundation unicode-3.0 unicode-dfs-2016 unlicense unlicense-unlicense upl-1.0 vim w3c wtfpl x11 zlib zpl-2.1""",
    Class.WEAK: """cddl-1.0 cddl-1.1 common-development-and-distribution-1.0 cpl-1.0 eclipse-public-1.0 eclipse-public-2.0
        epl-1.0 epl-2.0 mozilla-public-2.0 mozilla-public-2.0-mpl-2.0 mpl-1.1 mpl-2 mpl-2.0 ms-pl ms-rl ofl-1.1
        gpl-2.0-with-classpath-exception gpl-2.0-with-gcc-exception gpl-3.0-with-gcc-exception
        gpl-2.0-with-font-exception gpl-2.0-with-bison-exception gpl-2.0-with-autoconf-exception
        gpl-3.0-with-autoconf-exception""",
    Class.STRONG: "cc-by-sa-3.0 cc-by-sa-4.0 cecill-2.1 odbl-1.0 qpl-1.0 sleepycat",
    Class.NETWORK: "cpal-1.0 eupl-1.1 eupl-1.2 osl-3.0 rpl-1.5 sspl-1.0",
    Class.RESTRICTED: "bsl-1.1 busl-1.1 elastic-2.0 commons-clause fsl-1.1-mit fsl-1.1-apache-2.0 fsl-1.1-alv2",
}.items() for name in names.split()}
# These allow linking from other software, or using a tool's output, without passing the licence on.
LINKING = ("classpath", "gcc-exception", "font-exception", "bison-exception", "autoconf-exception", "openjdk-assembly",
           "linking-exception", "universal-foss-exception", "swi-exception")
NOISE = {"the", "license", "licence", "licensed", "version", "v", "software"}
OR_LATER = re.compile(r"[ (-]or[ -](?:any[ -])?(?:later|newer|greater)(?:[ -]version)?\b", re.IGNORECASE)
TOKEN = re.compile(r"[()]|[^\s()]+")
OPERATORS = {"and", "or", "with"}


def simplify(name: str) -> str:
    words = [re.sub(r"^v(?=\d)", "", word) for word in re.findall(r"[a-z0-9.]+", OR_LATER.sub(" ", name).lower())]
    return "-".join(word for word in words if word not in NOISE).removesuffix("-only")


def _gnu(key: str) -> Class | None:
    """The GNU licences under their many names. Judged by the first word, so "MIT, GPL compatible" is not one."""
    first = key.partition("-")[0]
    if first.startswith("agpl") or first == "affero" or key.startswith("gnu-affero"):
        return Class.NETWORK
    if first.startswith("lgpl") or key.startswith(("gnu-lesser", "gnu-library", "lesser-general", "gnu-lgpl")):
        return Class.WEAK
    if first.startswith("gpl") or key.startswith(("gnu-general", "general-public", "gnu-gpl")):
        return Class.WEAK if "classpath" in key or key.endswith("-cpe") else Class.STRONG
    return None


def _name(name: str, own: Mapping[str, Class]) -> Class:
    key = simplify(name)
    if key in own:
        return own[key]
    if key.startswith(("cc-by-nc", "polyform-")):
        return Class.RESTRICTED
    return KNOWN.get(key) or _gnu(key) or Class.UNKNOWN


class _Parser:
    """OR binds weakest, then AND, then WITH. The words between operators form one name."""

    def __init__(self, tokens: list[str], own: Mapping[str, Class]) -> None:
        self.tokens, self.own, self.at = tokens, own, 0

    def peek(self) -> str:
        return self.tokens[self.at].lower() if self.at < len(self.tokens) else ""

    def take(self, word: str) -> bool:
        found = self.peek() == word
        self.at += found
        return found

    def any_of(self) -> Class:
        kinds = [self.all_of()]
        while self.take("or"):
            kinds.append(self.all_of())
        return min(kinds, key=lambda kind: kind.rank)

    def all_of(self) -> Class:
        kinds = [self.one()]
        while self.take("and"):
            kinds.append(self.one())
        return max(kinds, key=lambda kind: kind.rank)

    def words(self) -> str:
        start = self.at
        while self.peek() not in {"", "(", ")", *OPERATORS}:
            self.at += 1
        if start == self.at:
            raise ValueError("a name is missing")
        return " ".join(self.tokens[start:self.at])

    def one(self) -> Class:
        if self.take("("):
            kind = self.any_of()
            if not self.take(")"):
                raise ValueError("a bracket is missing")
            return kind
        kind = _name(self.words(), self.own)
        if not self.take("with"):
            return kind
        exception = simplify(self.words())
        if exception.startswith("commons-clause"):
            return Class.RESTRICTED
        eased = kind in {Class.STRONG, Class.NETWORK} and any(word in exception for word in LINKING)
        return Class.WEAK if eased else kind


def classify(text: str, own: Mapping[str, Class] | None = None) -> Class:
    """The class of a licence name or expression. With a choice, the easiest counts; otherwise the strictest."""
    own = own or {}
    if len(text) > MAX_LENGTH or text.count("(") > MAX_DEPTH:
        return Class.UNKNOWN
    text = OR_LATER.sub(" ", text)  # so that its "or" is not taken for a choice
    whole = simplify(text)
    if whole in own or whole in KNOWN:
        return _name(text, own)
    tokens = TOKEN.findall(text)
    if not OPERATORS & {token.lower() for token in tokens}:
        return _name(" ".join(tokens), own)
    parser = _Parser(tokens, own)
    try:
        kind = parser.any_of()
    except ValueError:
        return Class.UNKNOWN
    return kind if parser.at == len(tokens) else Class.UNKNOWN
