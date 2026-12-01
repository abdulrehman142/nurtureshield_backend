"""Offline URL parsing and impersonation checks."""
import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from itertools import chain
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
import tldextract

DATA = Path(__file__).with_name("data")
PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)
BRANDS = tuple(line for line in (DATA / "brand_domains.txt").read_text().splitlines()
               if line and not line.startswith("#"))
SKELETON = {int(code, 16): value for code, value in
            (line.split("\t") for line in (DATA / "ascii-skeleton-icu78.3.tsv").read_text().splitlines())}
REDIRECT_KEYS = {"url", "next", "redirect", "redirect_url", "redirect_uri", "redirecturl",
                 "target", "destination", "dest", "continue", "return", "returnurl", "return_url", "q"}
SENSITIVE = re.compile(r"(?<![a-z])(login|signin|verify|password|credential|wallet|payment)(?![a-z])", re.I)


@dataclass(frozen=True)
class Address:
    host: str
    standard_port: bool
    userinfo: bool
    path: str
    query: str
    fragment: str
    model_text: str


def normalize(text):
    if not text or any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in text):
        raise ValueError("Invalid URL character")
    explicit = re.match(r"^[a-z][a-z0-9+.-]*://", text, re.I)
    parsed = urlsplit(text if explicit else "https://" + text)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("Invalid HTTP(S) authority")
    port = parsed.port
    authority = parsed.netloc.rsplit("@", 1)[-1]
    model_text = text
    if authority.startswith("["):
        if not re.fullmatch(r"\[[^\]]+\](?::[0-9]*)?", authority):
            raise ValueError("Invalid IP authority")
        if re.fullmatch(r"v[0-9a-f]+\.[a-z0-9._~!$&'()*+,;=:-]+", parsed.hostname, re.I):
            host = parsed.hostname
        else:
            host = str(ipaddress.IPv6Address(parsed.hostname))
    else:
        decoded = unquote(parsed.hostname, errors="strict")
        try:
            host = idna.encode(decoded, uts46=True).decode().rstrip(".")
            if any(label.startswith("xn--") for label in host.split(".")):
                # Canonicalize only the IDN host. Keep userinfo, port and the
                # complete remainder of the URL verbatim for lexical inference.
                raw_host = authority.partition(":")[0]
                start = (explicit.end() if explicit else 0) + len(parsed.netloc) - len(authority)
                display = idna.decode(host) + ("." if decoded.endswith(".") else "")
                model_text = text[:start] + display + text[start + len(raw_host):]
        except idna.IDNAError:
            # Local registered names (e.g. an underscore) need no DNS identity.
            # Keep them model-only, and reject decoded authority delimiters.
            if not re.fullmatch(r"[a-zA-Z0-9._~!$&'()*+,;=-]+", decoded):
                raise
            host = decoded.lower()
        if re.fullmatch(r"(?:[0-9]+\.){3}[0-9]+", host):
            ipaddress.IPv4Address(host)
    return Address(host, port is None or port == (443 if parsed.scheme == "https" else 80),
                   parsed.username is not None, parsed.path, parsed.query, parsed.fragment, model_text)


@lru_cache(maxsize=2048)
def domain_parts(host):
    parts = PSL(host)
    if parts.suffix:
        return parts.subdomain, parts.domain, parts.top_domain_under_public_suffix or host
    # Use the prevailing one-label wildcard for unlisted suffixes.
    labels = host.split(".")
    return ".".join(labels[:-2]), labels[-2] if len(labels) >= 2 else host, ".".join(labels[-2:])


@lru_cache(maxsize=2048)
def skeleton(label):
    decoded = idna.decode(label) if label.startswith("xn--") else label
    return unicodedata.normalize("NFD", decoded.casefold()).translate(SKELETON).casefold()


def valid_alabel(label):
    try:
        idna.decode(label)
        return True
    except idna.IDNAError:
        return False


def one_typo(a, b):
    """One substitution, adjacent transposition, insertion or deletion."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = next((i for i in range(len(a)) if a[i] != b[i]), len(a))
    if len(a) < len(b):
        return a[i:] == b[i + 1:]
    return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def host_evidence(host, brands):
    if len(host) > 253:
        return None, ()
    return _dns_evidence(host, brands)


@lru_cache(maxsize=2048)
def _dns_evidence(host, brands):
    try:
        ipaddress.ip_address(host)
        return None, ()
    except ValueError:
        pass
    sub, label, domain = domain_parts(host)
    if not label:
        return None, ()
    if label.startswith("xn--") and not valid_alabel(label):
        return None, ()
    notes = []
    host_words = set(re.split(r"[.-]", f"{sub}.{label}"))
    for brand in brands:
        if domain == brand:
            continue
        _, name, _ = domain_parts(brand)
        if f".{brand}." in f".{sub}.":
            return "lookalike_host", (f"{host} places {brand} before the destination domain {domain}.",)
        if len(name) >= 5 and label != name and skeleton(label) == skeleton(name):
            return "lookalike_host", (f"The hostname {host} visually resembles {brand} (destination {domain}).",)
        if len(name) >= 5 and (name in host_words or
                               (len(name) >= 6 and one_typo(label, name))):
            notes.append(f"The hostname {host} is similar to {brand} (destination {domain}).")
    # A complete domain in earlier labels can mislead even without a brand entry.
    prefix = sub
    while "." in prefix:
        inner = PSL(prefix)
        if inner.top_domain_under_public_suffix:
            notes.append(f"{host} contains {inner.top_domain_under_public_suffix} before the destination domain {domain}.")
            break
        prefix = prefix.rpartition(".")[0]
    if re.search(r"(?:[a-z][0-9]){3}|[0-9]{5}", label):
        notes.append(f"The domain label {label} in {host} contains an unusual digit pattern.")
    return None, tuple(notes)


def redirects(query):
    for key, value in parse_qsl(query):
        if key.casefold() in REDIRECT_KEYS and re.match(r"^(?:https?:)?//", value, re.I):
            try:
                yield key, normalize("https:" + value if value.startswith("//") else value)
            except (ValueError, UnicodeError):
                continue


def redirect_chain(address, depth=1):
    fragment_query = address.fragment.split("?", 1)[-1]
    for key, destination in chain(redirects(address.query), redirects(fragment_query)):
        yield address, key, destination, depth
        if depth < 3 and (destination.query or destination.fragment):
            yield from redirect_chain(destination, depth + 1)


def inspect(address, brands):
    source, findings = host_evidence(address.host, brands)
    notes = list(findings)
    if address.userinfo:
        notes.append(f"The authority includes user information before the destination {address.host}.")
    terms = sorted(set(word.lower() for word in SENSITIVE.findall(unquote(
        "/".join((address.path, address.query, address.fragment))))))
    if terms and (notes or len(terms) >= 2):
        notes.append(f"The URL at {address.host} contains the terms {', '.join(terms)}.")
    for origin, key, destination, depth in redirect_chain(address):
        if destination.host == origin.host:
            if (destination.userinfo or not destination.standard_port) and len(notes) < 20:
                notes.append(f"Parameter {key} points to {destination.host} with user information or a nonstandard port.")
            if depth == 3 and len(notes) < 20 and (destination.query or destination.fragment):
                notes.append(f"Parameter {key} at {origin.host} reaches the nested redirect inspection limit.")
            continue
        match, reasons = host_evidence(destination.host, brands)
        reason = f"Parameter {key} points from {origin.host} to external hostname {destination.host}."
        if match:
            return match, [*reasons, reason, *notes]
        # Retain representative reasons while continuing to inspect every parameter.
        if len(notes) < 20 and reason not in notes:
            notes.extend([reason, *reasons])
    return source, notes
