import ipaddress
import re
from urllib.parse import urlsplit

import idna

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
ROUTINE_PARAMETER = re.compile(r"(?:page=[0-9]{1,5}|lang=[a-z]{2}(?:-[A-Z]{2})?|utm_(?:source|medium|campaign)=[a-zA-Z0-9_-]{1,64})")


def normalize(text):
    """Validate the authority before applying any hostname policy."""
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 or c == "\\" for c in text):
        raise ValueError("Invalid URL character")
    target = text if re.match(r"^https?://", text, re.I) else "https://" + text
    parsed = urlsplit(target)
    host = parsed.hostname or ""
    if parsed.username is not None or not host:
        raise ValueError("Enter a web address without embedded credentials")
    port = parsed.port
    if parsed.netloc.startswith("["):
        if not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::\d+)?", parsed.netloc):
            raise ValueError("Invalid IPv6 authority")
        host = f"[{ipaddress.IPv6Address(host)}]"
    else:
        host = idna.encode(host.removesuffix("."), uts46=True).decode("ascii").lower()
        labels = host.split(".")
        if len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(x) for x in labels):
            raise ValueError("Invalid DNS host")
        if len(labels) >= 3:
            host = host.removeprefix("www.")
    standard_port = port is None or port == (443 if parsed.scheme == "https" else 80)
    authority = host if standard_port else f"{host}:{port}"
    # Preserve path, query, and fragment as entered, including empty separators.
    suffix = target.split("://", 1)[1][len(parsed.netloc):]
    # Ignore conventional pagination, language and campaign parameters only when
    # their values have the expected simple form. Keep other query evidence.
    path_query, fragment_mark, fragment = suffix.partition("#")
    path, query_mark, query = path_query.partition("?")
    if query_mark and query:
        remaining = [part for part in query.split("&") if not ROUTINE_PARAMETER.fullmatch(part)]
        path_query = path + ("?" + "&".join(remaining) if remaining else "")
    return host, authority + path_query + fragment_mark + fragment, standard_port
