import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import quote, urlsplit, urlunsplit

import idna

MAX_LENGTH = 2048
RESERVED_SUFFIXES = {"localhost", "local", "internal", "lan", "home", "corp", "onion", "arpa", "invalid"}
KNOWN_METADATA = {"metadata.google.com", "instance-data.ec2.internal"}
INVALID_PERCENT = re.compile(r"%(?![a-fA-F0-9]{2})")
PERCENT = re.compile(r"%[a-fA-F0-9]{2}")
ALTERNATE_IP = re.compile(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)(?:\.(?:[0-9]+|0[xX][0-9a-fA-F]+)){0,3}")


class InvalidURL(ValueError):
    pass


@dataclass(frozen=True)
class NormalizedURL:
    url: str
    hostname: str
    unicode_host: str
    is_ip: bool


def normalize(raw: str) -> NormalizedURL:
    if len(raw) > MAX_LENGTH:
        raise InvalidURL("URL длиннее 2048 символов.")
    if any(
        unicodedata.category(char).startswith("C") and unicodedata.category(char) != "Cf" for char in raw
    ):
        raise InvalidURL("URL содержит недопустимые символы.")
    raw = raw.strip()
    if not raw or any(char.isspace() for char in raw) or "\\" in raw or INVALID_PERCENT.search(raw):
        raise InvalidURL("Введите корректный HTTP или HTTPS URL.")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw):
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").removesuffix(".")
        port = parts.port
    except ValueError as exc:
        raise InvalidURL("Некорректный адрес или порт.") from exc
    if parts.scheme not in {"http", "https"} or not host or "%" in host:
        raise InvalidURL("Поддерживаются только HTTP и HTTPS.")
    if (
        host.endswith(".")
        or parts.netloc.endswith(":")
        or ("[" in parts.netloc and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", parts.netloc))
    ):
        raise InvalidURL("Некорректное доменное имя или порт.")
    if "@" in parts.netloc:
        raise InvalidURL("URL с учётными данными запрещён. Удалите часть адреса до знака @.")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if parts.netloc.startswith("[") and (literal is None or literal.version != 6):
        raise InvalidURL("В квадратных скобках допустим только IPv6-адрес.")
    if literal is not None:
        mapped = getattr(literal, "ipv4_mapped", None)
        effective = mapped or literal
        # Reject special ranges and transition mechanisms that can conceal private IPv4.
        transition = effective.version == 6 and any(
            effective in ipaddress.ip_network(prefix)
            for prefix in ("64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16")
        )
        if not effective.is_global or effective.is_multicast or effective.is_reserved or transition:
            raise InvalidURL("Внутренние и специальные IP-адреса запрещены.")
        unicode_host = host = literal.compressed
        authority = f"[{host}]" if literal.version == 6 else host
    else:
        try:
            host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower().rstrip(".")
            unicode_host = idna.decode(host)
        except (idna.IDNAError, UnicodeError) as exc:
            raise InvalidURL("Некорректное доменное имя.") from exc
        if (
            "." not in host
            or host.rsplit(".", 1)[-1] in RESERVED_SUFFIXES
            or host in KNOWN_METADATA
            or ALTERNATE_IP.fullmatch(host)
            or host.rsplit(".", 1)[-1].isdigit()
        ):
            raise InvalidURL("Внутренние и специальные домены запрещены.")
        authority = host

    if port == 0:
        raise InvalidURL("Некорректный порт.")
    if port is not None and port != {"http": 80, "https": 443}[parts.scheme]:
        authority += f":{port}"
    path = quote(parts.path or "/", safe="/%!$&'()*+,;=:@-._~")
    query = quote(parts.query, safe="/?%!$&'()*+,;=:@-._~")
    canonical = PERCENT.sub(
        lambda match: match.group().upper(), urlunsplit((parts.scheme, authority, path, query, ""))
    )
    if "?" in raw.split("#", 1)[0] and not parts.query:
        canonical += "?"
    if len(canonical) > MAX_LENGTH:
        raise InvalidURL("Нормализованный URL длиннее 2048 символов.")
    return NormalizedURL(canonical, host, unicode_host, literal is not None)


def defang(url: str, *, public: bool = False) -> str:
    parts = urlsplit(url)
    authority = parts.netloc.replace(".", "[.]").replace(":", "[:]")
    if public:
        tail = "/" if parts.path == "/" and "?" not in url else "/…"
    else:
        tail = parts.path
        if parts.query:
            tail += "?…"  # Account views and moderation do not expose stored query values.
        elif "?" in url:
            tail += "?"
    return f"{parts.scheme.replace('http', 'hxxp', 1)}://{authority}{tail}"
