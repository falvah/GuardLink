import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
import tldextract

from ..security.urls import NormalizedURL
from .brand_domains import BRANDS, REFERENCE_DOMAINS

EXTRACT_DOMAIN = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
CONFUSABLES = str.maketrans("аеорсухіјԁѕһӏαορχ", "aeopcyxijdshlaopx")
DIGIT_LOOKALIKES = {"0": "o", "1": "il", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}
KEYWORDS = re.compile(
    r"(?<![^\W\d_])(?:verify|signin|sign[-_]in|login|password|wallet|secure|account|"
    r"подтверждение|проверка|пароль|вход)(?![^\W\d_])"
)
LURE_PHRASES = re.compile(
    r"(?<![^\W\d_])(?:account[-_ /]+(?:locked|suspended)|(?:confirm|verify)[-_ /]+(?:identity|card)|"
    r"update[-_ /]+payment[-_ /]+details|(?:claim|get)[-_ /]+refund|"
    r"(?:аккаунт|уч[её]тная[-_ /]+запись)[-_ /]+заблокирован[ао]?|"
    r"подтвердить[-_ /]+(?:личность|карту)|обновить[-_ /]+плат[её]жные[-_ /]+данные|"
    r"получить[-_ /]+возврат)(?![^\W\d_])"
)
BRAND_MODIFIERS = ("login", "signin", "verify", "secure", "account", "support", "update", "wallet")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "clck.ru", "vk.cc", "goo.gl"}
REDIRECT_PARAMETERS = {
    "continue",
    "dest",
    "destination",
    "next",
    "redirect",
    "redirect_to",
    "redirect_uri",
    "redirect_url",
    "return",
    "return_to",
    "return_url",
    "returnurl",
    "target",
    "target_url",
    "url",
}
REDIRECT_PATH = re.compile(r"^/(?:redirect|out|external-link)/((?:https?:)?//.+)$", re.IGNORECASE)
EXECUTABLE_SUFFIXES = {"exe", "msi", "scr", "pif", "cpl", "bat", "cmd", "vbs", "ps1", "hta"}
DOCUMENT_SUFFIXES = {"pdf", "doc", "docx", "xls", "xlsx", "rtf", "txt", "png", "jpg", "jpeg"}
ARCHIVED_FEED_LABELS = {"openphish": "OpenPhish", "phishing_database": "Phishing.Database"}
DECEPTIVE_ADDRESS_SIGNALS = {
    "brand",
    "brand_subdomain",
    "confusable",
    "domain_in_subdomain",
    "disguised_file",
}

REASON_META = {
    "length": ("Длинный URL", "Эвристика"),
    "ip": ("IP вместо домена", "Эвристика"),
    "characters": ("Обфускация символов", "Эвристика"),
    "punycode": ("Международное доменное имя", "Эвристика"),
    "at_sign": ("Символ @", "Эвристика"),
    "subdomains": ("Много поддоменов", "Эвристика"),
    "keywords": ("Слова, характерные для страниц авторизации", "Эвристика"),
    "lure_phrase": ("Призыв к действию в адресе", "Эвристика"),
    "http": ("Незащищённый протокол HTTP", "Эвристика"),
    "brand": ("Сходство с известным брендом", "Эвристика"),
    "confusable": ("Визуально похожие символы", "Эвристика"),
    "brand_subdomain": ("Бренд в поддомене другого сайта", "Эвристика"),
    "brand_path": ("Бренд в пути на другом сайте", "Эвристика"),
    "domain_in_subdomain": ("Другой домен в поддомене", "Эвристика"),
    "shortener": ("Сокращённая ссылка", "Эвристика"),
    "redirect": ("Внешний адрес для перехода", "Эвристика"),
    "disguised_file": ("Файл с двойным расширением", "Эвристика"),
    "executable": ("Расширение исполняемого файла", "Эвристика"),
    "combined": ("Подмена адреса или файла вместе с призывом к действию", "Эвристика"),
    "archive": ("Исторический сигнал", "Архив проверки"),
    "local": ("Подтверждённая угроза", "База GuardLink"),
    **{code: ("Историческое совпадение", name) for code, name in ARCHIVED_FEED_LABELS.items()},
}


@dataclass(frozen=True)
class Reason:
    code: str
    description: str
    weight: int


def edit_distance(left: str, right: str) -> int:
    row = list(range(len(right) + 1))
    for index, char in enumerate(left, 1):
        next_row = [index]
        for offset, other in enumerate(right, 1):
            next_row.append(min(row[offset] + 1, next_row[-1] + 1, row[offset - 1] + (char != other)))
        row = next_row
    return row[-1]


def single_typo(label: str, brand: str) -> bool:
    if edit_distance(label, brand) == 1:
        return True
    return transposed_letters(label, brand)


def transposed_letters(label: str, brand: str) -> bool:
    if len(label) != len(brand):
        return False
    changed = [index for index, (left, right) in enumerate(zip(label, brand)) if left != right]
    return (
        len(changed) == 2
        and changed[1] == changed[0] + 1
        and label[changed[0] : changed[1] + 1] == brand[changed[0] : changed[1] + 1][::-1]
    )


def visual_brand_match(label: str, brand: str) -> bool:
    return label == brand or (
        len(label) == len(brand)
        and all(
            left == right or right in DIGIT_LOOKALIKES.get(left, "") for left, right in zip(label, brand)
        )
    )


def resembles_brand(label: str, brand: str) -> bool:
    if visual_brand_match(label.replace("-", ""), brand):
        return True
    if len(brand) >= 5:
        return 4 <= len(label) <= 14 and single_typo(label, brand)
    if len(brand) == 4:
        return transposed_letters(label, brand) or (
            len(label) == len(brand) + 1
            and any(label == brand[:index] + char + brand[index:] for index, char in enumerate(brand))
        )
    return False


def domain_parts(host: str) -> tldextract.ExtractResult:
    parts = EXTRACT_DOMAIN(host.rstrip("."))
    if parts.suffix or not parts.subdomain:
        return parts
    # Treat the final label as the suffix when the bundled list has no match.
    subdomain, _, label = parts.subdomain.rpartition(".")
    return replace(parts, subdomain=subdomain, domain=label, suffix=parts.domain)


def website_identity(
    url: str, *, catalog_lookup: Callable[[str], str | None] | None = None
) -> dict[str, str | None]:
    host = urlsplit(url).hostname or ""
    reference = host.removeprefix("www.")
    source = catalog_lookup(reference) if catalog_lookup else None
    if source is None and reference in REFERENCE_DOMAINS:
        source = "guardlink"
    return {
        "domain": domain_parts(host).top_domain_under_public_suffix or host,
        "catalog_domain": reference if source else None,
        "catalog_source": source,
    }


def domain_in_subdomain(extracted: tldextract.ExtractResult) -> str | None:
    labels = extracted.subdomain.split(".")
    for stop in range(len(labels), 1, -1):
        embedded = EXTRACT_DOMAIN(".".join(labels[:stop])).top_domain_under_public_suffix
        if embedded and embedded != extracted.top_domain_under_public_suffix:
            return embedded
    return None


def redirect_site(host: str) -> str:
    host = host.lower().rstrip(".")
    try:
        host = idna.decode(host, uts46=True)
    except idna.IDNAError:
        pass  # IP literals are valid redirect destinations as well.
    return domain_parts(host).top_domain_under_public_suffix or host


def external_destination(host: str, path: str, query: str) -> bool:
    destinations = [
        unquote(value).strip()
        for key, value in parse_qsl(query)
        if key.casefold().replace("-", "_") in REDIRECT_PARAMETERS
    ]
    if match := REDIRECT_PATH.fullmatch(path):
        destinations.append(match[1])
    if not destinations:
        return False

    site = redirect_site(host)
    for destination in destinations:
        try:
            target = urlsplit(destination)
            hostname = target.hostname
        except ValueError:
            continue
        if hostname and target.scheme in {"", "http", "https"} and redirect_site(hostname) != site:
            return True
    return False


def brand_reason(
    extracted: tldextract.ExtractResult, hostname: str, path: str, *, has_lure: bool
) -> Reason | None:
    domain = extracted.top_domain_under_public_suffix or hostname
    known_domain = domain in REFERENCE_DOMAINS or hostname.removeprefix("www.") in REFERENCE_DOMAINS
    label = unicodedata.normalize("NFKC", extracted.domain.casefold()).translate(CONFUSABLES)
    subdomains = re.findall(r"[^.\-]+", extracted.subdomain.casefold().translate(CONFUSABLES))
    path_tokens = re.split(r"[^\w]+|_", path)
    candidates = []
    for brand, domains in BRANDS.items():
        if domain in domains or any(
            hostname == entry or hostname.endswith("." + entry) for entry in domains
        ):
            continue
        reference = f" Адрес для сравнения — {domains[0]}."
        similar = resembles_brand(label, brand)
        composed = brand in label.split("-") or any(
            label in (brand + modifier, modifier + brand) for modifier in BRAND_MODIFIERS
        )
        if not known_domain and (similar or composed):
            candidates.append(
                Reason(
                    "brand", f"Основной домен похож на домен {brand}." + reference, 24 if similar else 18
                )
            )
        elif any(visual_brand_match(subdomain, brand) for subdomain in subdomains):
            candidates.append(
                Reason(
                    "brand_subdomain",
                    f"В поддомене другого сайта видно имя, похожее на {brand}." + reference,
                    24,
                )
            )
        elif brand in path_tokens and (has_lure or KEYWORDS.search(path)):
            candidates.append(
                Reason(
                    "brand_path",
                    f"Путь содержит название {brand} и слова о входе, проверке или оплате." + reference,
                    10,
                )
            )
    return max(candidates, key=lambda reason: reason.weight, default=None)


def heuristics(data: NormalizedURL) -> list[Reason]:
    parts = urlsplit(data.url)
    extracted = domain_parts(data.unicode_host) if not data.is_ip else None
    decoded_path = unquote(parts.path)
    path = decoded_path.casefold()
    has_lure = bool(LURE_PHRASES.search(path))
    decoded = unquote(f"{data.unicode_host}{parts.path}?{parts.query}").casefold()
    encoded_count = data.url.count("%")
    # UTF-8 percent encoding alone is ordinary for international URLs.
    obfuscated = (
        bool(re.search(r"%(?:00|0A|0D|25|2F|40|5C)", data.url))
        or bool(re.search(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]", decoded))
        or (encoded_count >= 8 and decoded.isascii())
    )
    checks = [
        (len(data.url) > 160, "length", 7, "Длинные адреса сложнее проверять вручную."),
        (data.is_ip, "ip", 17, "Ссылка указывает напрямую на IP-адрес."),
        (obfuscated, "characters", 8, "Некоторые кодированные символы могут скрывать структуру адреса."),
        (
            "xn--" in data.hostname,
            "punycode",
            4,
            "Домен использует Punycode. Это нормально для многих языков.",
        ),
        ("@" in decoded, "at_sign", 5, "Символ @ в адресе может затруднять чтение."),
        (
            extracted and extracted.subdomain.count(".") >= 2,
            "subdomains",
            8,
            "У домена три поддомена или больше.",
        ),
        (
            has_lure,
            "lure_phrase",
            10,
            "В пути есть фраза о блокировке аккаунта, проверке данных, платеже или возврате.",
        ),
        (
            not has_lure and KEYWORDS.search(decoded),
            "keywords",
            7,
            "Слова о входе или подтверждении встречаются и на легитимных сайтах.",
        ),
        (parts.scheme == "http", "http", 12, "HTTP не обеспечивает шифрование и подлинность сервера."),
        (
            data.hostname.removeprefix("www.") in SHORTENERS and parts.path != "/",
            "shortener",
            8,
            "Из сокращённой ссылки нельзя определить конечный адрес.",
        ),
        (
            external_destination(data.hostname, decoded_path, parts.query),
            "redirect",
            10,
            "В параметре или пути перехода указан адрес другого сайта. Такое встречается и в обычных ссылках.",
        ),
    ]
    reasons = [Reason(code, detail, points) for matched, code, points, detail in checks if matched]
    extensions = path.rsplit("/", 1)[-1].rstrip(" .").split(".")
    if len(extensions) >= 2 and extensions[-1] in EXECUTABLE_SUFFIXES:
        if len(extensions) >= 3 and extensions[-2] in DOCUMENT_SUFFIXES:
            reasons.append(
                Reason(
                    "disguised_file",
                    "В имени файла указано расширение документа перед исполняемым расширением.",
                    22,
                )
            )
        else:
            reasons.append(Reason("executable", "Путь оканчивается расширением исполняемого файла.", 12))
    if extracted and extracted.domain:
        label = extracted.domain.casefold()
        scripts = {unicodedata.name(char, "").split(" ", 1)[0] for char in label if char.isalpha()}
        if len(scripts & {"LATIN", "CYRILLIC", "GREEK"}) > 1:
            reasons.append(Reason("confusable", "В доменной метке смешаны визуально похожие алфавиты.", 14))
        if reason := brand_reason(extracted, data.unicode_host, path, has_lure=has_lure):
            reasons.append(reason)
        elif embedded := domain_in_subdomain(extracted):
            reasons.append(
                Reason(
                    "domain_in_subdomain",
                    f"В поддомене виден адрес {embedded}. Основной домен — {extracted.top_domain_under_public_suffix}.",
                    16,
                )
            )
    return reasons


def calculate(
    data: NormalizedURL, *, confirmed: bool, rules: list[Reason] | None = None
) -> tuple[int, list[Reason]]:
    rules = heuristics(data) if rules is None else rules
    signals = {reason.code for reason in rules}
    combined = "lure_phrase" in signals and bool(signals & DECEPTIVE_ADDRESS_SIGNALS)
    if combined:
        rules = [
            *rules,
            Reason(
                "combined",
                "Признак подмены сочетается с просьбой подтвердить данные, совершить платёж или получить возврат.",
                15,
            ),
        ]
    ceiling = 70 if combined else 50
    score = 0
    contributions = []
    for reason in sorted(rules, key=lambda item: -item.weight):
        accepted = min(reason.weight, ceiling - score)
        contributions.append(replace(reason, weight=accepted))
        score += accepted
    if confirmed:
        weight = max(0, 95 - score)
        contributions.append(
            Reason("local", "URL зарегистрирован как подтверждённая угроза в базе GuardLink.", weight)
        )
        score += weight
    return score, contributions


RISK_RANGES = {"low": (0, 20), "moderate": (21, 50), "high": (51, 75), "critical": (76, 100)}


def risk_level(score: int) -> str:
    return next(level for level, (_, upper) in RISK_RANGES.items() if score <= upper)
