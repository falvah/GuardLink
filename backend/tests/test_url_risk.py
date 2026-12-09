import pytest

from guardlink.security.urls import InvalidURL, defang, normalize
from guardlink.services.brand_domains import REFERENCE_DOMAINS
from guardlink.services.risk import calculate, heuristics, risk_level, website_identity


def test_normalization_and_public_display():
    result = normalize("  HTTPS://ExAmPle.COM.:443/Путь?q=%2f#secret  ")
    assert result.url == "https://example.com/%D0%9F%D1%83%D1%82%D1%8C?q=%2F"
    assert defang(result.url) == "hxxps://example[.]com/%D0%9F%D1%83%D1%82%D1%8C?…"
    assert defang(result.url, public=True) == "hxxps://example[.]com/…"
    assert normalize("example.com").url == "https://example.com/"
    assert normalize("https://example.com/a?").url.endswith("/a?")
    assert normalize("https://[2606:4700::1111]:443/").is_ip


@pytest.mark.parametrize(
    "value",
    [
        "http://localhost/",
        "https://printer.local",
        "http://127.0.0.1",
        "http://10.22.1.2",
        "http://169.254.169.254",
        "http://100.64.0.1",
        "http://224.0.0.1",
        "http://[::1]",
        "http://[fe80::a]",
        "http://[::ffff:10.0.0.1]",
        "http://[64:ff9b::a00:1]",
        "http://metadata.google.com",
        "http://example.com:0",
        "file:///etc/hosts",
        "https://user:password@example.com",
        "https://example.com/%zz",
        "https://example.com/\nabc",
    ],
)
def test_private_and_invalid_destinations(value):
    with pytest.raises(InvalidURL):
        normalize(value)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "low"),
        (20, "low"),
        (21, "moderate"),
        (50, "moderate"),
        (51, "high"),
        (75, "high"),
        (76, "critical"),
        (100, "critical"),
    ],
)
def test_risk_boundaries(score, expected):
    assert risk_level(score) == expected


def test_heuristics_and_actual_contributions():
    raw = normalize("http://a.b.c.pаypal.com/verify/@%2f" + "x" * 150)
    found = {reason.code for reason in heuristics(raw)}
    assert {
        "http",
        "length",
        "subdomains",
        "keywords",
        "at_sign",
        "characters",
        "punycode",
        "confusable",
        "brand",
    } <= found
    heuristic, items = calculate(raw, confirmed=False)
    assert heuristic == 50 == sum(item.weight for item in items)
    score, items = calculate(raw, confirmed=True, matched={"openphish", "phishing_database"})
    assert score == 95 == sum(item.weight for item in items)
    assert {"openphish", "phishing_database", "local"} <= {item.code for item in items}
    assert calculate(normalize("https://google.com/"), confirmed=False) == (0, [])
    assert normalize("https://пример.рф").hostname.startswith("xn--")


def test_chatgpt_lookalike_is_flagged():
    official = normalize("https://chatgpt.com/")
    lookalike = normalize("https://chatgptt.com/")
    assert calculate(official, confirmed=False) == (0, [])
    score, reasons = calculate(lookalike, confirmed=False)
    assert risk_level(score) == "moderate"
    assert [reason.code for reason in reasons] == ["brand"]


def test_kimi_repeated_letter_is_flagged():
    lookalike = normalize("https://www.kimii.ai/")
    score, reasons = calculate(lookalike, confirmed=False)
    assert score == 24
    assert [reason.code for reason in reasons] == ["brand"]
    for domain in ("www.kimi.ai", "www.kimi.com", "kimi.moonshot.cn", "api.moonshot.ai"):
        assert calculate(normalize(f"https://{domain}/"), confirmed=False) == (0, [])
    assert calculate(normalize("https://kimia.example/"), confirmed=False) == (0, [])


@pytest.mark.parametrize(
    ("raw", "signal"),
    [
        ("https://chatgptt.example/", "brand"),
        ("https://chatgptlogin.example/", "brand"),
        ("https://chagtpt.example/", "brand"),
        ("https://telgeram.example/", "brand"),
        ("https://chatgpt.com.portal.example/login", "brand_subdomain"),
        ("https://project.github.io/chatgpt/login", "brand_path"),
        ("https://g00g1e.example/", "brand"),
        ("https://g00g1e.portal.example.org/", "brand_subdomain"),
        ("https://pay-pal.example/", "brand"),
        ("https://gork.example/", "brand"),
        ("https://cdek.example.org/", "brand_subdomain"),
        ("https://news.example.net.portal.example.org/", "domain_in_subdomain"),
        ("https://bit.ly.example.org/abc", "domain_in_subdomain"),
        ("https://bit.ly/abc", "shortener"),
        ("https://portal.example/continue?next=https%3A%2F%2Fother.example", "redirect"),
        ("https://portal.example/continue?next=%2F%2Fother.example", "redirect"),
        ("https://portal.example/continue?return-url=https://other.example", "redirect"),
        ("https://portal.example/redirect/https%3A%2F%2Fother.example", "redirect"),
        ("https://portal.example/out/https://other.example", "redirect"),
        ("https://portal.example/support/ACCOUNT-SUSPENDED", "lure_phrase"),
        ("https://portal.example/подтвердить_личность", "lure_phrase"),
        ("https://portal.example/получить/возврат", "lure_phrase"),
        ("https://portal.example/download/report.PDF%2Eexe", "disguised_file"),
        ("https://portal.example/download/app.msi", "executable"),
    ],
)
def test_passive_phishing_signals(raw, signal):
    assert signal in {reason.code for reason in heuristics(normalize(raw))}


@pytest.mark.parametrize(
    "raw",
    [
        "https://foo.chatgpt.com/",
        "https://g00g1e.google.com/",
        "https://assets.ozon.ru/",
        "https://t.me/channel",
        "https://example.org/chatgpt/documentation",
        "https://example.org/team?url=https://help.example.org/docs",
        "https://example.org/continue?next=/help",
        "https://example.org/redirect/https://help.example.org/docs",
        "https://example.org/docs/https://other.example",
        "https://example.org/receipts/refunds",
        "https://example.org/?note=claim-refund",
        "https://example.org/files/report.pdf",
    ],
)
def test_no_added_phishing_signal_for_common_legitimate_urls(raw):
    assert heuristics(normalize(raw)) == []


def test_lure_phrase_does_not_repeat_generic_keyword_score():
    score, reasons = calculate(normalize("https://portal.example/verify-identity"), confirmed=False)
    assert score == 10
    assert [reason.code for reason in reasons] == ["lure_phrase"]


def test_idn_redirect_within_the_same_site():
    raw = "https://пример.рф/out/https://help.пример.рф/"
    assert {reason.code for reason in heuristics(normalize(raw))} == {"punycode"}


@pytest.mark.parametrize(
    ("raw", "domain", "catalog_domain"),
    [
        ("https://www.tbank.ru/", "tbank.ru", "tbank.ru"),
        ("https://accounts.google.com/", "google.com", "accounts.google.com"),
        ("https://www.cdek.ru/", "cdek.ru", "cdek.ru"),
        ("https://www.kimi.ai/", "kimi.ai", "kimi.ai"),
        ("https://www.gemini.com/", "gemini.com", "gemini.com"),
        ("https://tbank.ru.portal.example.org/", "example.org", None),
        ("https://store.example.org/", "example.org", None),
        ("https://project.github.io/", "project.github.io", None),
    ],
)
def test_website_identity(raw, domain, catalog_domain):
    assert website_identity(normalize(raw).url) == {"domain": domain, "catalog_domain": catalog_domain}


def test_official_domains_are_not_mistaken_for_other_brands():
    for domain in REFERENCE_DOMAINS:
        signals = heuristics(normalize(f"https://{domain}/"))
        assert not any(reason.code.startswith("brand") for reason in signals), (domain, signals)


@pytest.mark.parametrize("raw", ["https://example.com:", "https://example.com..", "https://[v1.example]/"])
def test_malformed_authority(raw):
    with pytest.raises(InvalidURL):
        normalize(raw)


def test_bare_domain_with_nested_url_in_query():
    assert (
        normalize("example.com/?next=https://example.org").url
        == "https://example.com/?next=https://example.org"
    )
