"""Reproducible synthetic dataset for SecureBrowse's URL model.

Why synthetic?
--------------
Real phishing corpora (PhishTank, Kaggle sets, vendor feeds) each carry their own
licence, terms and privacy obligations, and the raw lists contain live malicious
URLs. For a PBL deliverable we generate our own labelled data instead:

* **benign** samples imitate ordinary sites: known registrable domains, normal
  paths, occasional query strings, http and https mix.
* **phishing** samples imitate the *structural* patterns the heuristics detect:
  brand lookalikes, IP hosts, punycode, high-abuse TLDs, keyword stuffing,
  credential-style paths and long encoded queries.

Consequences you must state honestly in any report:

* Metrics measure how well the model separates *these generated patterns*.
* They are **not** an estimate of real-world detection accuracy.
* Every sample is synthetic; no real user browsing data is used or stored.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

SEED = 20261124

BENIGN_DOMAINS = [
    "google.com", "wikipedia.org", "github.com", "stackoverflow.com",
    "nytimes.com", "bbc.co.uk", "python.org", "mozilla.org", "cloudflare.com",
    "microsoft.com", "apple.com", "amazon.com", "flipkart.com", "irctc.co.in",
    "hdfcbank.com", "icicibank.com", "sbi.co.in", "linkedin.com", "reddit.com",
    "medium.com", "notion.so", "figma.com", "canva.com", "zoom.us", "slack.com",
    "dropbox.com", "spotify.com", "netflix.com", "paypal.com", "stripe.com",
    "npmjs.com", "pypi.org", "readthedocs.io", "kaggle.com", "coursera.org",
    "nptel.ac.in", "vtu.ac.in", "aicte-india.org", "gov.in", "nic.in",
    "timesofindia.indiatimes.com", "thehindu.com", "espn.com", "imdb.com",
    "booking.com", "airbnb.com", "uber.com", "swiggy.com", "zomato.com",
    "phonepe.com", "paytm.com", "jio.com", "airtel.in", "whatsapp.com",
    "instagram.com", "facebook.com", "x.com", "telegram.org", "discord.com",
    "steampowered.com", "epicgames.com", "adobe.com", "autodesk.com",
    "docker.com", "kubernetes.io", "tensorflow.org", "pytorch.org",
    "scikit-learn.org", "numpy.org", "pandas.pydata.org", "jupyter.org",
    "archive.org", "wikimedia.org", "openstreetmap.org", "weather.com",
    "accuweather.com", "imdb.org", "quora.com", "goodreads.com",
]

BENIGN_PATHS = [
    "/", "/about", "/contact", "/products", "/docs/getting-started",
    "/blog/2026/security-roundup", "/search?q=python", "/en/docs/api",
    "/help/faq", "/careers", "/pricing", "/login", "/account/settings",
    "/article/how-to-stay-safe-online", "/downloads", "/news/latest",
    "/watch?v=abc123", "/u/profile", "/shop/category/books",
    "/api/v1/status", "/support/ticket/new", "/legal/privacy",
]

BENIGN_SUBDOMAINS = ["", "", "", "www.", "docs.", "support.", "blog.", "api.", "mail."]

PHISH_HOSTS = [
    "secure-bank-login", "account-verify-now", "login-verify-secure",
    "update-billing-info", "paypa1-secure", "amaz0n-account", "micros0ft-login",
    "app1e-id-verify", "faceb00k-security", "netfIix-billing", "g00gle-verify",
    "hdfc-netbanking-verify", "icici-secure-login", "sbi-online-verify",
    "irctc-refund-claim", "paytm-kyc-update", "phonepe-cashback-claim",
    "wallet-connect-airdrop", "metamask-verify-wallet", "claim-your-reward",
    "free-gift-card-winner", "unlock-account-alert", "invoice-payment-due",
    "session-expired-reauth", "webscr-login-confirm", "bonus-redeem-now",
]

PHISH_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "icu", "sbs", "cyou", "buzz", "rest"]

PHISH_PATHS = [
    "/login/verify", "/secure/account/update", "/wp-content/login.php",
    "/signin/confirm", "/banking/auth?session=1", "/verify-identity",
    "/account/recover/code", "/payment/confirm", "/auth/webscr",
    "/docs/Shared/Login/Update/Verify/index.html",
    "/download/invoice_2026.pdf.exe", "/setup/installer.apk",
    "/claim/prize?id=88&step=2&confirm=1&token=x",
    "/oauth/authorize?client=web&redirect=1&scope=all&state=1",
]

PHISH_QUERY = [
    "", "", "", "?id=1", "?session=expired&next=login", "?verify=true&t=1",
    "?a=1&b=2&c=3&d=4", "?redirect=paypal&token=abcdef123456",
]

PUNYCODE_HOSTS = ["xn--pypal-4ve.com", "xn--microsft-9db.com", "xn--gogle-2oa.com", "xn--appl-6qa.com"]


@dataclass(frozen=True)
class Sample:
    url: str
    label: int  # 0 = benign, 1 = phishing
    group: str  # registrable domain, used for leak-free splitting


def _benign_sample(rng: random.Random) -> Sample:
    if rng.random() < 0.06:
        # Unusual-but-legitimate shapes: bare IPs on internal tooling, long paths.
        octets = [rng.randint(1, 254) for _ in range(4)]
        host = ".".join(str(o) for o in octets)
        path = rng.choice(["/status", "/metrics", "/healthz"])
        scheme = "http" if rng.random() < 0.5 else "https"
        return Sample(url=f"{scheme}://{host}{path}", label=0, group=host)

    domain = rng.choice(BENIGN_DOMAINS)
    subdomain = rng.choice(BENIGN_SUBDOMAINS)
    path = rng.choice(BENIGN_PATHS)
    scheme = "https" if rng.random() < 0.88 else "http"
    url = f"{scheme}://{subdomain}{domain}{path}"
    if rng.random() < 0.12:
        url += rng.choice(["#section-2", "&page=2", "&sort=new"])
    return Sample(url=url, label=0, group=domain)


def _phishing_sample(rng: random.Random) -> Sample:
    style = rng.random()

    if style < 0.10:
        octets = [rng.randint(1, 254) for _ in range(4)]
        host = ".".join(str(o) for o in octets)
        path = rng.choice(["/login", "/verify.php", "/secure/account"])
        return Sample(url=f"http://{host}:{rng.choice([8080, 8888, 3000])}{path}", label=1, group=host)

    if style < 0.18:
        host = rng.choice(PUNYCODE_HOSTS)
        path = rng.choice(["/login", "/verify", "/account"])
        return Sample(
            url=f"https://{host}{path}",
            label=1,
            group=host,
        )

    if style < 0.24:
        # Typosquat on a well-known brand with an ordinary TLD.
        brand = rng.choice(["paypal", "google", "amazon", "microsoft", "apple", "netflix", "facebook"])
        mutate = list(brand)
        index = rng.randrange(len(mutate))
        mutate[index] = {"o": "0", "l": "1", "i": "l", "e": "3", "a": "4", "s": "5"}.get(mutate[index], "x")
        host = "".join(mutate) + rng.choice(["-secure", "-login", "-verify", "", "-account"])
        return Sample(
            url=f"https://{host}.com{rng.choice(PHISH_PATHS)}",
            label=1,
            group=f"{host}.com",
        )

    if style < 0.30:
        # Brand name pushed into a subdomain of an unrelated domain.
        brand = rng.choice(["paypal", "google", "microsoft", "apple", "amazon", "hdfc", "sbi"])
        host = f"{brand}.{rng.choice(PHISH_HOSTS)}.{rng.choice(PHISH_TLDS)}"
        return Sample(url=f"http://{host}/login", label=1, group=host)

    base = rng.choice(PHISH_HOSTS)
    tld = rng.choice(PHISH_TLDS)
    path = rng.choice(PHISH_PATHS)
    query = rng.choice(PHISH_QUERY)
    scheme = "https" if rng.random() < 0.55 else "http"
    suffix = rng.choice(["", "", str(rng.randint(10, 99)), "-" + str(rng.randint(1, 9))])
    host = f"{base}{suffix}.{tld}"
    return Sample(url=f"{scheme}://{host}{path}{query}", label=1, group=host)


def generate_dataset(size: int = 6000, seed: int = SEED) -> tuple[list[str], list[int], list[str]]:
    """Return ``(urls, labels, groups)`` from a deterministic generator."""
    rng = random.Random(seed)
    samples: list[Sample] = []
    half = size // 2
    for _ in range(half):
        samples.append(_benign_sample(rng))
    for _ in range(size - half):
        samples.append(_phishing_sample(rng))
    rng.shuffle(samples)
    return (
        [s.url for s in samples],
        [s.label for s in samples],
        [s.group for s in samples],
    )


if __name__ == "__main__":  # pragma: no cover - manual inspection helper
    urls, labels, groups = generate_dataset(20)
    for url, label, group in list(zip(urls, labels, groups, strict=True))[:20]:
        print(f"{label}  {group:<40} {url}")
