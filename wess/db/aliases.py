"""Server-header token → canonical product resolution: the query chain.

The read side of alias resolution, extracted from :mod:`wess.db.models`:
mapping a bare ``Server``/``Via`` header token (``Apache``,
``Microsoft-IIS``, ``nginx`` ...) to the canonical product string stored in
the ``server_cves`` cache.  Pure queries over the connection — the
per-connection memoisation lives on :class:`~wess.db.models.CveDatabase`,
which is the only caller.

Candidates are tried in the precedence order of the keys the cache can
carry: curated :data:`_SERVER_TOKEN_PRODUCTS` pair, then the
``"vendor product_name"`` pair from each multi-word split, then the
registry package rows, then the bare vendor (:func:`_canonical_for_vendor`).
:func:`resolve_candidates` returns every canonical product string a token
can stand for, in that order — a token whose curated pair is absent from
the cache still resolves through its package rows, and a vendor pair that
also ships as a registry package is found through both (no first-match
shadowing).  A bare vendor token is only mapped when unambiguous (flagship
product or the vendor's single product); ambiguous vendors such as
``apache`` resolve through curated tokens instead of an arbitrary product.

Distro package rows are never candidates: distro advisories are keyed on
distro package versions (RPM EVR, epoch, backport suffixes) that no header
ever carries — see :data:`REGISTRY_ECOSYSTEMS`.
"""

from __future__ import annotations

import sqlite3

#: Bare header tokens whose canonical product cannot be derived from
#: the CPE vendor alone, mapped to the lowercased ``(vendor,
#: product_name)`` pair naming that product.  ``Apache`` in a ``Server``
#: header means Apache HTTP Server, not one of the vendor's hundreds of
#: other CPE products; ``Microsoft-IIS`` and ``nginx`` carry pre-rename
#: header names (the CPE vendor moved to ``microsoft`` / ``f5``).  The
#: rest name products whose bare token would otherwise resolve to the
#: wrong CPE product (``Jetty`` -> the 3-CVE mortbay line instead of
#: ``eclipse jetty``; ``Microsoft-OWA`` / ``Microsoft-SharePoint`` ->
#: the Exchange / SharePoint products behind those service versions;
#: ``Liferay-Portal`` -> the 319-CVE portal, not the 1-CVE flagship;
#: ``Apache-Coyote`` -> Tomcat, whose connector Tomcat's ``Server``
#: header historically reports; ``Resin`` -> the Caucho CPE vendor).
_SERVER_TOKEN_PRODUCTS: dict[str, tuple[str, str]] = {
    "apache": ("apache", "http_server"),
    "microsoft-iis": ("microsoft", "internet_information_server"),
    "nginx": ("f5", "nginx_open_source"),
    "jetty": ("eclipse", "jetty"),
    "apache-coyote": ("apache", "tomcat"),
    "microsoft-owa": ("microsoft", "exchange_server"),
    "microsoft-sharepoint": ("microsoft", "sharepoint_server"),
    "liferay-portal": ("liferay", "liferay_portal"),
    "resin": ("caucho_technology", "resin"),
}

#: OSV ecosystem identifiers whose advisories key on the upstream package
#: name and version — the package registries, as opposed to the Linux
#: distro ecosystems (Red Hat, AlmaLinux, Debian, Ubuntu, Rocky, TuxCare,
#: Echo, ...).  Header-fingerprinted server products carry upstream
#: versions, so only registry advisories are comparable to them: distro
#: advisories are keyed on distro package versions (RPM EVR, epoch,
#: backport suffixes) no header ever carries, and matching those against
#: header versions would be unsound.  Both resolution sides honour this:
#: :func:`resolve_candidates` never offers a distro product as a
#: candidate, and the online product feeds (:mod:`wess.db.online`) filter
#: their cross-ecosystem rows to these ecosystems before seeding the
#: cache.  The first group is exactly the OSV vocabulary GitHub Advisory
#: serves (the values of ``wess.db.sync.parsing._GITHUB_ECOSYSTEM_TO_OSV``);
#: the second is a handful of registries GitHub does not serve.
REGISTRY_ECOSYSTEMS: frozenset[str] = frozenset(
    {
        "GitHub Actions",
        "Packagist",
        "Hex",
        "Go",
        "Maven",
        "npm",
        "NuGet",
        "PyPI",
        "Pub",
        "RubyGems",
        "crates.io",
        "Hackage",
        "CRAN",
        "opam",
        "Julia",
    }
)


def curated_server_token_products() -> dict[str, tuple[str, str]]:
    """The curated bare-token → ``(vendor, product_name)`` pairs.

    The online CVE lookup (:mod:`wess.db.online`) builds its NVD CPE
    queries from these pairs without a cache to query behind them — the
    same precedence head as :func:`resolve_candidates`, minus the
    row-backed fallbacks.  Read-only: callers must not mutate the table.
    """
    return _SERVER_TOKEN_PRODUCTS


def resolve_candidates(conn: sqlite3.Connection, token: str) -> list[str]:
    """Every canonical product string one lowercased, non-empty header token can stand for.

    Ordered by the precedence head documented at module level (curated
    pair, multi-word splits, registry package rows, vendor flagship) with
    duplicates dropped; an empty list means the token resolves to nothing.
    The caller searches every candidate — the first is not privileged
    over the rest, so a package row can no longer shadow a vendor pair
    (or vice versa) the way a single-answer resolver forced.
    """
    candidates: list[str] = []

    def add(product: str | None) -> None:
        if product is not None and product not in candidates:
            candidates.append(product)

    curated = _SERVER_TOKEN_PRODUCTS.get(token)
    if curated is not None:
        add(_product_for_pair(conn, curated[0], curated[1]))
    words = token.split(" ")
    for split in range(1, len(words)):
        vendor = " ".join(words[:split])
        product_name = " ".join(words[split:])
        if not vendor or not product_name:
            continue
        add(_product_for_pair(conn, vendor, product_name))
    # Registry ecosystems only: a distro row sharing the token's package
    # name (``php`` on Red Hat / AlmaLinux) must never become a candidate.
    # The ecosystem filter runs in Python — the per-name row set is tiny —
    # so the query itself stays a plain seek on the package-name index.
    rows = conn.execute(
        "SELECT DISTINCT product, ecosystem FROM server_cves WHERE lower(package_name) = ? ORDER BY product",
        (token,),
    ).fetchall()
    for row in rows:
        if row["ecosystem"] in REGISTRY_ECOSYSTEMS:
            add(str(row["product"]))
    add(_canonical_for_vendor(conn, token))
    return candidates


def _product_for_pair(conn: sqlite3.Connection, vendor: str, product_name: str) -> str | None:
    """Product stored for the CPE *vendor* / *product_name* pair."""
    row = conn.execute(
        "SELECT product FROM server_cves WHERE lower(vendor) = ? AND lower(product_name) = ? LIMIT 1",
        (vendor, product_name),
    ).fetchone()
    return None if row is None else str(row["product"])


def _canonical_for_vendor(conn: sqlite3.Connection, vendor: str) -> str | None:
    """Canonical product for a bare vendor token, ``None`` when ambiguous.

    A bare vendor token is ambiguous when the vendor ships many
    products (CPE vendor ``apache`` covers ``http_server``, ``roller``,
    ...); it then resolves to the flagship product (``product_name``
    equal to the vendor) or, when the vendor has exactly one product,
    to that product, and stays unmapped otherwise — an ambiguous token
    must never match an arbitrary product of its vendor.
    """
    flagship = _product_for_pair(conn, vendor, vendor)
    if flagship is not None:
        return flagship
    rows = conn.execute(
        "SELECT DISTINCT product FROM server_cves"
        " WHERE lower(vendor) = ? AND lower(product_name) IS NOT NULL AND lower(product_name) <> ''"
        " LIMIT 2",
        (vendor,),
    ).fetchall()
    if len(rows) == 1:
        return str(rows[0]["product"])
    return None
