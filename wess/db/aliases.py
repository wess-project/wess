"""Server-header token → canonical product resolution: the query chain.

The read side of alias resolution, extracted from :mod:`wess.db.models`:
mapping a bare ``Server``/``Via`` header token (``Apache``,
``Microsoft-IIS``, ``nginx`` ...) to the canonical product string stored in
the ``server_cves`` cache.  Pure queries over the connection — the
per-connection memoisation lives on :class:`~wess.db.models.CveDatabase`,
which is the only caller.

Candidates are tried in the precedence order of the keys the cache can
carry: curated :data:`_SERVER_TOKEN_PRODUCTS` pair, then the
``"vendor product_name"`` pair, then the GitHub package name, then the bare
vendor (:func:`_canonical_for_vendor`).  A bare vendor token is only mapped
when unambiguous (flagship product or the vendor's single product);
ambiguous vendors such as ``apache`` resolve through curated tokens instead
of an arbitrary product.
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


def curated_server_token_products() -> dict[str, tuple[str, str]]:
    """The curated bare-token → ``(vendor, product_name)`` pairs.

    The online CVE lookup (:mod:`wess.db.online`) builds its NVD CPE
    queries from these pairs without a cache to query behind them — the
    same precedence head as :func:`resolve_token`, minus the row-backed
    fallbacks.  Read-only: callers must not mutate the table.
    """
    return _SERVER_TOKEN_PRODUCTS


def resolve_token(conn: sqlite3.Connection, token: str) -> str | None:
    """Resolve one lowercased, non-empty header token."""
    curated = _SERVER_TOKEN_PRODUCTS.get(token)
    if curated is not None:
        product = _product_for_pair(conn, curated[0], curated[1])
        if product is not None:
            return product
    words = token.split(" ")
    for split in range(1, len(words)):
        vendor = " ".join(words[:split])
        product_name = " ".join(words[split:])
        if not vendor or not product_name:
            continue
        product = _product_for_pair(conn, vendor, product_name)
        if product is not None:
            return product
    row = conn.execute(
        "SELECT product FROM server_cves WHERE lower(package_name) = ? AND ecosystem IS NOT NULL AND ecosystem <> '' LIMIT 1",
        (token,),
    ).fetchone()
    if row is not None:
        return str(row["product"])
    return _canonical_for_vendor(conn, token)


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
