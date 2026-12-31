"""Unit tests for JS library fingerprinting (identify_libraries)."""

from __future__ import annotations

from helpers import ENGINE_CONFIG
from helpers import make_record as make_record_base

from wess.core.network import NetworkRecord
from wess.core.scanner.libraries import Library, identify_libraries

#: The shipped curated table — the tests pin the shipped signatures and aliases.
LIBRARIES = ENGINE_CONFIG.libraries


def make_record(
    url: str = "http://example.com/",
    resource_type: str = "script",
    body: str = "",
    content_type: str = "text/javascript",
) -> NetworkRecord:
    return make_record_base(
        url=url,
        resource_type=resource_type,
        response_headers={"content-type": content_type},
        response_body_preview=body,
    )


class TestCdnUrlPatterns:
    """CDN URL paths identify the library and version."""

    def test_ajax_libs_path(self) -> None:
        rec = make_record("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery", "3.6.0", rec.url)]

    def test_google_hosted_libraries(self) -> None:
        rec = make_record("https://ajax.googleapis.com/ajax/libs/jquery/3.6.0/jquery.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery", "3.6.0", rec.url)]

    def test_bootstrapcdn(self) -> None:
        rec = make_record("https://stackcdn.bootstrapcdn.com/ajax/libs/bootstrap/5.1.3/js/bootstrap.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("bootstrap", "5.1.3", rec.url)]

    def test_jsdelivr_npm(self) -> None:
        rec = make_record("https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("lodash", "4.17.21", rec.url)]

    def test_jsdelivr_scoped_package(self) -> None:
        rec = make_record("https://cdn.jsdelivr.net/npm/@scope/pkg@1.2.3/dist/pkg.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("@scope/pkg", "1.2.3", rec.url)]

    def test_unpkg(self) -> None:
        rec = make_record("https://unpkg.com/react@18.2.0/umd/react.production.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("react", "18.2.0", rec.url)]

    def test_unpkg_scoped_package(self) -> None:
        rec = make_record("https://unpkg.com/@babel/core@7.23.0/lib/index.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("@babel/core", "7.23.0", rec.url)]

    def test_esm_sh_without_trailing_path(self) -> None:
        rec = make_record("https://esm.sh/lodash@4.17.21")
        assert identify_libraries([rec], LIBRARIES) == [Library("lodash", "4.17.21", rec.url)]

    def test_prerelease_version(self) -> None:
        rec = make_record("https://cdn.jsdelivr.net/npm/vue@3.4.21-beta.1/dist/vue.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("vue", "3.4.21-beta.1", rec.url)]

    def test_query_string_after_version_still_matches(self) -> None:
        rec = make_record("https://cdn.jsdelivr.net/npm/lodash@4.17.21?raw=true")
        assert identify_libraries([rec], LIBRARIES) == [Library("lodash", "4.17.21", rec.url)]

    def test_latest_alias_is_not_a_version(self) -> None:
        rec = make_record("https://cdn.jsdelivr.net/npm/lodash@latest/lodash.min.js")
        assert identify_libraries([rec], LIBRARIES) == []

    def test_single_segment_version_is_not_a_version(self) -> None:
        rec = make_record("https://cdn.jsdelivr.net/npm/jquery@3/jquery.min.js")
        assert identify_libraries([rec], LIBRARIES) == []

    def test_jsdelivr_fastly_host(self) -> None:
        rec = make_record("https://fastly.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("lodash", "4.17.21", rec.url)]

    def test_esm_run(self) -> None:
        rec = make_record("https://esm.run/d3@7.8.5")
        assert identify_libraries([rec], LIBRARIES) == [Library("d3", "7.8.5", rec.url)]

    def test_aspnetcdn_ajax_path(self) -> None:
        rec = make_record("https://ajax.aspnetcdn.com/ajax/jquery.ui/1.8.22/jquery-ui.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery-ui", "1.8.22", rec.url)]


class TestSelfHostedFilenames:
    """Self-hosted ``<name>-<version>...js`` files (curated names only)."""

    def test_versioned_jquery_filename(self) -> None:
        rec = make_record("http://example.com/static/js/jquery-3.6.0.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery", "3.6.0", rec.url)]

    def test_slim_suffix_after_version(self) -> None:
        rec = make_record("http://example.com/js/jquery-3.7.1.slim.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery", "3.7.1", rec.url)]

    def test_bootstrap_self_hosted(self) -> None:
        rec = make_record("http://example.com/assets/bootstrap-3.3.7.min.js")
        assert identify_libraries([rec], LIBRARIES) == [Library("bootstrap", "3.3.7", rec.url)]

    def test_query_string_ignored_for_version(self) -> None:
        rec = make_record("http://example.com/js/angular-1.8.3.min.js?v=2")
        assert identify_libraries([rec], LIBRARIES) == [Library("angular", "1.8.3", rec.url)]

    def test_unknown_name_is_not_a_library(self) -> None:
        rec = make_record("http://example.com/js/app-1.0.0.js")
        assert identify_libraries([rec], LIBRARIES) == []

    def test_unversioned_filename_is_not_a_detection(self) -> None:
        rec = make_record("http://example.com/js/vue.global.min.js")
        assert identify_libraries([rec], LIBRARIES) == []


class TestBannerSniffing:
    """License banners in JS bodies identify the library and version."""

    def test_jquery_banner(self) -> None:
        rec = make_record(body="/*! jQuery v3.6.0 | (c) Open.js Foundation | jquery.org/license */\n!function(){}();")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery", "3.6.0", rec.url)]

    def test_bootstrap_banner_with_star_noise(self) -> None:
        rec = make_record(
            body="/*! * Bootstrap v5.1.3 (https://getbootstrap.com/) * Copyright 2011-2021 The Bootstrap Authors */"
        )
        assert identify_libraries([rec], LIBRARIES) == [Library("bootstrap", "5.1.3", rec.url)]

    def test_license_marker_is_noise_not_name(self) -> None:
        rec = make_record(body="/*! @license MyLib v1.2.3 */\nvoid 0;")
        assert identify_libraries([rec], LIBRARIES) == [Library("mylib", "1.2.3", rec.url)]

    def test_banner_name_is_normalized(self) -> None:
        rec = make_record(body="/*! Vue.js v2.6.14 */")
        assert identify_libraries([rec], LIBRARIES) == [Library("vue", "2.6.14", rec.url)]

    def test_banner_popper_alias_is_scoped(self) -> None:
        rec = make_record(body="/*! Popper.js v2.11.8 */")
        assert identify_libraries([rec], LIBRARIES) == [Library("@popperjs/core", "2.11.8", rec.url)]

    def test_banner_without_version_is_ignored(self) -> None:
        rec = make_record(body="/*! Built with love */\nvoid 0;")
        assert identify_libraries([rec], LIBRARIES) == []

    def test_banner_mid_body_is_found(self) -> None:
        rec = make_record(body="var a = 1;\n/*! Handlebars v4.7.7 */\nvar b = 2;")
        assert identify_libraries([rec], LIBRARIES) == [Library("handlebars", "4.7.7", rec.url)]

    def test_double_star_opener(self) -> None:
        rec = make_record(body="/** Swiper 11.2.10 * Most modern mobile touch slider */")
        assert identify_libraries([rec], LIBRARIES) == [Library("swiper", "11.2.10", rec.url)]

    def test_plain_block_opener(self) -> None:
        rec = make_record(body="/* flatpickr v4.6.13,, @license MIT */")
        assert identify_libraries([rec], LIBRARIES) == [Library("flatpickr", "4.6.13", rec.url)]

    def test_scoped_name(self) -> None:
        rec = make_record(body="/** @popperjs/core v2.11.8 - MIT License */")
        assert identify_libraries([rec], LIBRARIES) == [Library("@popperjs/core", "2.11.8", rec.url)]

    def test_multiword_name_with_dash_separator(self) -> None:
        rec = make_record(body="/*! jQuery Validation Plugin - v1.23.0 - 12/25/2026 */")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery-validation", "1.23.0", rec.url)]

    def test_multiword_name_without_dash_separator(self) -> None:
        rec = make_record(body="/*!  * jQuery Validation Plugin v1.23.0  *  * https://jqueryvalidation.org/ */")
        assert identify_libraries([rec], LIBRARIES) == [Library("jquery-validation", "1.23.0", rec.url)]

    def test_prose_comment_without_v_is_not_a_banner(self) -> None:
        rec = make_record(body="/* deprecated since 1.2.3 */\nvoid 0;")
        assert identify_libraries([rec], LIBRARIES) == []

    def test_binary_placeholder_is_ignored(self) -> None:
        rec = make_record(body="[binary: 12345 bytes]")
        assert identify_libraries([rec], LIBRARIES) == []


class TestBodyGating:
    """Only JS bodies are banner-scanned; URL patterns need script records."""

    def test_fetch_with_javascript_content_type_is_sniffed(self) -> None:
        rec = make_record(resource_type="fetch", body="/*! MyLib v1.2.3 */", content_type="text/javascript")
        assert identify_libraries([rec], LIBRARIES) == [Library("mylib", "1.2.3", rec.url)]

    def test_non_js_content_type_is_not_sniffed(self) -> None:
        rec = make_record(resource_type="xhr", body="/*! MyLib v1.2.3 */", content_type="text/html")
        assert identify_libraries([rec], LIBRARIES) == []

    def test_url_patterns_need_script_records(self) -> None:
        rec = make_record(
            "https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css",
            resource_type="stylesheet",
            content_type="text/css",
        )
        assert identify_libraries([rec], LIBRARIES) == []


class TestDedupAndOrder:
    """Results are deduplicated by (name, version) and sorted."""

    def test_same_library_twice_reported_once(self) -> None:
        url1 = "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"
        url2 = "https://ajax.googleapis.com/ajax/libs/jquery/3.6.0/jquery.min.js"
        out = identify_libraries([make_record(url1), make_record(url2)], LIBRARIES)
        assert out == [Library("jquery", "3.6.0", url1)]  # first source wins

    def test_same_name_different_versions_both_reported(self) -> None:
        recs = [
            make_record("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"),
            make_record("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"),
        ]
        out = identify_libraries(recs, LIBRARIES)
        assert [(lib.name, lib.version) for lib in out] == [("jquery", "3.6.0"), ("jquery", "3.7.1")]

    def test_sorted_by_name_then_version(self) -> None:
        recs = [
            make_record("https://unpkg.com/react@18.2.0/umd/react.production.min.js"),
            make_record(body="/*! Bootstrap v5.1.3 */"),
            make_record("https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"),
        ]
        out = identify_libraries(recs, LIBRARIES)
        assert [(lib.name, lib.version) for lib in out] == [
            ("bootstrap", "5.1.3"),
            ("lodash", "4.17.21"),
            ("react", "18.2.0"),
        ]

    def test_no_records_no_libraries(self) -> None:
        assert identify_libraries([], LIBRARIES) == []


class TestProbeMerge:
    """Runtime-global probe results merge into the inventory."""

    def test_probed_entries_join_inventory(self) -> None:
        out = identify_libraries([], LIBRARIES, probed=[("react", "18.2.0")], page_url="http://x/")
        assert out == [Library("react", "18.2.0", "http://x/")]

    def test_record_detection_wins_dedup_over_probe(self) -> None:
        url = "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"
        out = identify_libraries([make_record(url)], LIBRARIES, probed=[("jquery", "3.6.0")], page_url="http://x/")
        assert out == [Library("jquery", "3.6.0", url)]  # record source wins

    def test_invalid_probed_version_is_skipped(self) -> None:
        assert identify_libraries([], LIBRARIES, probed=[("lodash", "latest")], page_url="http://x/") == []

    def test_probed_name_is_normalized(self) -> None:
        out = identify_libraries([], LIBRARIES, probed=[("Popper.js", "2.11.8")], page_url="http://x/")
        assert out == [Library("@popperjs/core", "2.11.8", "http://x/")]

    def test_probe_and_banner_results_sort_together(self) -> None:
        out = identify_libraries(
            [make_record(body="/*! Bootstrap v5.1.3 */")],
            LIBRARIES,
            probed=[("react", "18.2.0")],
            page_url="http://x/",
        )
        assert [(lib.name, lib.version) for lib in out] == [("bootstrap", "5.1.3"), ("react", "18.2.0")]
