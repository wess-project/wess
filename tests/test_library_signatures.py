"""Unit tests for the curated library signature table and runtime probe."""

from __future__ import annotations

from typing import Any, cast

from helpers import ENGINE_CONFIG
from playwright.async_api import Error, Page

from wess.core.scanner.library_signatures import (
    evaluate_library_probe,
    filename_candidate,
    global_signatures,
    is_version,
    normalize_name,
    render_probe_script,
)

#: The shipped curated table — the tests pin the shipped signatures and aliases.
LIBRARIES = ENGINE_CONFIG.libraries


class TestNormalizeName:
    """As-written names fold onto canonical npm package names."""

    def test_alias_vue(self) -> None:
        assert normalize_name("Vue.js", LIBRARIES) == "vue"

    def test_alias_popper_is_scoped(self) -> None:
        assert normalize_name("Popper.js", LIBRARIES) == "@popperjs/core"

    def test_alias_ember(self) -> None:
        assert normalize_name("ember", LIBRARIES) == "ember-source"

    def test_alias_is_case_insensitive(self) -> None:
        assert normalize_name("VUE.JS", LIBRARIES) == "vue"

    def test_unknown_name_passes_through_lowercased(self) -> None:
        assert normalize_name("MyLib", LIBRARIES) == "mylib"

    def test_canonical_name_is_identity(self) -> None:
        assert normalize_name("jquery", LIBRARIES) == "jquery"

    def test_alias_foundation(self) -> None:
        assert normalize_name("Foundation", LIBRARIES) == "foundation-sites"

    def test_alias_jquery_ui_dot_form(self) -> None:
        assert normalize_name("jquery.ui", LIBRARIES) == "jquery-ui"

    def test_alias_hammer(self) -> None:
        assert normalize_name("Hammer.js", LIBRARIES) == "hammerjs"

    def test_alias_a_frame(self) -> None:
        assert normalize_name("A-Frame", LIBRARIES) == "aframe"

    def test_alias_babylon(self) -> None:
        assert normalize_name("Babylon.js", LIBRARIES) == "babylonjs"

    def test_alias_howler(self) -> None:
        assert normalize_name("howler.js", LIBRARIES) == "howler"

    def test_alias_interact(self) -> None:
        assert normalize_name("Interact.js", LIBRARIES) == "interactjs"

    def test_alias_paper(self) -> None:
        assert normalize_name("Paper.js", LIBRARIES) == "paper"

    def test_alias_sortable(self) -> None:
        assert normalize_name("Sortable.js", LIBRARIES) == "sortablejs"

    def test_alias_p5_dot_form(self) -> None:
        assert normalize_name("p5.js", LIBRARIES) == "p5"

    def test_alias_socket_io(self) -> None:
        assert normalize_name("Socket.IO", LIBRARIES) == "socket.io-client"

    def test_alias_underscore_dot_form(self) -> None:
        assert normalize_name("underscore.js", LIBRARIES) == "underscore"

    def test_alias_velocity(self) -> None:
        assert normalize_name("Velocity", LIBRARIES) == "velocity-animate"

    def test_alias_anime_dot_js(self) -> None:
        assert normalize_name("anime.js", LIBRARIES) == "animejs"

    def test_alias_jquery_validation_plugin(self) -> None:
        assert normalize_name("jQuery Validation Plugin", LIBRARIES) == "jquery-validation"


class TestIsVersion:
    def test_dotted_versions_pass(self) -> None:
        assert is_version("3.6.0")
        assert is_version("5.0.0-beta.1")
        assert is_version("1.2")

    def test_non_versions_are_rejected(self) -> None:
        assert not is_version("latest")
        assert not is_version("3")
        assert not is_version("v3.6.0")
        assert not is_version("")
        assert not is_version("x.y")


class TestTable:
    def test_names_are_canonical_lowercase(self) -> None:
        for sig in global_signatures(LIBRARIES):
            assert sig.name == sig.name.lower()
            assert sig.global_path
            assert sig.version_parts

    def test_underscore_is_probed_as_lodash(self) -> None:
        names = [sig.name for sig in global_signatures(LIBRARIES) if sig.global_path == "_"]
        assert names == ["lodash"]

    def test_velocity_covers_string_and_composed_versions(self) -> None:
        # 1.5.x keeps its version as {major, minor, patch}; 2.x as a string
        sigs = [sig for sig in global_signatures(LIBRARIES) if sig.name == "velocity-animate"]
        assert [sig.version_parts for sig in sigs] == [
            ("version",),
            ("version.major", "version.minor", "version.patch"),
        ]


class TestRenderProbeScript:
    def test_function_expression_shape(self) -> None:
        script = render_probe_script(LIBRARIES)
        assert script.startswith("(() => {")
        assert script.endswith("})")

    def test_every_signature_is_rendered(self) -> None:
        script = render_probe_script(LIBRARIES)
        for sig in global_signatures(LIBRARIES):
            assert f'push("{sig.name}"' in script

    def test_global_and_version_chains(self) -> None:
        script = render_probe_script(LIBRARIES)
        assert '["jQuery", "ui"]' in script
        assert '["fn", "jquery"]' in script
        assert '["majorVersion"]' in script
        assert '["minorVersion"]' in script
        assert '["migrateVersion"]' in script
        assert '["bodymovin"]' in script
        assert 'parts.join(".")' in script

    def test_composed_and_called_paths(self) -> None:
        script = render_probe_script(LIBRARIES)
        assert '["version", "major"]' in script
        assert '["version", "patch"]' in script
        assert '["getAllAngularRootElements()"]' in script
        assert '["0", "attributes", "ng-version", "value"]' in script
        assert 'k.slice(-2) === "()"' in script

    def test_version_grammar_is_anchored(self) -> None:
        script = render_probe_script(LIBRARIES)
        assert r"/^\d+\.\d+[\w.-]*$/" in script


class TestFilenameCandidate:
    """Self-hosted ``<name>-<version>...js`` filenames, curated names only."""

    def test_versioned_jquery(self) -> None:
        assert filename_candidate("http://x/static/js/jquery-3.6.0.min.js", LIBRARIES) == ("jquery", "3.6.0")

    def test_suffixes_after_version(self) -> None:
        assert filename_candidate("http://x/js/jquery-3.7.1.slim.min.js", LIBRARIES) == ("jquery", "3.7.1")

    def test_query_string_is_not_part_of_the_filename(self) -> None:
        assert filename_candidate("http://x/js/angular-1.8.3.min.js?v=2", LIBRARIES) == ("angular", "1.8.3")

    def test_bootstrap_comes_from_the_extras(self) -> None:
        assert filename_candidate("http://x/assets/bootstrap-3.3.7.min.js", LIBRARIES) == ("bootstrap", "3.3.7")

    def test_scoped_path_basename_is_not_a_library(self) -> None:
        assert filename_candidate("http://x/js/@popperjs/core-2.11.8.js", LIBRARIES) is None

    def test_unknown_name_is_not_a_library(self) -> None:
        assert filename_candidate("http://x/js/app-1.0.0.js", LIBRARIES) is None

    def test_unversioned_filename_is_not_a_detection(self) -> None:
        assert filename_candidate("http://x/js/vue.global.min.js", LIBRARIES) is None

    def test_underscore_comes_from_the_extras(self) -> None:
        assert filename_candidate("http://x/js/underscore-1.13.6.min.js", LIBRARIES) == ("underscore", "1.13.6")


class _StubFrame:
    """Duck-typed stand-in for a Playwright frame."""

    def __init__(self, url: str, result: Any = None, raises: bool = False) -> None:
        self.url = url
        self._result = result
        self._raises = raises
        self.evaluated: list[str] = []

    async def evaluate(self, script: str) -> Any:
        self.evaluated.append(script)
        if self._raises:
            raise Error("detached")
        return self._result


class _StubPage:
    def __init__(self, frames: list[_StubFrame]) -> None:
        self.frames = frames


class TestEvaluateProbe:
    async def test_valid_entries_pass_through(self) -> None:
        frame = _StubFrame(
            "http://x/",
            result=[
                {"name": "react", "version": "18.2.0"},
                {"name": "lodash", "version": "4.17.21"},
            ],
        )
        found = await evaluate_library_probe(cast(Page, _StubPage([frame])), LIBRARIES)
        assert found == [("react", "18.2.0"), ("lodash", "4.17.21")]

    async def test_invalid_entries_are_skipped(self) -> None:
        frame = _StubFrame(
            "http://x/",
            result=[
                {"name": "x", "version": "latest"},
                {"name": 5, "version": "1.2.3"},
                "not-a-dict",
                {"name": "vue", "version": "2.7.14"},
            ],
        )
        found = await evaluate_library_probe(cast(Page, _StubPage([frame])), LIBRARIES)
        assert found == [("vue", "2.7.14")]

    async def test_raising_frame_is_skipped(self) -> None:
        bad = _StubFrame("http://x/", raises=True)
        good = _StubFrame("http://y/", result=[{"name": "react", "version": "18.2.0"}])
        found = await evaluate_library_probe(cast(Page, _StubPage([bad, good])), LIBRARIES)
        assert found == [("react", "18.2.0")]

    async def test_non_list_result_is_skipped(self) -> None:
        frame = _StubFrame("http://x/", result={"name": "react"})
        assert await evaluate_library_probe(cast(Page, _StubPage([frame])), LIBRARIES) == []

    async def test_duplicates_across_frames_fold(self) -> None:
        first = _StubFrame("http://x/", result=[{"name": "react", "version": "18.2.0"}])
        second = _StubFrame("http://y/", result=[{"name": "react", "version": "18.2.0"}])
        found = await evaluate_library_probe(cast(Page, _StubPage([first, second])), LIBRARIES)
        assert found == [("react", "18.2.0")]

    async def test_script_is_invoked_as_function_expression(self) -> None:
        frame = _StubFrame("http://x/", result=[])
        await evaluate_library_probe(cast(Page, _StubPage([frame])), LIBRARIES)
        script = frame.evaluated[0]
        assert script.startswith("((() => {")
        assert script.endswith("}))()")
