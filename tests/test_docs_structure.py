"""Documentation-structure guards: the README tree and in-source path references.

Two drift classes this file pins:

1. The tree in ``README.md`` (``## Project Structure``) is the map readers
   navigate by; every Python module, JS/CSS/HTML asset and YAML config
   under ``wess/``, every ``tests/test_*.py``, and every fixture page must
   appear by basename in the tree's fenced block.
2. Every repo-rooted path reference (``wess/…``, ``tests/…``, ``docs/…``,
   ``examples/…``) in the sources' comments and docs must name a shipped
   file or directory — module splits left stale pointers (``config/models.py``
   → ``user_models.py``/``engine_models.py``, ``db/sync.py`` → ``db/sync/``,
   ``scanner/storage.py`` → ``scanner/storage/``) that nothing else catches.
   Historical planning artifacts (``PLAN.md``, ``MODULARITY_ANALYSIS.md``,
   ``TEST_REVIEW.md``) describe earlier states by design and are out of scope.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README_PATH = ROOT / "README.md"

#: Every file the tree must account for, as glob patterns under the repo root.
_SHIPPED_GLOBS = (
    "wess/**/*.py",
    "wess/**/*.js",
    "wess/**/*.css",
    "wess/**/*.html",
    "wess/**/*.yaml",
    "tests/test_*.py",
    "tests/fixtures/pages/**/*",
)


def _tree_block() -> str:
    """The first fenced code block after the ``## Project Structure`` heading."""
    lines = README_PATH.read_text(encoding="utf-8").splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == "## Project Structure"]
    assert starts, "README.md has no '## Project Structure' heading"
    fences = [i for i in range(starts[0] + 1, len(lines)) if lines[i].strip().startswith("```")]
    assert len(fences) >= 2, "README.md '## Project Structure' has no fenced tree block"
    return "\n".join(lines[fences[0] + 1 : fences[1]])


def _shipped_files() -> list[Path]:
    """Every guarded file, de-duplicated (a path matching two globs counts once)."""
    files = {path for pattern in _SHIPPED_GLOBS for path in ROOT.glob(pattern) if path.is_file()}
    return sorted(files)


def test_every_shipped_file_appears_in_the_readme_tree() -> None:
    tree = _tree_block()
    missing = [
        str(path.relative_to(ROOT))
        for path in _shipped_files()
        if not re.search(rf"(?<![\w.-]){re.escape(path.name)}(?![\w.-])", tree)
    ]
    assert not missing, "README project tree is missing:\n" + "\n".join(missing)


#: Sources whose comments and prose carry repo-rooted path references.
_REFERENCE_GLOBS = (
    "wess/**/*.py",
    "wess/**/*.js",
    "wess/config/**/*.yaml",
    "tests/**/*.py",
    "tests/node/*.js",
    "docs/*.md",
    "examples/*.py",
    "README.md",
)

#: A repo-rooted path token; the character class stops at ``:``, so a
#: ``path:Symbol`` reference contributes just its path part.
_REFERENCE_RE = re.compile(r"(?:wess|tests|docs|examples)/[A-Za-z0-9_./-]+")

#: What makes a token a complete reference — a file (known extension) or a
#: directory (trailing slash).  Anything else is a glob fragment
#: (``tests/test_*.py``) or prose, not a path reference.
_REFERENCE_SUFFIXES = ("/", ".py", ".js", ".css", ".html", ".yaml", ".md")


def test_every_path_reference_in_sources_resolves() -> None:
    unresolved = []
    for pattern in _REFERENCE_GLOBS:
        for path in sorted(ROOT.glob(pattern)):
            if "__pycache__" in path.parts:
                continue
            for raw in _REFERENCE_RE.findall(path.read_text(encoding="utf-8")):
                token = raw.rstrip(".")  # a sentence-final period is not part of the path
                if not token.endswith(_REFERENCE_SUFFIXES):
                    continue
                if not (ROOT / token).exists():
                    unresolved.append(f"{path.relative_to(ROOT)}: {token}")
    assert not unresolved, "unresolved path references:\n" + "\n".join(sorted(set(unresolved)))
