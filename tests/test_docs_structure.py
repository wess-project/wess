"""The README's project-structure tree must list every shipped file.

The tree in ``README.md`` (``## Project Structure``) is the map readers
navigate by; this guard checks it against the repository contents so the
two cannot drift: every Python module, JS/CSS/HTML asset and YAML config
under ``wess/``, every ``tests/test_*.py``, and every fixture page must
appear by basename in the tree's fenced block.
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
