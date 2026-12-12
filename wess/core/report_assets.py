"""The static pieces of the self-contained HTML report, read once and cached.

The style sheet, the table-controls script, and the page template live as
files next to this module so the JS/CSS toolchain (eslint, prettier) can
lint them.  :mod:`wess.core.report` formats :data:`TEMPLATE` with the
style, the body, and the script wrapped in their tags.

The style and script are separate assets -- not inlined into the template
-- because they are full of ``str.format``-unsafe braces of their own;
passed as format *arguments* they need no brace escaping.
"""

from __future__ import annotations

from pathlib import Path

from wess.config.defaults import read_text

_ASSETS = Path(__file__).parent

#: Page style, injected inside ``<style>``.
STYLE = read_text(_ASSETS / "report_style.css", label="Report style", cached=True)

#: Table sort/filter controls, injected inside ``<script>``.
SCRIPT = read_text(_ASSETS / "report_script.js", label="Report script", cached=True)

#: Page skeleton; ``{url}``, ``{count}``, ``{style}``, ``{body}`` and
#: ``{script}`` are its only format placeholders.
TEMPLATE = read_text(_ASSETS / "report_template.html", label="Report template", cached=True)
