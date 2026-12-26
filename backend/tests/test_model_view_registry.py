"""No screen without its view (7.4).

The web app lists its own screens: the folders of the tabs of an incident, the entries of the
rail, the sections of Automations and of Settings. Each of them is a key of
``app/modelview/views/screens.py``, with the views that show it to a language model or a sentence
that says why none does. A screen or a tab added to the web app fails here until it is there,
and so does a view that no test asks for.
"""

from __future__ import annotations

import re
from pathlib import Path

from app import modelview
from app.modelview.views import SCREENS

FRONTEND = Path(__file__).resolve().parents[2] / "frontend" / "src"
TESTS = Path(__file__).parent


def _ids(path: str, start: str = "") -> list[str]:
    text = (FRONTEND / path).read_text()
    if start:
        text = text[text.index(start) :]
    return re.findall(r"\bid: '([A-Za-z]+)'", text)


def screens_of_the_web_app() -> set[str]:
    tabs = {f"tab:{p.name}" for p in (FRONTEND / "components" / "tabs").iterdir() if p.is_dir()}
    rail = {f"rail:{name}" for name in _ids("domain/sections.js", "RAIL_SECTIONS")[:20] if name != "hours"}
    automation = {f"automation:{name}" for name in _ids("domain/automationNav.js")}
    settings = {f"settings:{name}" for name in _ids("domain/settingsNav.js")}
    assert len(tabs) >= 17 and len(rail) >= 7 and len(automation) >= 4 and len(settings) >= 30
    return tabs | rail | automation | settings


def test_every_screen_of_the_web_app_has_its_views_or_says_why_not():
    screens = screens_of_the_web_app()
    missing = sorted(screens - set(SCREENS))
    assert not missing, f"screens without an entry in app/modelview/views/screens.py: {missing}"
    stale = sorted(set(SCREENS) - screens)
    assert not stale, f"entries for screens the web app no longer has: {stale}"
    for screen, shown in SCREENS.items():
        if isinstance(shown, str):
            assert shown.startswith("none: ") and len(shown) > 20, screen
        else:
            assert shown, screen
            unknown = [kind for kind in shown if kind not in modelview.VIEWS]
            assert not unknown, f"{screen} names views that do not exist: {unknown}"


def test_every_view_shows_a_screen_and_is_asked_for_by_a_test():
    shown = {kind for kinds in SCREENS.values() if not isinstance(kinds, str) for kind in kinds}
    # The search is not a screen: it is the palette every screen has.
    orphans = sorted(set(modelview.VIEWS) - shown - {"search"})
    assert not orphans, f"views that no screen of screens.py names: {orphans}"
    tests = "\n".join(p.read_text() for p in TESTS.glob("test_model_view*.py"))
    untested = sorted(kind for kind in modelview.VIEWS if f"model-view/{kind}" not in tests)
    assert not untested, f"views that no test asks for (GET /api/model-view/<kind>): {untested}"


def test_a_view_says_what_it_is_and_what_it_takes():
    for one in modelview.listing():
        assert len(one["description"]) >= 30, one["kind"]
        assert one["permission"], one["kind"]
        names = [p["name"] for p in one["parameters"]]
        assert len(names) == len(set(names)) and {"max_chars", "cursor", "defang"} <= set(names), one["kind"]
        assert one["path"].endswith("/{id}") == (one["of"] is not None)
