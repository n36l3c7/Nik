"""Every screen of the web app, and the views that show it to a language model.

A key is a screen as the web app names it: ``tab:<folder of frontend/src/components/tabs>``,
``rail:<entry of the rail>``, ``automation:<section of Automations>``, ``settings:<section of
Settings>``. A value is the kinds of the views that show it, or a sentence that says why none
does (it begins with ``none: ``). Each module of views says the screens it shows.
"""

from __future__ import annotations

from . import analyses, core, evidence, platform, work

SCREENS: dict[str, tuple[str, ...] | str] = {}
for _module in (core, work, evidence, analyses, platform):
    for _screen, _shown in _module.SCREENS.items():
        if _screen in SCREENS:
            raise ValueError(f"two modules of views say what shows {_screen}")
        SCREENS[_screen] = _shown
