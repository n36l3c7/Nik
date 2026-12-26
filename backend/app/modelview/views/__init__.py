"""The views, one module for each part of the app. Importing this package registers them all.

``SCREENS`` (``screens.py``) says which views show each screen of the web app, or why none does:
the test ``tests/test_model_view_registry.py`` reads the screens from the web app's own lists and
fails when one is missing, so a new screen or tab is not added without its view.
"""

from . import analyses, core, evidence, platform, work  # noqa: F401
from .screens import SCREENS  # noqa: F401
