"""Test helper: let units.dir live in the temp dir, which the real predicate refuses (2.7).

``units_dir_issue`` refuses /tmp and /var (where macOS puts its temp dir), and
rightly: a unit fix there would hand root a system tree. Tests that build their
units folder in a TemporaryDirectory drop just the tops that contain it.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from clixz.config import UNITS_DIR_FORBIDDEN


def allow_temp_units_dir(case: unittest.TestCase) -> None:
    temps = (tempfile.gettempdir(), os.path.realpath(tempfile.gettempdir()))
    allowed = tuple(top for top in UNITS_DIR_FORBIDDEN
                    if not any(t == top or t.startswith(top + "/") for t in temps))
    patcher = mock.patch("clixz.config.UNITS_DIR_FORBIDDEN", allowed)
    patcher.start()
    case.addCleanup(patcher.stop)
