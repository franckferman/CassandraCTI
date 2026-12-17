# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# tests/test_gui_smoke.py
#
# Headless smoke test for the Qt widget layer (app.py). It builds the real
# MainWindow offscreen against an isolated tmp workspace and walks every nav
# page, so a widget-level regression (a bad signal wiring, a page that raises on
# refresh) fails loudly instead of only surfacing when a human launches the app.
#
# It skips cleanly where PySide6 is absent (the base CI image installs .[test],
# not .[gui]); the gui-smoke CI job installs the extra and runs it offscreen.
import os
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402
from cassandra_cti.gui import app as guiapp  # noqa: E402
from cassandra_cti.gui import forms  # noqa: E402

_CONFIG = """\
schema_version: 1
sources:
  rss:
    enabled: true
    feeds:
      - { name: "Example", url: "https://example.test/feed", tags: ["news"] }
  cisa.kev:
    enabled: true
routes:
  - name: dashboard
    include_sources: ["."]
    transports: ["web"]
inventory:
  enabled: true
  match_mode: highlight
  terms:
    - "Fortinet"
    - { name: "VMware", aliases: ["ESXi"] }
    - { name: "Citrix", enabled: false }
"""

_CONNECTORS = """\
connectors:
  - id: web
    type: web
    params:
      host: 127.0.0.1
      port: 8080
"""


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    # QApplication is a per-process singleton; reuse one if a prior test made it.
    return QApplication.instance() or QApplication([])


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Point the GUI's config resolution and its QSettings at a throwaway dir, so
    # the test never reads or writes the developer's real ~/.config.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    cfg_dir = tmp_path / "cassandra-cti"
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "config.yaml").write_text(_CONFIG, encoding="utf-8")
    (cfg_dir / "connectors.yaml").write_text(_CONNECTORS, encoding="utf-8")
    return cfg_dir


def test_mainwindow_builds_and_walks_every_page(qapp: QApplication, workspace: Path) -> None:
    guiapp.apply_theme("dark")
    win = guiapp.MainWindow()
    try:
        assert win.windowTitle() == "CassandraCTI"
        # The workspace resolved to the isolated tmp dir, not the real config.
        assert str(win.cfg_path).startswith(str(workspace))
        names = [win.nav.item(i).text() for i in range(win.nav.count())]
        assert names == guiapp.NAV
        # Navigate to every page: each must build and refresh without raising.
        for i in range(win.nav.count()):
            win.nav.setCurrentRow(i)
            qapp.processEvents()
            assert win.stack.currentWidget() is not None
        # The Dashboard read the seeded workspace: one web connector, one route.
        assert any(c.id == "web" for c in win.ws.connectors)
        # The Inventory page read the seeded block through the shared core and
        # rendered one row per item (disabled items included, shown as "off").
        assert [e.name for e in win.ws.inventory] == ["Fortinet", "VMware", "Citrix"]
        win.goto("Inventory")
        qapp.processEvents()
        inv_page = win.pages["Inventory"]
        assert inv_page.table.rowCount() == 3
        assert inv_page.table.item(0, 0).text() == "Fortinet"
        assert inv_page.table.item(2, 1).text() == "off"  # Citrix disabled
    finally:
        win.close()
        win.deleteLater()
        qapp.processEvents()


@pytest.mark.parametrize("mode", ["dark", "light"])
def test_apply_theme_both_modes(qapp: QApplication, mode: str) -> None:
    # Applying either stylesheet must not raise and must set a non-empty sheet.
    guiapp.apply_theme(mode)
    assert qapp.styleSheet()


def test_add_connector_form_builds_without_path_fields(qapp: QApplication, workspace: Path) -> None:
    win = guiapp.MainWindow()
    try:
        dlg = guiapp.FormDialog(forms.FORMS["add-connector"], "Add connector", win)
        # The form built fields, and the window-injected config/connectors paths
        # are not asked for in the dialog.
        field_names = {fld.name for fld, _ in dlg._fields}
        assert field_names
        assert "config" not in field_names
        assert "connectors" not in field_names
        dlg.reject()
    finally:
        win.close()
        win.deleteLater()
        qapp.processEvents()
