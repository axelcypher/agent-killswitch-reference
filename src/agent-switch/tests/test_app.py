"""Page rendering: the Homepage tile is transparent, the full page shows the Homepage background."""

import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
REPO_CONFIG = Path(__file__).resolve().parents[3] / "config"


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("AS_TOOLSETS", str(REPO_CONFIG / "agent-switch" / "toolsets.yaml"))
    monkeypatch.setenv("AS_DEVICES", str(REPO_CONFIG / "agent-switch" / "devices.json"))
    monkeypatch.setenv("AS_DB", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("AS_SSH_PINS", str(tmp_path / "pins.json"))
    monkeypatch.setenv("AS_BACKGROUND_URL", "https://pictures.example/img/rnd/dashboards")
    for name in ("app", "core", "worker"):
        sys.modules.pop(name, None)
    return importlib.import_module("app")


def test_tile_is_transparent_and_full_page_has_homepage_background(app):
    tile = app.page("kachel.html", None, frame=True, user="tester")
    html = tile.body.decode()
    assert '<html lang="de" class="frame">' in html and '<body class="frame">' in html
    assert 'class="bg"' not in html
    # dark like the iframe on the Homepage: a different color scheme makes the browser paint the frame white
    assert '<meta name="color-scheme" content="dark">' in html
    assert '/static/style.css?v=' in html
    assert "img-src" not in tile.headers["content-security-policy"]

    full = app.page("index.html", None, user="tester")
    html = full.body.decode()
    assert 'class="frame"' not in html
    assert "background-image:url('https://pictures.example/img/rnd/dashboards')" in html
    assert "img-src 'self' https://pictures.example;" in full.headers["content-security-policy"]


def test_host_key_reset_is_one_row_not_a_button_per_device(app, tmp_path):
    (tmp_path / "pins.json").write_text('{"pve-01": "ssh-ed25519 AAAA", "k3s-node-01": "ssh-ed25519 BBBB"}')
    html = app.page("index.html", None, user="tester").body.decode()
    # device rows stay uniform: no reset button inside them
    assert "↺" not in html
    assert html.count('action="/set/unpin') == 1
    assert "<option>pve-01</option>" in html and "<option>k3s-node-01</option>" in html
    assert "<option>pve-02</option>" not in html
    assert "2 gemerkt" in html


def test_collapsed_tile_has_only_the_mcp_switches(app):
    tile = app.page("kachel-mcp.html", None, frame=True, user="tester", hidden=[])
    html = tile.body.decode()
    assert '<html lang="de" class="frame">' in html and 'class="tile mini"' in html
    hidden = app.switch.cfg().get("tile_hidden") or []
    switched = [t for t in app.switch.snapshot()["toolsets"] if t["target"] != "ssh"]
    # left half of /kachel: one row per switched MCP toolset, posting back to the collapsed tile
    assert html.count('action="/set/toolset?back=/kachel/mcp"') == len(switched) > 0
    assert 'value="ssh"' not in html and "/set/device" not in html and "/set/all-read" not in html
    assert "agentSwitchHeight" not in html  # fills the card, no height report
    assert "frame-ancestors 'self' " in tile.headers["content-security-policy"]
    assert any(r.path == "/kachel/mcp" for r in app.app.routes)


def test_collapsed_tile_leaves_out_tile_hidden_but_names_their_write_grants(app):
    hidden = app.switch.cfg().get("tile_hidden") or []
    assert hidden, "toolsets.yaml has tile_hidden"
    html = app.page("kachel-mcp.html", None, frame=True, user="tester", hidden=hidden).body.decode()
    for t in hidden:
        assert f'href="/toolset/{t}"' not in html
    assert 'href="/toolset/proxmox"' in html and 'class="more w"' not in html
    app.switch.set_toolset(hidden[0], "write", 30, "tester")
    html = app.page("kachel-mcp.html", None, frame=True, user="tester", hidden=hidden).body.decode()
    assert f'<div class="more w">write: {hidden[0]} until ' in html
    # the full tile still shows every switch
    full = app.page("kachel.html", None, frame=True, user="tester").body.decode()
    assert all(f'href="/toolset/{t}"' in full for t in hidden)


def test_tile_reports_ready_and_login_popup_reports_back(app):
    # the Homepage shows "Sign in" when the iframe does not report ready (authentik login blocked in the frame)
    tile = app.page("kachel-mcp.html", None, frame=True, user="tester", hidden=[]).body.decode()
    assert 'parent.postMessage({ agentSwitchReady: true }, "https://homepage.example.lan")' in tile
    assert "agentSwitchReady" not in app.page("index.html", None, user="tester").body.decode()

    login = app.page("login.html", None, user="tester")
    html = login.body.decode()
    assert 'window.opener.postMessage({ agentSwitchLogin: true }, "https://homepage.example.lan")' in html
    assert "location.reload" not in html
    assert login.headers["content-security-policy"].endswith("frame-ancestors 'self'")
    assert any(r.path == "/login" for r in app.app.routes)
