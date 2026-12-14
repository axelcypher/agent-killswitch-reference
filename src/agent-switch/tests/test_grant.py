"""Grant links (/grant): GET only shows, POST with a fresh token of the same page switches, once."""

import importlib
import re
import sys
from pathlib import Path

import pytest
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
REPO_CONFIG = Path(__file__).resolve().parents[3] / "config"


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("AS_TOOLSETS", str(REPO_CONFIG / "agent-switch" / "toolsets.yaml"))
    monkeypatch.setenv("AS_DEVICES", str(REPO_CONFIG / "agent-switch" / "devices.json"))
    monkeypatch.setenv("AS_DB", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("AS_SSH_PINS", str(tmp_path / "pins.json"))
    monkeypatch.setenv("AS_DEV_USER", "tester")
    for name in ("app", "core", "worker", "grant"):
        sys.modules.pop(name, None)
    mod = importlib.import_module("app")
    mod.worker.poke = lambda *a, **k: None
    return mod


@pytest.fixture()
def client(app):
    return TestClient(app.app, base_url="https://agent-switch.example.lan")


def parse(app, **params):
    return app.grant.parse(params, app.switch.cfg(), app.switch.devices())


def form_of(html):
    fields = dict(re.findall(r'<input type="hidden" name="([a-z]+)" value="([^"]*)">', html))
    return {k: v.replace("&amp;", "&").replace("&#34;", '"').replace("&lt;", "<").replace("&gt;", ">")
            .replace("&#39;", "'") for k, v in fields.items()}


def test_parse_accepts_bundles_short_form_and_existing_durations(app):
    req = parse(app, g="pve-01:root,k3s:schreiben", dauer="30m", grund="Telegraf installieren", von="Thread X")
    assert not req.errors
    assert [(i.kind, i.name, i.mode) for i in req.items] == [("device", "pve-01", "root"), ("toolset", "k3s", "write")]
    assert req.minutes == 30 and req.von == "Thread X"
    req = parse(app, device="pve-02", level="root", dauer="2h", grund="x")
    assert not req.errors and req.items[0].name == "pve-02" and req.minutes == 120
    # read only needs no duration
    req = parse(app, g="win-pc-01:lesen", grund="Test")
    assert not req.errors and req.minutes == 0


@pytest.mark.parametrize("params, needle", [
    ({"g": "pve-01:root", "dauer": "45m", "grund": "x"}, "Dauer"),
    ({"g": "pve-01:root", "dauer": "12h", "grund": "x"}, "root höchstens 8 h"),
    ({"g": "pve-01:root", "dauer": "30m"}, "Grund fehlt"),
    ({"g": "unknown-box:root", "dauer": "30m", "grund": "x"}, "weder"),
    ({"g": "homeassistant:schreiben", "dauer": "30m", "grund": "x"}, "weder"),  # always writable, not switched
    ({"g": "logs:schreiben", "dauer": "30m", "grund": "x"}, "weder"),
    ({"g": "k3s:root", "dauer": "30m", "grund": "x"}, "root gibt es nur für Geräte"),
    ({"g": "pve-01:schreiben", "dauer": "30m", "grund": "x"}, "Gerät"),
    ({"g": "ssh:schreiben", "dauer": "30m", "grund": "x"}, "ssh: nur lesen"),
    ({"g": "k3s:ausfuehren", "dauer": "30m", "grund": "x"}, "unbekannte Stufe"),
    ({"g": "pve-01:aus", "dauer": "30m", "grund": "x"}, "unbekannte Stufe"),
    ({"g": "pve-01:root,pve-01:root", "dauer": "30m", "grund": "x"}, "mehrfach"),
    ({"grund": "x"}, "Keine Freigabe"),
])
def test_parse_refuses_everything_else(app, params, needle):
    req = parse(app, **params)
    assert any(needle in e for e in req.errors), req.errors


def test_get_never_switches(app, client):
    r = client.get("/grant", params={"g": "pve-01:root,k3s:schreiben", "dauer": "30m", "grund": "Test <b>x</b>"})
    assert r.status_code == 200
    assert "Freigeben" in r.text and "Test &lt;b&gt;x&lt;/b&gt;" in r.text
    assert "frame-ancestors 'self'" in r.headers["content-security-policy"]
    assert "location.reload" not in r.text
    snap = app.switch.snapshot()
    assert {d["name"]: d["mode"] for d in snap["devices"]}["pve-01"] == "read"
    assert {t["target"]: t["mode"] for t in snap["toolsets"]}["k3s"] == "read"
    assert not [e for e in app.store.events() if e["action"] == "Freigabe per Link"]


def test_invalid_request_shows_reasons_and_no_button(client):
    r = client.get("/grant", params={"g": "pve-01:root", "dauer": "12h", "grund": "x"})
    assert r.status_code == 400 and "root höchstens 8 h" in r.text
    assert 'action="/grant"' not in r.text


def test_button_switches_once_and_logs(app, client):
    page = client.get("/grant", params={"g": "pve-01:root,k3s:schreiben", "dauer": "30m", "grund": "Telegraf",
                                        "von": "Monitoring-Thread"})
    form = form_of(page.text)
    r = client.post("/grant", data=form, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/")
    snap = app.switch.snapshot()
    dev = next(d for d in snap["devices"] if d["name"] == "pve-01")
    k3s = next(t for t in snap["toolsets"] if t["target"] == "k3s")
    assert dev["mode"] == "root" and k3s["mode"] == "write"
    assert 29 * 60 <= (dev["until"] - snap["now"]).total_seconds() <= 30 * 60
    ev = [e for e in app.store.events() if e["action"] == "Freigabe per Link"]
    assert ev and ev[0]["subject"] == "pve-01:root, k3s:write" and "Telegraf" in ev[0]["detail"]
    assert "Monitoring-Thread" in ev[0]["detail"] and ev[0]["user"] == "tester"
    # the same token again: refused
    again = client.post("/grant", data=form, follow_redirects=False)
    assert again.status_code == 403 and "schon bestätigt" in again.text


def test_post_without_or_with_tampered_token_switches_nothing(app, client):
    page = client.get("/grant", params={"g": "pve-01:root", "dauer": "30m", "grund": "x"})
    form = form_of(page.text)
    assert client.post("/grant", data={**form, "token": ""}).status_code == 403
    # token of a 30 min page used for 8 h
    assert client.post("/grant", data={**form, "dauer": "480"}).status_code == 403
    assert client.post("/grant", data={**form, "g": "pve-02:root"}).status_code == 403
    assert next(d for d in app.switch.snapshot()["devices"] if d["name"] == "pve-01")["mode"] == "read"


def test_token_expires_and_is_bound_to_user(app):
    t = app.grant.Tokens(b"k" * 32)
    tok = t.issue("tester", "c", now=1000)
    assert t.check("other", "c", tok, now=1001) == "Token passt nicht zur Anfrage"
    assert "15 Minuten" in t.check("tester", "c", tok, now=1000 + 16 * 60)
    assert t.check("tester", "c", tok, now=1001) is None
    # once only, also with a padded timestamp (review finding)
    assert t.check("tester", "c", tok, now=1002) == "diese Freigabe wurde schon bestätigt"
    assert t.check("tester", "c", "0" + tok, now=1002) == "Token fehlt"
    # a restart forgets used tokens, so it must also forget the key (review finding)
    assert app.grant.process_key() != app.grant.process_key()
    restarted = app.grant.Tokens(app.grant.process_key())
    assert restarted.check("tester", "c", tok, now=1003) == "Token passt nicht zur Anfrage"


def test_strict_origin_for_the_button(app, monkeypatch):
    monkeypatch.setattr(app, "DEV_USER", "")

    class R:
        def __init__(self, headers):
            self.headers = headers

    with pytest.raises(app.Denied):
        app.check_origin(R({}), strict=True)
    with pytest.raises(app.Denied):
        app.check_origin(R({"origin": "https://evil.example"}), strict=True)
    with pytest.raises(app.Denied):
        app.check_origin(R({"origin": app.PUBLIC_URL, "sec-fetch-site": "cross-site"}), strict=True)
    app.check_origin(R({"origin": app.PUBLIC_URL, "sec-fetch-site": "same-origin"}), strict=True)
    app.check_origin(R({"sec-fetch-site": "same-origin"}), strict=True)
