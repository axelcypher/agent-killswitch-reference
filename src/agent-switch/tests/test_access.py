"""Over HTTP: who gets in, who may switch, grant links, and text from agents on the pages."""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.testclient import TestClient

ORIGIN = "https://switch.example.test"
PROXY, OTHER = "192.0.2.1", "192.0.2.99"
LINK = {"g": "docker-01:root,k3s:schreiben", "dauer": "30m", "grund": "Paket aktualisieren", "von": "Chat"}


@pytest.fixture()
def web(box, monkeypatch):
    """The real app behind a fake proxy; .client(peer, user) is a browser as the service sees it."""
    box.app = box.load("app")
    box.core, box.switch = box.app.core, box.app.switch
    monkeypatch.setattr(box.core, "utcnow", box.clock)
    monkeypatch.setattr(box.app.grant, "time", SimpleNamespace(time=lambda: box.clock.now.timestamp()))
    box.woken = []  # one entry per call that wakes the background loop
    monkeypatch.setattr(box.app.worker, "poke", lambda catalog=False: box.woken.append(catalog))

    def client(peer=PROXY, user="alice", **headers):
        headers = {"origin": ORIGIN, **({"x-authentik-username": user} if user else {}), **headers}
        return TestClient(box.app.app, base_url=ORIGIN, client=(peer, 50000), follow_redirects=False,
                          headers={k.replace("_", "-"): v for k, v in headers.items() if v is not None})

    box.client = client
    return box


def paths(web, method):
    return [r.path.replace("{target}", "proxmox") for r in web.app.app.routes
            if method in (getattr(r, "methods", None) or ())]


def state(web):
    """Everything a request could have switched."""
    return {t: [tuple(r) for r in web.switch.store.q(f"SELECT * FROM {t}")]
            for t in ("toolsets", "devices", "overrides")}


def granted(web):
    return {**web.switch.root_devices(), **{t["target"]: t["until"] for t in web.switch.snapshot()["toolsets"]
                                            if t["mode"] == "write"}}


def hidden_fields(html):
    fields = {}

    class Form(HTMLParser):
        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag == "input" and a.get("type") == "hidden":
                fields[a["name"]] = a["value"]
    Form().feed(html)
    return fields


def open_link(client, **change):
    page = client.get("/grant", params={**LINK, **change})
    assert page.status_code == 200, page.text
    return hidden_fields(page.text)


### --- who gets in --- ###
@pytest.mark.parametrize("peer, user", [
    (OTHER, "alice"),   # another container that sends the header itself
    (PROXY, None),      # through the proxy, but without login
    (PROXY, "mallory"), (PROXY, "ALICE"), (PROXY, "alice,carol"), (PROXY, ""),
])
def test_every_page_and_action_needs_proxy_and_user(web, peer, user):
    client, before = web.client(peer, user), state(web)
    # by design open: the summary for the Homepage card and the health check
    assert {p for p in paths(web, "GET") if client.get(p).status_code != 403} == {"/api/status", "/healthz"}
    for path in paths(web, "POST"):
        assert client.post(path, data={**LINK, "target": "proxmox", "name": "docker-01", "mode": "write",
                                       "minutes": "30"}).status_code == 403, path
    assert state(web) == before


def test_every_page_opens_for_the_user(web):
    for path in paths(web, "GET"):
        expected = {"/healthz": 503, "/grant": 400}.get(path, 200)  # nothing rendered yet; link without content
        assert web.client().get(path).status_code == expected, path
    assert web.client(user="carol").get("/").status_code == 200


def test_without_an_address_of_the_proxy_nobody_gets_in(web, monkeypatch):
    """AS_TRUSTED_PROXY is a container name in compose; its address is looked up again after a minute."""
    now, known = 1000.0, []

    def getaddrinfo(host, port):
        if not known:
            raise socket.gaierror("no such container")
        return [(None, None, None, "", (address, 0)) for address in known]

    monkeypatch.setattr(web.app, "TRUSTED_PROXY", ["traefik"])
    monkeypatch.setattr(web.app, "socket", SimpleNamespace(getaddrinfo=getaddrinfo))
    monkeypatch.setattr(web.app, "time", SimpleNamespace(monotonic=lambda: now))
    assert web.client().get("/").status_code == 403 and web.client(peer="traefik").get("/").status_code == 403
    known.append(PROXY)
    now += 61
    assert web.client().get("/").status_code == 200 and web.client(peer=OTHER).get("/").status_code == 403


def test_status_without_login_shows_no_person_and_no_reason(web):
    web.client().post("/grant", data=open_link(web.client()))
    text = web.client(OTHER, None).get("/api/status").text
    assert "docker-01" in text and "alice" not in text and LINK["grund"] not in text


@pytest.mark.parametrize("header", [{"origin": "https://evil.example.test"}, {"origin": "null"},
                                    {"origin": ORIGIN + ".evil.example.test"}])
def test_forms_of_other_sites_switch_nothing(web, header):
    """CSRF: the login cookie of authentik would come along, the Origin gives the foreign page away."""
    form = {**open_link(web.client()), "target": "proxmox", "name": "docker-01", "mode": "write", "minutes": "30",
            "value": "immer"}
    before = state(web)
    for path in paths(web, "POST"):
        assert web.client(**header).post(path, data=form).status_code == 403, path
    assert state(web) == before


def test_opening_an_address_never_switches(web):
    before = state(web)
    for path in set(paths(web, "POST")) - {"/grant"}:
        assert web.client().get(path, params={"target": "proxmox", "mode": "write"}).status_code == 405, path
    assert state(web) == before


@pytest.mark.parametrize("path, form", [
    ("/set/toolset", {"target": "homeassistant", "mode": "off"}),
    ("/set/toolset", {"target": "ssh", "mode": "write", "minutes": "30"}),
    ("/set/toolset", {"target": "proxmox", "mode": "write", "minutes": "525600"}),
    ("/set/toolset", {"target": "proxmox", "mode": "write", "minutes": "soon"}),
    ("/set/device", {"name": "unknown-01", "mode": "root", "minutes": "30"}),
    ("/set/device", {"name": "docker-01", "mode": "write", "minutes": "30"}),
    ("/set/tool", {"target": "proxmox", "name": "start_vm", "value": "always"}),
    ("/set/unpin", {"name": "unknown-01"}),
])
def test_invalid_switches_are_refused(web, path, form):
    before = state(web)
    assert web.client().post(path, data=form).status_code == 400
    assert state(web) == before


def test_switching_names_the_user_in_the_protocol(web, capsys):
    client = web.client(user="carol")
    assert client.post("/set/toolset?back=/kachel", data={"target": "proxmox", "mode": "write",
                                                          "minutes": "30"}).headers["location"] == "/kachel"
    assert client.post("/set/device", data={"name": "docker-01", "mode": "root", "minutes": ""}).status_code == 303
    events = web.switch.store.events()
    assert [(e["user"], e["action"], e["subject"], e["detail"]) for e in events] == [
        ("carol", "device", "docker-01", "root bis 2026-05-04T14:00:00Z"),  # no duration chosen: the default, 2 h
        ("carol", "toolset", "proxmox", "write bis 2026-05-04T12:30:00Z")]
    assert [json.loads(line)["user"] for line in capsys.readouterr().out.splitlines()] == ["carol", "carol"]


def test_every_switch_wakes_the_loop_that_writes_the_rules(web):
    """Without it "Alles auf lesen" would take effect only with the next round, up to 15 seconds later."""
    client = web.client()
    for path, form in (("/set/toolset", {"target": "proxmox", "mode": "write", "minutes": "30"}),
                       ("/set/device", {"name": "docker-01", "mode": "off"}), ("/set/all-read", {}),
                       ("/set/tool", {"target": "proxmox", "name": "start_vm", "value": "gesperrt"}),
                       ("/grant", open_link(client))):
        web.woken.clear()
        assert client.post(path, data=form).status_code == 303 and len(web.woken) == 1, path


@pytest.mark.parametrize("target", ["https://evil.example.test/", "//evil.example.test", "/\\evil.example.test",
                                    "evil", "javascript:alert(1)", "/\r\nset-cookie: a=b"])
def test_redirect_after_switching_stays_on_the_page(web, target):
    r = web.client().post("/set/all-read", params={"back": target})
    location = r.headers["location"]
    assert r.status_code == 303 and "set-cookie" not in r.headers
    assert location.startswith("/") and not location.startswith(("//", "/\\"))


def test_forgetting_a_host_key_touches_only_that_device(web):
    pins = web.dir / "known_hosts.json"
    pins.write_text(json.dumps({"docker-01": "ssh-ed25519 AAAA", "pve-01": "ssh-ed25519 BBBB"}))
    before = state(web)
    assert web.client().post("/set/unpin", data={"name": "docker-01"}).status_code == 303
    assert json.loads(pins.read_text()) == {"pve-01": "ssh-ed25519 BBBB"} and state(web) == before


### --- grant links --- ###
def test_page_opened_15_minutes_ago_still_works_a_second_later_not(web):
    form = open_link(web.client())
    web.clock.move(minutes=15, seconds=1)
    r = web.client().post("/grant", data=form)
    assert r.status_code == 403 and "15 Minuten" in r.text and granted(web) == {}
    web.clock.move(seconds=-1)
    assert web.client().post("/grant", data=form).status_code == 303
    # the grant runs from the click, not from opening the page
    end = web.clock.now + timedelta(minutes=30)
    assert granted(web) == {"docker-01": end, "k3s": end}


def test_page_from_the_future_is_refused(web):
    form = open_link(web.client())
    web.clock.move(minutes=-1)
    assert web.client().post("/grant", data=form).status_code == 403 and granted(web) == {}


@pytest.mark.parametrize("change", [
    {"g": "docker-01:root"}, {"g": "pve-01:root,k3s:write"}, {"g": "k3s:write,docker-01:root"}, {"dauer": "120"},
    {"grund": "etwas anderes"}, {"von": "jemand anderes"}, {"token": ""}, {"token": "1777896000."}, {"token": "abc"},
])
def test_any_change_between_page_and_button_is_refused(web, change):
    form = open_link(web.client())
    assert web.client().post("/grant", data={**form, **change}).status_code == 403 and granted(web) == {}
    assert web.client().post("/grant", data=form).status_code == 303  # the refused try did not burn the token


def test_link_of_one_user_is_no_link_for_another(web):
    form = open_link(web.client(user="alice"))
    assert web.client(user="carol").post("/grant", data=form).status_code == 403 and granted(web) == {}


def test_double_click_grants_once(web):
    form = open_link(web.client())
    assert [web.client().post("/grant", data=form).status_code for _ in range(3)] == [303, 403, 403]
    web.clock.move(minutes=10)
    assert web.client().post("/grant", data=form).status_code == 403
    assert len([e for e in web.switch.store.events() if e["action"] == "Freigabe per Link"]) == 1


def test_token_works_once_even_from_many_threads(web):
    tokens = web.app.tokens
    token = tokens.issue("alice", "x")
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: tokens.check("alice", "x", token), range(40)))
    assert results.count(None) == 1


@pytest.mark.parametrize("headers, status", [
    ({"origin": None}, 403), ({"origin": None, "sec_fetch_site": "same-site"}, 403),
    ({"sec_fetch_site": "cross-site"}, 403), ({"origin": None, "sec_fetch_site": "same-origin"}, 303),
])
def test_button_must_come_from_our_own_page(web, headers, status):
    form = open_link(web.client())
    assert web.client(**headers).post("/grant", data=form).status_code == status
    assert bool(granted(web)) == (status == 303)


def test_link_is_checked_again_when_the_button_is_pressed(web):
    """The device left devices.json while the page was open."""
    form = open_link(web.client())
    devices = web.dir / "devices.json"
    devices.write_text(devices.read_text().replace('"docker-01"', '"docker-02"'))
    assert web.client().post("/grant", data=form).status_code == 400 and granted(web) == {}


def test_more_than_twelve_entries_are_refused(web):
    many = ",".join(f"docker-{i}:root" for i in range(13))
    r = web.client().get("/grant", params={**LINK, "g": many})
    assert r.status_code == 400 and "Zu viele" in r.text and "token" not in hidden_fields(r.text)


### --- text that agents and servers bring along --- ###
def tags(html):
    """The page without its text: tags and attribute names."""
    found = []

    class Tags(HTMLParser):
        def handle_starttag(self, tag, attrs):
            found.append((tag, *(k for k, _ in attrs)))
    Tags().feed(re.sub(r"<script>.*?</script>", "<script></script>", html, count=1, flags=re.S))
    return found


HOSTILE = "\"'><img src=x onerror=alert(1)></b></div><script>alert(1)</script>{{ 7*7 }}"


def test_text_of_a_link_cannot_change_the_page(web):
    client = web.client()
    plain = client.get("/grant", params=LINK)
    hostile = client.get("/grant", params={**LINK, "grund": HOSTILE, "von": HOSTILE})
    assert hostile.status_code == 200 and tags(hostile.text) == tags(plain.text) and "{{ 7*7 }}" in hostile.text
    for key in ("g", "dauer"):
        wrong, hostile = (client.get("/grant", params={**LINK, key: v}) for v in ("wrong", HOSTILE))
        assert wrong.status_code == hostile.status_code == 400 and tags(hostile.text) == tags(wrong.text), key


def test_reason_and_tool_texts_are_only_text_on_the_other_pages(web):
    def pages(text):
        web.switch.store.x("DELETE FROM catalog")
        web.switch.store.x("DELETE FROM events")
        web.switch.update_catalog([("proxmox", "get_" + text, text, None, None)])
        web.client().post("/grant", data=open_link(web.client(), grund=text, von=text))
        out = [tags(web.client().get(p).text) for p in ("/", "/kachel", "/protokoll", "/toolset/proxmox")]
        web.switch.all_read("alice")
        return out
    assert pages(HOSTILE) == pages("harmless")


### --- the real process --- ###
def test_real_process_ignores_forwarded_headers_and_runs_without_vault(switch_env):
    """main() with uvicorn: X-Forwarded-For names the proxy, but the connection does not come from it."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, **switch_env, "PORT": str(port)}
    process = subprocess.Popen([sys.executable, "app.py"], cwd=Path(__file__).resolve().parents[1], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def get(path, **headers):
        request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    try:
        for _ in range(300):
            try:
                assert get("/healthz") == 200  # the gateway waits for this: the rules are written before the start
                break
            except (urllib.error.URLError, ConnectionError):
                assert process.poll() is None
                time.sleep(0.1)
        assert Path(switch_env["AS_OUT"]).exists() and Path(switch_env["AS_DB"]).exists()
        assert get("/", **{"X-Forwarded-For": PROXY, "X-Real-IP": PROXY, "Forwarded": f"for={PROXY}",
                           "X-authentik-username": "alice"}) == 403
    finally:
        process.terminate()
        process.wait(10)
