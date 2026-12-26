"""How long a grant holds: to the second, across restarts, clock jumps and a damaged or missing database."""
import json
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path

import pytest


### --- end of a grant, to the second --- ###
def test_write_grant_ends_on_the_second(box):
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.clock.move(minutes=29, seconds=59)
    assert box.may("proxmox_start_vm") and box.modes()["proxmox"] == "write"
    box.clock.move(seconds=1)
    assert not box.may("proxmox_start_vm") and box.modes()["proxmox"] == "read"
    assert box.may("proxmox_get_nodes")


def test_root_grant_ends_on_the_second(box):
    box.switch.set_device("docker-01", "root", 30, "alice")
    box.clock.move(minutes=29, seconds=59)
    assert list(box.switch.root_devices()) == ["docker-01"] and box.modes()["docker-01"] == "root"
    box.clock.move(seconds=1)
    assert box.switch.root_devices() == {} and box.modes()["docker-01"] == "read"
    assert not box.may("ssh_exec_root")


def test_gateway_and_grants_file_end_a_grant_without_agent_switch(box):
    """README: the end is part of the rule, so the gateway blocks on time even if agent-switch stops."""
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.switch.set_device("docker-01", "root", 30, "alice")
    assert box.may("proxmox_start_vm") and box.may("ssh_exec_root")
    box.clock.move(minutes=30)
    assert not box.may("proxmox_start_vm", render=False) and not box.may("ssh_exec_root", render=False)
    assert box.may("proxmox_get_nodes", render=False)
    entry = json.loads(Path(box.core.GRANTS_FILE).read_text())["devices"]["docker-01"]
    assert entry == {"mode": "root", "until": "2026-05-04T12:30:00Z"}  # ssh-mcp needs the end to refuse by itself


@pytest.mark.parametrize("minutes", ["0", 15, 721, -30, "45", "30m", 60 * 24 * 365])
def test_only_the_offered_durations_are_accepted(box, minutes):
    with pytest.raises(ValueError):
        box.switch.set_toolset("proxmox", "write", minutes, "alice")
    with pytest.raises(ValueError):
        box.switch.set_device("docker-01", "root", minutes, "alice")
    assert box.switch.root_devices() == {} and not box.may("proxmox_start_vm")


def test_root_never_lasts_longer_than_the_cap(box):
    box.switch.set_device("docker-01", "root", 720, "alice")
    assert box.switch.root_devices() == {"docker-01": box.clock.now + timedelta(hours=8)}


def test_a_new_grant_replaces_the_old_end(box):
    box.switch.set_toolset("proxmox", "write", 480, "alice")
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.clock.move(minutes=30)
    assert not box.may("proxmox_start_vm")


def test_toolset_falls_back_to_the_configured_default(box):
    toolsets = box.dir / "toolsets.yaml"
    toolsets.write_text(toolsets.read_text().replace("  mode: read\n", '  mode: "off"\n'))
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.clock.move(minutes=30)
    for _ in range(2):  # at once, and also after the worker has tidied up
        assert box.modes()["proxmox"] == "off" and not box.may("proxmox_get_nodes")
        box.switch.expire()


@pytest.mark.parametrize("end", ["on time", "tidied up", "all to read"])
def test_device_falls_back_to_its_default_after_root(box, end):
    """devices.json: "default: mode after the first start and after every grant ends (off or read)"."""
    assert box.modes()["win-pc-01"] == "off"
    box.switch.set_device("win-pc-01", "root", 30, "alice")
    if end == "all to read":
        box.switch.all_read("alice")
    else:
        box.clock.move(minutes=30)
    if end == "tidied up":
        assert box.switch.expire() is True
    assert box.modes()["win-pc-01"] == "off"
    box.restart()
    assert box.modes()["win-pc-01"] == "off"


def test_device_left_on_read_by_an_older_version_goes_back_to_its_default(box):
    """Up to 0.2.1 the end of root wrote read, set by agent-switch; what a person set stays."""
    box.switch.store.x("INSERT INTO devices (name, mode, set_by) VALUES ('win-pc-01', 'read', 'agent-switch')")
    box.restart()
    assert box.modes()["win-pc-01"] == "off"
    box.switch.set_device("win-pc-01", "read", None, "alice")
    box.restart()
    assert box.modes()["win-pc-01"] == "read"


### --- clock --- ###
def test_grant_stays_ended_when_the_clock_jumps_back(box):
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.switch.set_device("docker-01", "root", 30, "alice")
    box.clock.move(days=1)
    assert box.switch.expire() is True
    box.clock.move(days=-1)
    assert not box.may("proxmox_start_vm") and not box.may("ssh_exec_root")


@pytest.mark.parametrize("start, shown", [
    ("2026-03-29T00:45:00+00:00", "03:15"),  # 01:45 CET + 30 min: the hour from 2 to 3 does not exist
    ("2026-10-25T00:45:00+00:00", "02:15"),  # 02:45 CEST + 30 min: the hour from 2 to 3 comes twice
    ("2026-12-31T22:45:00+00:00", "00:15"),  # over the turn of the year
])
def test_a_grant_over_a_clock_change_keeps_its_length(box, start, shown):
    box.clock.now = datetime.fromisoformat(start)
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.clock.move(minutes=29, seconds=59)
    assert box.may("proxmox_start_vm")
    until = box.switch.toolset("proxmox").until
    assert until - datetime.fromisoformat(start) == timedelta(minutes=30)
    assert box.load("app").local(until) == shown  # the page shows German time


### --- restart --- ###
def test_restart_in_the_middle_keeps_the_end(box):
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.switch.set_device("docker-01", "root", 30, "alice")
    box.clock.move(minutes=20)
    box.restart()
    assert box.may("proxmox_start_vm") and box.may("ssh_exec_root")
    box.clock.move(minutes=10)
    assert not box.may("proxmox_start_vm") and not box.may("ssh_exec_root")


def test_grant_that_ended_while_the_service_was_down_never_comes_back(box):
    before = box.modes()
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.switch.set_device("docker-01", "root", 30, "alice")
    box.clock.move(hours=3)
    box.restart()  # nothing expired it in the meantime: the first render must already leave it out
    assert box.modes() == before and set(before.values()) == {"read", "off"}
    assert not box.may("proxmox_start_vm") and not box.may("ssh_exec_root")
    assert box.switch.expire() is True and box.switch.expire() is False


### --- state on the disk --- ###
def replace_database(box, content):
    """What a full disk, a deleted folder or a restore leaves behind; None: no file."""
    box.switch.store.db.close()
    db = Path(box.core.DB_FILE)
    for path in db.parent.glob(db.name + "*"):
        path.unlink()
    if content is not None:
        db.write_bytes(content)
    return db


@pytest.mark.parametrize("content", [b"", None])
def test_empty_or_missing_database_means_no_grant(box, content):
    box.switch.set_toolset("proxmox", "write", 480, "alice")
    replace_database(box, content)
    box.restart()
    assert box.modes()["proxmox"] == "read" and box.modes()["win-pc-01"] == "off"
    assert not box.may("proxmox_start_vm")


def test_damaged_database_stops_the_start_and_is_left_alone(box):
    box.switch.set_toolset("proxmox", "write", 480, "alice")
    db = replace_database(box, b"this is not a database" * 100)
    with pytest.raises(sqlite3.DatabaseError):
        box.restart()
    assert db.read_bytes().startswith(b"this is not a database")


def test_rows_without_an_end_are_no_grant(box):
    box.switch.store.x("INSERT INTO toolsets (target, mode) VALUES ('proxmox', 'write'), ('k3s', 'write')")
    box.switch.store.x("INSERT INTO devices (name, mode) VALUES ('docker-01', 'root')")
    assert box.modes()["proxmox"] == "read" and box.modes()["docker-01"] == "read"
    assert box.switch.root_devices() == {} and not box.switch.k3s_write()
    assert not box.may("proxmox_start_vm") and not box.may("ssh_exec_root")


def test_backup_brings_back_settings_and_protocol(box):
    box.switch.set_override("proxmox", "start_vm", "gesperrt", "alice")
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    backup = box.switch.store.snapshot_file()
    assert backup.name == "agent-switch-2026-05-04.db"
    box.switch.set_override("proxmox", "start_vm", "", "alice")  # after the backup
    replace_database(box, backup.read_bytes())
    box.restart()
    assert box.switch.overrides() == {("proxmox", "start_vm"): "gesperrt"}
    assert [e["subject"] for e in box.switch.store.events()] == ["proxmox", "proxmox_start_vm"]
    box.clock.move(minutes=30)  # a restored grant is not renewed
    assert box.modes()["proxmox"] == "read"


def test_backups_keep_the_newest_seven_days(box):
    for _ in range(9):
        assert box.switch.store.snapshot_file()
        box.clock.move(days=1)
    kept = sorted(p.name for p in (box.dir / "data" / "backups").iterdir())
    assert kept == [f"agent-switch-2026-05-{day:02}.db" for day in range(6, 13)]


### --- several at once --- ###
def test_switching_while_the_worker_renders(box):
    """Page and worker share one database connection from two threads."""
    errors, done = [], threading.Event()

    def worker():
        while not done.is_set():
            try:
                box.switch.expire()
                box.modes()
            except Exception as e:
                errors.append(repr(e))
                return

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        for _ in range(15):
            box.switch.set_toolset("proxmox", "write", 30, "alice")
            box.switch.set_device("docker-01", "root", 30, "alice")
            box.switch.set_toolset("proxmox", "off", None, "alice")
    finally:
        done.set()
        thread.join(30)
    assert errors == [] and not thread.is_alive()
    assert box.modes()["proxmox"] == "off" and list(box.switch.root_devices()) == ["docker-01"]


def test_all_to_read_ends_every_grant_but_keeps_what_is_off(box):
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    box.switch.set_toolset("k3s", "off", None, "alice")
    box.switch.set_device("docker-01", "root", 30, "alice")
    box.switch.set_device("pve-01", "off", None, "alice")
    box.switch.all_read("alice")
    now = box.modes()
    assert [now[n] for n in ("proxmox", "k3s", "docker-01", "pve-01")] == ["read", "off", "read", "off"]
    assert not box.may("proxmox_start_vm") and not box.may("ssh_exec_root")
