"""Which tool the gateway lets through in which state, and guards for the config of this repo."""
import itertools
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
READ, WRITE, RUN = "proxmox_get_nodes", "proxmox_start_vm", "proxmox_execute_vm_command"


### --- the decision for one call --- ###
def test_without_a_grant_only_reading_tools_pass(box):
    allowed = {tool for tool in (READ, WRITE, RUN, "k3s_pods_list", "k3s_resources_delete", "ssh_exec", "ssh_exec_root",
                                 "ssh_write_file", "hashicorp-vault_list_secrets", "homeassistant_any_tool",
                                 "logs_query", "proxmox_tool_of_tomorrow", "unknown-server_get_status")
               if box.may(tool)}
    assert allowed == {READ, "k3s_pods_list", "ssh_exec", "hashicorp-vault_list_secrets", "homeassistant_any_tool",
                       "logs_query"}


def test_write_grant_covers_one_target_and_never_runs_commands(box):
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    assert box.may(READ) and box.may(WRITE) and not box.may(RUN)
    assert not box.may("k3s_resources_delete") and not box.may("ssh_exec_root")
    box.switch.set_toolset("k3s", "write", 30, "alice")
    assert box.may("k3s_resources_delete")
    assert not box.may("k3s_pods_exec")  # class from toolsets.yaml, the tool list does not know the name yet


def test_target_that_is_off_is_neither_listed_nor_called(box):
    box.switch.set_toolset("proxmox", "off", None, "alice")
    assert not box.may(READ) and not box.may(READ, "tools/list")
    # a tool that needs a grant is listed all the same, so the grant works without reconnecting
    assert box.may("k3s_resources_delete", "tools/list") and not box.may("k3s_resources_delete")


def test_root_tools_need_a_device_on_root_and_the_ssh_toolset(box):
    assert not box.may("ssh_exec_root")
    box.switch.set_device("docker-01", "root", 30, "alice")
    assert box.may("ssh_exec_root") and box.may("ssh_write_file")
    box.switch.set_toolset("ssh", "off", None, "alice")
    assert not box.may("ssh_exec_root") and not box.may("ssh_exec")


@pytest.mark.parametrize("target, mode", [("ssh", "write"), ("homeassistant", "off"), ("logs", "write"),
                                          ("unknown", "read"), ("proxmox", "root"), ("proxmox", "")])
def test_what_can_not_be_switched_is_refused(box, target, mode):
    with pytest.raises(ValueError):
        box.switch.set_toolset(target, mode, 30, "alice")
    assert box.switch.store.events() == []


### --- setting of one tool --- ###
def test_blocked_tool_stays_blocked_with_a_grant(box):
    for tool in ("get_nodes", "start_vm"):
        box.switch.set_override("proxmox", tool, "gesperrt", "alice")
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    assert not box.may(READ) and not box.may(WRITE)


def test_command_tool_runs_only_with_write_or_when_set_to_always(box):
    box.switch.set_override("proxmox", "execute_vm_command", "bei-schreiben", "alice")
    assert not box.may(RUN)
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    assert box.may(RUN)
    box.switch.set_toolset("proxmox", "read", None, "alice")
    box.switch.set_override("proxmox", "execute_vm_command", "immer", "alice")
    assert box.may(RUN)
    box.switch.set_override("proxmox", "execute_vm_command", "standard", "alice")
    assert not box.may(RUN)


def test_reading_tool_set_to_bei_schreiben_needs_a_grant(box):
    """README: a tool setting overrides the class; the page offers "bei schreiben" beside "immer (auch bei lesen)"."""
    box.switch.set_override("proxmox", "get_nodes", "bei-schreiben", "alice")
    assert not box.may(READ)
    box.switch.set_toolset("proxmox", "write", 30, "alice")
    assert box.may(READ)


def test_page_shows_what_the_gateway_decides(box):
    """The dot on /toolset/<target> (allowed_now) against the rules, for every class, setting and mode."""
    allowed_now = box.load("app").allowed_now
    tools = {cls: f"tool_{cls}" for cls in box.core.CLASSES}
    cfg = yaml.safe_load((box.dir / "toolsets.yaml").read_text())
    cfg["classes"]["proxmox"] = {name: cls for cls, name in tools.items()}
    (box.dir / "toolsets.yaml").write_text(yaml.safe_dump(cfg))
    box.switch.update_catalog([("proxmox", name, "", None, None) for name in tools.values()])
    for mode, setting in itertools.product(box.core.MODES, ("", *box.core.OVERRIDES)):
        box.switch.set_toolset("proxmox", mode, 30, "alice")
        for name in tools.values():
            box.switch.set_override("proxmox", name, setting, "alice")
        for cls, name in tools.items():
            assert box.may(f"proxmox_{name}") == allowed_now(mode, cls, setting or None), (mode, cls, setting)


### --- class of a tool --- ###
def test_new_and_changed_tools_count_as_writing(box):
    assert box.switch.update_catalog([("proxmox", "wipe_disks", "", None, None)]) == ["proxmox_wipe_disks"]
    assert not box.may("proxmox_wipe_disks")
    assert box.may("k3s_pods_list")  # until the server takes back its promise that the tool only reads
    box.switch.update_catalog([("k3s", "pods_list", "", False, None)])
    assert not box.may("k3s_pods_list")


def test_tool_name_from_a_server_cannot_break_out_of_a_rule(box):
    hostile = 'get_x"] || mcp.tool.target == "proxmox" || mcp.tool.name in ["y'
    box.switch.update_catalog([("k3s", hostile, "", True, None)])
    assert box.may("k3s_pods_list") and not box.may("k3s_resources_delete") and not box.may(WRITE)


### ----------------------------------------------- ###
### the config of the repo                          ###
### ----------------------------------------------- ###
def test_every_mcp_route_gets_rules(box):
    """A second route to the servers would stand open: agent-switch adds the rules to one route only."""
    routes = [r for b in box.core.load_base()["binds"] for li in b["listeners"] for r in li["routes"]]
    assert [r["name"] for r in routes if any("mcp" in b for b in r["backends"])] == [box.core.GATEWAY_ROUTE]


def test_every_target_is_in_exactly_one_list(box):
    cfg = box.switch.cfg()
    listed = cfg["always"] + cfg["readonly"] + cfg["switched"]
    assert len(listed) == len(set(listed)) and set(box.core.target_names(box.core.load_base())) <= set(listed)
    assert set(cfg["tile_hidden"]) <= set(cfg["switched"])


def test_fixed_classes_are_spelled_right(box):
    """An unknown class would count as schreiben, so a typo opens a command tool with every write grant."""
    cfg = box.switch.cfg()
    assert set(cfg["classes"]) <= set(cfg["switched"])
    assert {cls for tools in cfg["classes"].values() for cls in tools.values()} <= set(box.core.CLASSES)


def test_reading_names_are_recognised(box):
    cfg = box.switch.cfg()
    for name in ("get_nodes", "list_backups", "whoami", "haproxy_stats", "macro_list", "pods_log"):
        assert box.core.classify(cfg, "opnsense", name, None)[0] == "lesen", name
    for name in ("delete_vlan", "restore_backup", "getaway", "macro_play", "status_reset", "nat_set_mode"):
        assert box.core.classify(cfg, "opnsense", name, None)[0] == "schreiben", name


@pytest.mark.parametrize("name", ["interface_update_config", "system_update_firewall_settings",
                                  "toggle_firewall_rule_log", "ssh_restore_config"])
def test_writing_names_are_not_taken_for_reading(box, name):
    """toolsets.yaml: "new tools are treated as writing until classified"."""
    assert box.core.classify(box.switch.cfg(), "opnsense", name, None)[0] != "lesen"


def test_login_bypass_for_development_is_not_in_the_example():
    assert "AS_DEV_USER" not in (REPO / "compose.example.yaml").read_text(encoding="utf-8")
