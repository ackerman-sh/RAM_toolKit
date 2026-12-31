#!/usr/bin/env python3
import os
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Tuple

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box
from rich.prompt import Prompt

console = Console()
CGROUP_BASE = "/sys/fs/cgroup"


@dataclass
class ProcInfo:
    pid: int
    ppid: int
    name: str
    cmd: str
    rss_kb: int
    hwm_kb: int


@dataclass
class ServiceInfo:
    unit: str
    unit_file_state: str
    runtime_state: str
    active: bool
    main_pid: int
    pid_count: int
    process_count: int
    no_pid: bool
    no_ram: bool
    pids: List[int]
    total_rss_kb: int
    total_hwm_kb: int
    processes: Dict[int, ProcInfo]
    children: Dict[int, List[int]]
    roots: List[int]


def run(cmd: List[str]) -> str:
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return ""


def read_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def human_kb(kb: int) -> str:
    mb = kb / 1024.0
    if mb >= 1024:
        return f"{mb / 1024.0:.2f} GB"
    return f"{mb:.2f} MB"


def mem_style(kb: int) -> str:
    mb = kb / 1024.0
    if mb >= 100:
        return "bold red"
    if mb >= 25:
        return "bold yellow"
    return "green"


def list_unit_files() -> Dict[str, str]:
    text = run(["systemctl", "list-unit-files", "--type=service", "--all", "--no-legend", "--no-pager"])
    units: Dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(".service"):
            units[parts[0]] = parts[1]
    return units


def list_runtime_states() -> Dict[str, str]:
    text = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager"])
    states: Dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) >= 3 and parts[0].endswith(".service"):
            states[parts[0]] = parts[2].strip().lower()
    return states


def get_control_group(unit: str) -> str:
    return run(["systemctl", "show", unit, "--property=ControlGroup", "--value"]).strip()


def get_main_pid(unit: str) -> int:
    val = run(["systemctl", "show", unit, "--property=MainPID", "--value"]).strip()
    try:
        return int(val)
    except Exception:
        return 0


def get_cgroup_pids(unit: str) -> List[int]:
    cg = get_control_group(unit)
    pids: List[int] = []

    if cg:
        cg_path = os.path.join(CGROUP_BASE, cg.lstrip("/"))
        content = read_file(os.path.join(cg_path, "cgroup.procs"))
        for line in content.splitlines():
            line = line.strip()
            if line.isdigit():
                pids.append(int(line))

    if not pids:
        mpid = get_main_pid(unit)
        if mpid > 0:
            pids = [mpid]

    seen = set()
    out = []
    for pid in pids:
        if pid not in seen:
            seen.add(pid)
            out.append(pid)
    return out


def parse_proc_stat(pid: int) -> Tuple[int, str, str]:
    stat = read_file(f"/proc/{pid}/stat")
    if not stat:
        return 0, "", ""

    try:
        left = stat.find("(")
        right = stat.rfind(")")
        name = stat[left + 1:right] if left != -1 and right != -1 else ""
        rest = stat[right + 2:].split()
        ppid = int(rest[1])
    except Exception:
        return 0, "", ""

    cmdline = read_file(f"/proc/{pid}/cmdline").replace("\x00", " ").strip()
    if not cmdline:
        cmdline = name
    return ppid, name, cmdline


def parse_proc_mem(pid: int) -> Tuple[int, int]:
    status = read_file(f"/proc/{pid}/status")
    if not status:
        return 0, 0

    rss_kb = 0
    hwm_kb = 0
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            try:
                rss_kb = int(line.split()[1])
            except Exception:
                pass
        elif line.startswith("VmHWM:"):
            try:
                hwm_kb = int(line.split()[1])
            except Exception:
                pass
    return rss_kb, hwm_kb


def build_process_tree(pids: List[int]) -> Tuple[Dict[int, ProcInfo], Dict[int, List[int]], List[int]]:
    proc_map: Dict[int, ProcInfo] = {}
    pid_set = set(pids)

    for pid in pids:
        if not os.path.exists(f"/proc/{pid}"):
            continue
        ppid, name, cmd = parse_proc_stat(pid)
        rss_kb, hwm_kb = parse_proc_mem(pid)
        proc_map[pid] = ProcInfo(
            pid=pid,
            ppid=ppid,
            name=name or f"pid-{pid}",
            cmd=cmd or name or f"pid-{pid}",
            rss_kb=rss_kb,
            hwm_kb=hwm_kb,
        )

    children: Dict[int, List[int]] = defaultdict(list)
    roots: List[int] = []

    for pid, info in proc_map.items():
        if info.ppid in pid_set and info.ppid in proc_map:
            children[info.ppid].append(pid)
        else:
            roots.append(pid)

    def sort_key(x: int) -> Tuple[int, int]:
        return (-proc_map.get(x, ProcInfo(x, 0, "", "", 0, 0)).rss_kb, x)

    roots.sort(key=sort_key)
    for parent in list(children.keys()):
        children[parent].sort(key=sort_key)

    return proc_map, children, roots


def collect_service_info(unit: str, unit_map: Dict[str, str], runtime_map: Dict[str, str]) -> ServiceInfo:
    main_pid = get_main_pid(unit)
    pids = get_cgroup_pids(unit)
    proc_map, children, roots = build_process_tree(pids)

    total_rss = sum(p.rss_kb for p in proc_map.values())
    total_hwm = sum(p.hwm_kb for p in proc_map.values())
    runtime_state = runtime_map.get(unit, "unknown")
    no_pid = len(pids) == 0
    no_ram = (not no_pid) and total_rss == 0

    return ServiceInfo(
        unit=unit,
        unit_file_state=unit_map.get(unit, "unknown"),
        runtime_state=runtime_state,
        active=(runtime_state == "active"),
        main_pid=main_pid,
        pid_count=len(pids),
        process_count=len(proc_map),
        no_pid=no_pid,
        no_ram=no_ram,
        pids=pids,
        total_rss_kb=total_rss,
        total_hwm_kb=total_hwm,
        processes=proc_map,
        children=children,
        roots=roots,
    )


def filter_units(unit_map: Dict[str, str], runtime_map: Dict[str, str], mode: str) -> List[str]:
    units = sorted(unit_map.keys())

    if mode == "all":
        return units
    if mode == "enabled":
        return [u for u in units if unit_map.get(u) == "enabled"]
    if mode == "disabled":
        return [u for u in units if unit_map.get(u) == "disabled"]
    if mode == "active":
        return [u for u in units if runtime_map.get(u) == "active"]
    if mode == "dead":
        return [u for u in units if runtime_map.get(u) != "active"]
    return units


def runtime_style(state: str) -> str:
    if state == "active":
        return "bold green"
    if state == "failed":
        return "bold red"
    if state in {"activating", "deactivating", "reloading"}:
        return "bold yellow"
    if state == "unknown":
        return "magenta"
    return "dim"


def compact_text(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    return value[: width - 3] + "..."


def service_flags(service: ServiceInfo) -> str:
    flags: List[str] = []
    if service.no_pid:
        flags.append("[bold red]NO PID[/]")
    if service.no_ram:
        flags.append("[bold yellow]NO RAM[/]")
    if not flags:
        flags.append("[bold green]OK[/]")
    return " | ".join(flags)


def build_overview_panel(data: List[ServiceInfo], mode: str) -> Panel:
    total_ram = sum(s.total_rss_kb for s in data)
    total_peak = sum(s.total_hwm_kb for s in data)
    active_count = sum(1 for s in data if s.active)
    no_pid_count = sum(1 for s in data if s.no_pid)
    no_ram_count = sum(1 for s in data if s.no_ram)

    summary = (
        f"[bold cyan]FILTER[/] {mode.upper()}    "
        f"[bold white]SERVICES[/] {len(data)}    "
        f"[bold green]ACTIVE[/] {active_count}    "
        f"[bold red]NO PID[/] {no_pid_count}    "
        f"[bold yellow]NO RAM[/] {no_ram_count}    "
        f"[bold magenta]TOTAL RAM[/] {human_kb(total_ram)}    "
        f"[bold magenta]TOTAL PEAK[/] {human_kb(total_peak)}"
    )
    return Panel(summary, border_style="bright_blue", title="[bold white]SERVICE RAM DASHBOARD[/]")


def build_services_table(data: List[ServiceInfo]) -> Table:
    tbl = Table(
        box=box.ASCII,
        show_header=True,
        header_style="bold white on dark_blue",
        expand=True,
        pad_edge=False,
        row_styles=["none", "dim"],
    )
    tbl.add_column("#", justify="right", no_wrap=True, width=4)
    tbl.add_column("Service", style="bold white", width=34, overflow="fold")
    tbl.add_column("Unit File", style="magenta", no_wrap=True)
    tbl.add_column("Runtime", no_wrap=True)
    tbl.add_column("MainPID", justify="right", no_wrap=True)
    tbl.add_column("PIDs", justify="right", no_wrap=True)
    tbl.add_column("Procs", justify="right", no_wrap=True)
    tbl.add_column("RAM", justify="right", no_wrap=True)
    tbl.add_column("Peak", justify="right", no_wrap=True)
    tbl.add_column("Flags", no_wrap=True)

    for idx, service in enumerate(data, start=1):
        main_pid = str(service.main_pid) if service.main_pid > 0 else "-"
        pid_count = str(service.pid_count) if service.pid_count > 0 else "-"
        current_ram_style = "bold yellow" if service.no_ram else mem_style(service.total_rss_kb)
        peak_ram_style = "bold yellow" if service.total_hwm_kb == 0 else mem_style(service.total_hwm_kb)

        tbl.add_row(
            str(idx),
            compact_text(service.unit, 34),
            service.unit_file_state,
            f"[{runtime_style(service.runtime_state)}]{service.runtime_state}[/]",
            main_pid,
            pid_count,
            str(service.process_count),
            f"[{current_ram_style}]{human_kb(service.total_rss_kb)}[/]",
            f"[{peak_ram_style}]{human_kb(service.total_hwm_kb)}[/]",
            service_flags(service),
        )
    return tbl


def build_group_table(title: str, services: List[ServiceInfo], border_style: str) -> Table:
    tbl = Table(
        title=title,
        box=box.ASCII,
        show_header=True,
        header_style=f"bold {border_style}",
        title_style=f"bold {border_style}",
        expand=True,
        pad_edge=False,
    )
    tbl.add_column("Service", style="bold white")
    tbl.add_column("Runtime", no_wrap=True)
    tbl.add_column("MainPID", justify="right", no_wrap=True)
    tbl.add_column("PIDs", justify="right", no_wrap=True)
    tbl.add_column("RAM", justify="right", no_wrap=True)
    tbl.add_column("Peak", justify="right", no_wrap=True)

    if not services:
        tbl.add_row("[dim]None[/]", "-", "-", "-", "-", "-")
        return tbl

    for service in sorted(services, key=lambda s: s.unit):
        tbl.add_row(
            service.unit,
            f"[{runtime_style(service.runtime_state)}]{service.runtime_state}[/]",
            str(service.main_pid) if service.main_pid > 0 else "-",
            str(service.pid_count) if service.pid_count > 0 else "-",
            human_kb(service.total_rss_kb),
            human_kb(service.total_hwm_kb),
        )
    return tbl


def print_services(mode: str):
    unit_map = list_unit_files()
    runtime_map = list_runtime_states()
    selected = filter_units(unit_map, runtime_map, mode)

    if not selected:
        console.print(f"[yellow]No services found for filter:[/] [bold]{mode}[/]")
        return

    data = [collect_service_info(unit, unit_map, runtime_map) for unit in selected]
    data.sort(key=lambda s: (-s.total_rss_kb, s.unit))

    no_pid = [s for s in data if s.no_pid]
    no_ram = [s for s in data if s.no_ram]

    console.print()
    console.print(build_overview_panel(data, mode))
    console.print(build_services_table(data))
    console.print(build_group_table("GROUP: NO PID FOUND", no_pid, "red"))
    console.print(build_group_table("GROUP: NO RAM USAGE", no_ram, "yellow"))


def menu():
    while True:
        console.print("\n[bold cyan]Service RAM Toolkit[/]")
        console.print("[green]1[/]. all services")
        console.print("[green]2[/]. enabled")
        console.print("[green]3[/]. disabled")
        console.print("[green]4[/]. active")
        console.print("[green]5[/]. dead")
        console.print("[red]0[/]. exit")

        choice = Prompt.ask("[bold yellow]Select[/]", default="1").strip()

        if choice == "1":
            print_services("all")
        elif choice == "2":
            print_services("enabled")
        elif choice == "3":
            print_services("disabled")
        elif choice == "4":
            print_services("active")
        elif choice == "5":
            print_services("dead")
        elif choice == "0":
            console.print("[bold green]Bye.[/]")
            break
        else:
            console.print("[red]Invalid choice.[/]")


if __name__ == "__main__":
    menu()
