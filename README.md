# RAM_toolKit

**Which Linux service is using all that memory?**

A process list can show a dozen workers with the same name. I wanted to see how much memory the service behind them was using without adding up individual rows by hand.

## What I built

The terminal dashboard asks systemd which processes belong to each service, reads their memory figures from `/proc`, and groups the results by service. You can compare the main process with the rest of its workers and see whether the service is active or enabled.

| If you want to… | Choose |
| --- | --- |
| See what’s running now | **4 · Active** |
| Review services configured to start automatically | **2 · Enabled** |
| Compare all services, including inactive ones | **1 · All services** |
| Save a system-wide snapshot for later | `bash ram_audit.sh` |

## Reading the numbers

**RAM** sums resident memory across the service’s processes. Shared pages can appear in several processes, so the total can exceed the physical memory they use together. **Peak** adds up individual high-water marks. Those peaks may have happened at different times.

## Run locally

On Linux with systemd, procfs, cgroups and Python 3.10 or later, run these commands from the repository root.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python RAMandSERVICES.py
```

Use the menu to filter services. A process that exits during collection or is inaccessible to your user can leave an incomplete reading.

## Save a snapshot

`bash ram_audit.sh` writes system memory, processes over 50 MB and temporary filesystem usage to `ram_usage_report.txt` in the current directory. Each run replaces the previous report. Reports may contain local usernames and process names.
