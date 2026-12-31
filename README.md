# RAM_toolKit

Inspect memory consumption by systemd service from a Linux terminal. The interactive view groups processes by control group and shows service state, process counts and summed resident memory. Shared memory can appear in more than one process.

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
