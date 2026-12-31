#!/bin/bash

# Define output file
OUTPUT="ram_usage_report.txt"

{
    echo "===================================================="
    echo " PARROT OS RAM AUDIT - $(date)"
    echo "===================================================="
    
    echo -e "\n[1] SYSTEM-WIDE MEMORY STATS"
    echo "----------------------------------------------------"
    # Pulls the heavy hitters from /proc/meminfo
    grep -E "^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree|Dirty|Writeback):" /proc/meminfo
    
    echo -e "\n[2] TOP PROCESSES (> 50MB PHYSICAL RAM)"
    echo "----------------------------------------------------"
    printf "%-10s %-12s %-10s %-20s\n" "PID" "USER" "RAM(MB)" "COMMAND"
    echo "---------- ------------ ---------- -------------------"

    # ps -eo: pid, user, rss (physical RAM in KB), comm (command)
    # awk: $3 is RSS. 51200 KB = 50 MB.
    ps -eo pid,user,rss,comm --sort=-rss | awk 'NR>1 && $3 > 51200 {printf "%-10s %-12s %-10.2f %-20s\n", $1, $2, $3/1024, $4}'

    echo -e "\n[3] SHARED MEMORY (Tmpfs)"
    echo "----------------------------------------------------"
    df -h | grep tmpfs

} > "$OUTPUT"

echo "Report generated: $OUTPUT"
