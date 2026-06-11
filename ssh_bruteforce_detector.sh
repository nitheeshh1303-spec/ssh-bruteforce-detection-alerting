#!/bin/bash
# =============================================================================
# SSH Brute Force Detection and Alerting System
# Author: Security Tool | Platform: Kali Linux
# Description: Monitors SSH authentication logs, detects brute-force attacks,
#              alerts on suspicious activity, and blocks malicious IPs.
# =============================================================================

# ─── CONFIGURATION ────────────────────────────────────────────────────────────
AUTH_LOG="/var/log/auth.log"                  # SSH authentication log file
ALERT_LOG="./bruteforce_alerts.log"           # Output alert log file
THRESHOLD=5                                   # Failed attempts before alert
MONITOR_PID_FILE="/tmp/ssh_monitor.pid"       # PID file for background monitor

# ─── COLOR CODES ──────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m' # No Color / Reset

# ─── HELPER: Print a section banner ───────────────────────────────────────────
print_banner() {
    echo -e "${CYAN}${BOLD}"
    echo "  ╔══════════════════════════════════════════════════════════╗"
    echo "  ║      SSH BRUTE FORCE DETECTION & ALERTING SYSTEM        ║"
    echo "  ║                  Kali Linux 2025/2026                   ║"
    echo "  ╚══════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# ─── HELPER: Timestamped log entry ────────────────────────────────────────────
log_alert() {
    local ip="$1"
    local count="$2"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[ALERT] [$timestamp] Brute-force detected from IP: $ip | Attempts: $count" >> "$ALERT_LOG"
}

# ─── HELPER: Check if running as root (needed for iptables/ufw) ───────────────
check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${YELLOW}[WARNING] Not running as root. IP blocking features require sudo.${NC}"
    fi
}

# ─── HELPER: Check if auth.log is accessible ──────────────────────────────────
check_log_file() {
    if [[ ! -f "$AUTH_LOG" ]]; then
        echo -e "${RED}[ERROR] Log file not found: $AUTH_LOG${NC}"
        echo -e "${YELLOW}[INFO]  On some systems, use: /var/log/syslog or /var/log/secure${NC}"
        return 1
    fi
    if [[ ! -r "$AUTH_LOG" ]]; then
        echo -e "${RED}[ERROR] Cannot read $AUTH_LOG — try running as root (sudo).${NC}"
        return 1
    fi
    return 0
}

# ─── FEATURE 1: Analyze Log File for Brute-Force Attacks ──────────────────────
analyze_log() {
    echo -e "\n${CYAN}${BOLD}[*] Analyzing $AUTH_LOG for SSH brute-force attempts...${NC}"

    check_log_file || return 1

    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local found=0

    # Parse "Failed password" lines, extract IPs, count per IP
    # Format: grep -> extract IP -> sort | uniq -c -> filter by threshold
    declare -A ip_count

    while IFS= read -r line; do
        # Extract IP address from log line (supports IPv4 and IPv6)
        ip=$(echo "$line" | grep -oP '(\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39}(?=\s)' | head -1)
        [[ -n "$ip" ]] && ip_count["$ip"]=$(( ${ip_count["$ip"]:-0} + 1 ))
    done < <(grep "Failed password" "$AUTH_LOG" 2>/dev/null)

    if [[ ${#ip_count[@]} -eq 0 ]]; then
        echo -e "${GREEN}[OK] No failed SSH login attempts found in log.${NC}"
        return 0
    fi

    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"
    printf "  ${BOLD}%-20s %-12s %-10s${NC}\n" "ATTACKER IP" "ATTEMPTS" "STATUS"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    for ip in "${!ip_count[@]}"; do
        count=${ip_count[$ip]}
        if (( count > THRESHOLD )); then
            printf "  ${RED}%-20s %-12s %-10s${NC}\n" "$ip" "$count" "⚠  ALERT"
            log_alert "$ip" "$count"
            found=1
        elif (( count >= 3 )); then
            printf "  ${YELLOW}%-20s %-12s %-10s${NC}\n" "$ip" "$count" "⚡ WARNING"
        else
            printf "  ${GREEN}%-20s %-12s %-10s${NC}\n" "$ip" "$count" "✔ LOW"
        fi
    done

    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${DIM}Detection timestamp: $timestamp${NC}"

    if (( found )); then
        echo -e "\n${RED}${BOLD}[!] BRUTE-FORCE ATTACKS DETECTED! Alerts written to: $ALERT_LOG${NC}"
    else
        echo -e "\n${GREEN}[OK] No IPs exceeded the threshold of $THRESHOLD failed attempts.${NC}"
    fi
}

# ─── FEATURE 2: Real-Time Monitoring with tail -f ─────────────────────────────
start_monitoring() {
    echo -e "\n${CYAN}${BOLD}[*] Starting real-time SSH monitoring (Ctrl+C to stop)...${NC}"

    check_log_file || return 1

    # Track counts in associative array
    declare -A live_count
    local alerted_ips=()

    echo -e "${GREEN}[LIVE] Watching $AUTH_LOG for failed SSH logins...${NC}\n"

    # Use tail -f to follow log in real time
    tail -n 0 -f "$AUTH_LOG" 2>/dev/null | while IFS= read -r line; do
        # Only process "Failed password" events
        if echo "$line" | grep -q "Failed password"; then
            ip=$(echo "$line" | grep -oP '(\d{1,3}\.){3}\d{1,3}' | head -1)
            [[ -z "$ip" ]] && continue

            live_count["$ip"]=$(( ${live_count["$ip"]:-0} + 1 ))
            count=${live_count["$ip"]}
            timestamp=$(date '+%Y-%m-%d %H:%M:%S')

            if (( count > THRESHOLD )); then
                # Only alert once per IP to avoid spam
                if [[ ! " ${alerted_ips[*]} " =~ " ${ip} " ]]; then
                    echo -e "${RED}${BOLD}[!] ALERT [$timestamp] Brute-force from $ip — $count attempts!${NC}"
                    log_alert "$ip" "$count"
                    alerted_ips+=("$ip")
                fi
            elif (( count >= 3 )); then
                echo -e "${YELLOW}[⚡] WARNING [$timestamp] $count failed attempts from $ip${NC}"
            else
                echo -e "${GREEN}[✔] [$timestamp] Failed login from $ip (count: $count)${NC}"
            fi
        fi
    done
}

# ─── FEATURE 3: View Alert Logs ───────────────────────────────────────────────
view_alert_logs() {
    echo -e "\n${CYAN}${BOLD}[*] Security Alert Log: $ALERT_LOG${NC}"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    if [[ ! -f "$ALERT_LOG" ]]; then
        echo -e "${YELLOW}[INFO] No alert log found. Run 'Start Monitoring' first.${NC}"
        return
    fi

    if [[ ! -s "$ALERT_LOG" ]]; then
        echo -e "${GREEN}[OK] Alert log is empty — no threats detected yet.${NC}"
        return
    fi

    # Print with red highlight on ALERT lines
    while IFS= read -r line; do
        if echo "$line" | grep -q "\[ALERT\]"; then
            echo -e "${RED}$line${NC}"
        else
            echo "$line"
        fi
    done < "$ALERT_LOG"

    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${DIM}Total alert entries: $(wc -l < "$ALERT_LOG")${NC}"
}

# ─── FEATURE 4: View Top Attacking IPs ────────────────────────────────────────
view_top_attackers() {
    echo -e "\n${CYAN}${BOLD}[*] Top Attacking IPs (from $AUTH_LOG)${NC}"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    check_log_file || return 1

    # Extract IPs from failed password lines, count, sort descending, show top 10
    local results
    results=$(grep "Failed password" "$AUTH_LOG" 2>/dev/null \
        | grep -oP '(\d{1,3}\.){3}\d{1,3}' \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -10)

    if [[ -z "$results" ]]; then
        echo -e "${GREEN}[OK] No failed login attempts found.${NC}"
        return
    fi

    printf "  ${BOLD}%-8s %-20s %-10s${NC}\n" "RANK" "IP ADDRESS" "ATTEMPTS"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    local rank=1
    while IFS= read -r line; do
        count=$(echo "$line" | awk '{print $1}')
        ip=$(echo "$line" | awk '{print $2}')
        if (( count > THRESHOLD )); then
            printf "  ${RED}%-8s %-20s %-10s${NC}\n" "#$rank" "$ip" "$count ⚠"
        elif (( count >= 3 )); then
            printf "  ${YELLOW}%-8s %-20s %-10s${NC}\n" "#$rank" "$ip" "$count ⚡"
        else
            printf "  ${GREEN}%-8s %-20s %-10s${NC}\n" "#$rank" "$ip" "$count ✔"
        fi
        (( rank++ ))
    done <<< "$results"

    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"
}

# ─── FEATURE 5: Block IP via iptables or ufw ──────────────────────────────────
block_ip() {
    echo -e "\n${CYAN}${BOLD}[*] Block Malicious IP Address${NC}"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    # Prompt for IP to block
    read -rp "  Enter IP address to block: " target_ip

    # Validate IPv4 format
    if ! echo "$target_ip" | grep -qP '^\d{1,3}(\.\d{1,3}){3}$'; then
        echo -e "${RED}[ERROR] Invalid IP address format: $target_ip${NC}"
        return 1
    fi

    echo -e "\n  Choose blocking method:"
    echo -e "  ${YELLOW}[1]${NC} iptables (direct kernel firewall rules)"
    echo -e "  ${YELLOW}[2]${NC} ufw (Uncomplicated Firewall)"
    echo -e "  ${YELLOW}[3]${NC} Cancel"
    read -rp "  Select [1-3]: " method_choice

    case $method_choice in
        1)
            echo -e "\n${YELLOW}[*] Blocking $target_ip using iptables...${NC}"
            if command -v iptables &>/dev/null; then
                if sudo iptables -A INPUT -s "$target_ip" -j DROP 2>/dev/null; then
                    echo -e "${RED}${BOLD}[BLOCKED] $target_ip has been blocked via iptables.${NC}"
                    echo "[BLOCKED] [$(date '+%Y-%m-%d %H:%M:%S')] IP $target_ip blocked via iptables" >> "$ALERT_LOG"
                else
                    echo -e "${RED}[ERROR] Failed. Try running script as root (sudo).${NC}"
                fi
            else
                echo -e "${RED}[ERROR] iptables not found. Install with: sudo apt install iptables${NC}"
            fi
            ;;
        2)
            echo -e "\n${YELLOW}[*] Blocking $target_ip using ufw...${NC}"
            if command -v ufw &>/dev/null; then
                if sudo ufw deny from "$target_ip" to any 2>/dev/null; then
                    echo -e "${RED}${BOLD}[BLOCKED] $target_ip has been blocked via ufw.${NC}"
                    echo "[BLOCKED] [$(date '+%Y-%m-%d %H:%M:%S')] IP $target_ip blocked via ufw" >> "$ALERT_LOG"
                else
                    echo -e "${RED}[ERROR] Failed. Try running script as root (sudo).${NC}"
                fi
            else
                echo -e "${RED}[ERROR] ufw not found. Install with: sudo apt install ufw${NC}"
            fi
            ;;
        3)
            echo -e "${YELLOW}[*] Block operation cancelled.${NC}"
            ;;
        *)
            echo -e "${RED}[ERROR] Invalid choice.${NC}"
            ;;
    esac
}

# ─── FEATURE 6: Auto-Block All Threshold-Exceeding IPs ────────────────────────
auto_block_attackers() {
    echo -e "\n${CYAN}${BOLD}[*] Auto-Block All Detected Brute-Force IPs${NC}"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    check_log_file || return 1

    local blocked=0

    # Get all IPs exceeding threshold
    while IFS=" " read -r count ip; do
        if (( count > THRESHOLD )); then
            echo -e "${YELLOW}[*] Blocking $ip (attempts: $count)...${NC}"
            if command -v iptables &>/dev/null; then
                sudo iptables -A INPUT -s "$ip" -j DROP 2>/dev/null && {
                    echo -e "${RED}[BLOCKED] $ip blocked via iptables${NC}"
                    echo "[AUTO-BLOCKED] [$(date '+%Y-%m-%d %H:%M:%S')] IP $ip blocked (attempts: $count)" >> "$ALERT_LOG"
                    (( blocked++ ))
                }
            fi
        fi
    done < <(grep "Failed password" "$AUTH_LOG" 2>/dev/null \
        | grep -oP '(\d{1,3}\.){3}\d{1,3}' \
        | sort | uniq -c | sort -rn)

    if (( blocked == 0 )); then
        echo -e "${GREEN}[OK] No IPs exceeded threshold or none could be blocked.${NC}"
    else
        echo -e "\n${RED}${BOLD}[*] Auto-blocked $blocked IP(s). Check $ALERT_LOG for details.${NC}"
    fi
}

# ─── FEATURE 7: Generate Test Log Entries (Safe Demo Mode) ────────────────────
generate_test_data() {
    echo -e "\n${CYAN}${BOLD}[*] Generating Test SSH Failed Login Entries${NC}"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"
    echo -e "${YELLOW}[WARNING] This writes FAKE entries to a local test log (not auth.log).${NC}"

    local test_log="./test_auth.log"
    local fake_ips=("192.168.1.100" "10.0.0.55" "172.16.5.200" "203.0.113.42")

    > "$test_log" # Clear/create test log

    # Generate fake brute-force entries
    for ip in "${fake_ips[@]}"; do
        local attempts=$(( RANDOM % 10 + 3 ))
        for (( i=1; i<=attempts; i++ )); do
            local ts
            ts=$(date '+%b %d %H:%M:%S' -d "$((RANDOM % 60)) seconds ago" 2>/dev/null || date '+%b %d %H:%M:%S')
            echo "$ts kali sshd[$$]: Failed password for root from $ip port $((RANDOM % 60000 + 1024)) ssh2" >> "$test_log"
        done
    done

    echo -e "${GREEN}[OK] Test log created: $test_log ($(wc -l < "$test_log") entries)${NC}"
    echo -e "${YELLOW}[INFO] To analyze it, temporarily set AUTH_LOG=\"$test_log\" in the script.${NC}"

    # Show preview
    echo -e "\n${DIM}Sample entries:${NC}"
    head -5 "$test_log" | sed 's/^/  /'
}

# ─── FEATURE 8: Show System Status ────────────────────────────────────────────
show_status() {
    echo -e "\n${CYAN}${BOLD}[*] System Status${NC}"
    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"

    # Check auth.log
    if [[ -f "$AUTH_LOG" && -r "$AUTH_LOG" ]]; then
        local size
        size=$(du -sh "$AUTH_LOG" 2>/dev/null | cut -f1)
        echo -e "  ${GREEN}[✔]${NC} Auth log: $AUTH_LOG ($size)"
    else
        echo -e "  ${RED}[✗]${NC} Auth log: $AUTH_LOG (not accessible)"
    fi

    # Check alert log
    if [[ -f "$ALERT_LOG" ]]; then
        local alerts
        alerts=$(wc -l < "$ALERT_LOG")
        echo -e "  ${YELLOW}[!]${NC} Alert log: $ALERT_LOG ($alerts entries)"
    else
        echo -e "  ${GREEN}[✔]${NC} Alert log: Not yet created"
    fi

    # Check SSH service
    if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null; then
        echo -e "  ${GREEN}[✔]${NC} SSH service: Running"
    else
        echo -e "  ${YELLOW}[?]${NC} SSH service: Inactive or not found"
    fi

    # Check iptables/ufw
    command -v iptables &>/dev/null && echo -e "  ${GREEN}[✔]${NC} iptables: Available" \
        || echo -e "  ${YELLOW}[?]${NC} iptables: Not found"
    command -v ufw &>/dev/null && echo -e "  ${GREEN}[✔]${NC} ufw: Available" \
        || echo -e "  ${YELLOW}[?]${NC} ufw: Not found"

    # Current blocked IPs (iptables DROP rules)
    if command -v iptables &>/dev/null; then
        local blocked_count
        blocked_count=$(sudo iptables -L INPUT -n 2>/dev/null | grep -c "DROP" || echo "0")
        echo -e "  ${RED}[⛔]${NC} iptables DROP rules: $blocked_count"
    fi

    echo -e "${DIM}───────────────────────────────────────────────────────────────${NC}"
    echo -e "  ${DIM}Threshold: >$THRESHOLD failed attempts = alert${NC}"
    echo -e "  ${DIM}Timestamp: $(date '+%Y-%m-%d %H:%M:%S')${NC}"
}

# ─── MAIN MENU ────────────────────────────────────────────────────────────────
main_menu() {
    while true; do
        clear
        print_banner
        check_root
        echo -e "  ${BOLD}MAIN MENU${NC}"
        echo -e "${DIM}  ───────────────────────────────────────────────────────────${NC}"
        echo -e "  ${CYAN}[1]${NC} 🔍  Start Monitoring (analyze current log)"
        echo -e "  ${CYAN}[2]${NC} 📡  Live Monitor (real-time tail -f)"
        echo -e "  ${CYAN}[3]${NC} 📋  View Alert Logs"
        echo -e "  ${CYAN}[4]${NC} 🏆  View Top Attacking IPs"
        echo -e "  ${CYAN}[5]${NC} 🚫  Block IP Manually"
        echo -e "  ${CYAN}[6]${NC} 🤖  Auto-Block All Detected Attackers"
        echo -e "  ${CYAN}[7]${NC} 🧪  Generate Test Log Data (Safe Demo)"
        echo -e "  ${CYAN}[8]${NC} ⚙️   System Status"
        echo -e "  ${RED}[9]${NC} 🚪  Exit"
        echo -e "${DIM}  ───────────────────────────────────────────────────────────${NC}"
        read -rp "  Select option [1-9]: " choice

        case $choice in
            1) analyze_log ;;
            2) start_monitoring ;;
            3) view_alert_logs ;;
            4) view_top_attackers ;;
            5) block_ip ;;
            6) auto_block_attackers ;;
            7) generate_test_data ;;
            8) show_status ;;
            9)
                echo -e "\n${GREEN}[*] Exiting SSH Brute Force Detector. Stay secure!${NC}\n"
                exit 0
                ;;
            *)
                echo -e "${RED}[ERROR] Invalid option. Please choose 1-9.${NC}"
                ;;
        esac

        echo -e "\n${DIM}Press Enter to return to menu...${NC}"
        read -r
    done
}

# ─── ENTRY POINT ──────────────────────────────────────────────────────────────
# Allow direct command-line flags for scripted usage
case "${1:-}" in
    --analyze)  analyze_log ;;
    --live)     start_monitoring ;;
    --alerts)   view_alert_logs ;;
    --top)      view_top_attackers ;;
    --status)   show_status ;;
    --test)     generate_test_data ;;
    *)          main_menu ;;
esac
