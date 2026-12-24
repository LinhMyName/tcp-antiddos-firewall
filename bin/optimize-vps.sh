#!/bin/sh
# ============================================================
# SCRIPT TOI UU HOA LINUX VPS TU DONG & AN TOAN v4.0
# Chong DDoS TCP-Amp, UDP Flood, IP Fragmentation, SYN Flood
# Tuong thich Ubuntu/Debian/CentOS/Rocky/Alma/KVM/LXC (Khong khoa SSH)
#
# Cach dung:
#   sudo ./optimize-vps.sh                    (Chi toi uu Kernel + NIC + IPSet/Raw)
#   sudo ./optimize-vps.sh --install-service  (Toi uu + Tu cai & chay systemd service)
# ============================================================

set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"
export DEBIAN_FRONTEND=noninteractive

INSTALL_SERVICE=0
for arg in "$@"; do
    case "$arg" in
        --install-service|--start|--auto)
            INSTALL_SERVICE=1
            ;;
        -h|--help)
            echo "Cach dung:"
            echo "  sudo ./optimize-vps.sh                   Toi uu Kernel, NIC, Conntrack & luat chong DDoS"
            echo "  sudo ./optimize-vps.sh --install-service Toi uu + Tu cai va bat dich vu systemd firewall.service"
            exit 0
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "[LOI] Vui long chay script voi quyen root: sudo ./optimize-vps.sh"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FW_BIN="$SCRIPT_DIR/firewall-linux-amd64"
if [ -f "$FW_BIN" ]; then
    chmod +x "$FW_BIN" 2>/dev/null || true
fi

echo "============================================================"
echo "  BAT DAU TOI UU HOA KERNEL & HE THONG LINUX CHO FIREWALL v4.0"
echo "============================================================"

# Phat hien cong SSH hien tai de bao ve tuyet doi, tranh mat ket noi VPS
SSH_PORTS=""
if [ -r /etc/ssh/sshd_config ]; then
    SSH_PORTS=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' /etc/ssh/sshd_config 2>/dev/null | sort -u || true)
fi
if [ -d /etc/ssh/sshd_config.d ]; then
    EXTRA_SSH=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sort -u || true)
    if [ -n "$EXTRA_SSH" ]; then
        SSH_PORTS=$(printf "%s\n%s\n" "$SSH_PORTS" "$EXTRA_SSH" | grep -E '^[0-9]+$' | sort -u || true)
    fi
fi
if [ -n "${SSH_CONNECTION:-}" ]; then
    ACTIVE_SSH_PORT=$(printf "%s" "$SSH_CONNECTION" | awk '{print $4}')
    if [ -n "$ACTIVE_SSH_PORT" ]; then
        SSH_PORTS=$(printf "%s\n%s\n" "$SSH_PORTS" "$ACTIVE_SSH_PORT" | grep -E '^[0-9]+$' | sort -u || true)
    fi
fi
if [ -z "$SSH_PORTS" ]; then
    SSH_PORTS="22"
fi
echo "[SAFE] Bao ve cong SSH khong bi khoa: $(printf "%s" "$SSH_PORTS" | tr '\n' ' ')"

# Phat hien card mang chinh (Ethernet mac dinh ra Internet)
PRIMARY_IFACE=""
if command -v ip >/dev/null 2>&1; then
    PRIMARY_IFACE=$(ip -o -4 route show to default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)
fi
if [ -z "$PRIMARY_IFACE" ] && [ -r /proc/net/route ]; then
    PRIMARY_IFACE=$(awk '$2=="00000000" {print $1; exit}' /proc/net/route 2>/dev/null || true)
fi
IS_ETH_NIC=0
if [ -n "$PRIMARY_IFACE" ] && [ -r "/sys/class/net/$PRIMARY_IFACE/type" ]; then
    NIC_TYPE=$(cat "/sys/class/net/$PRIMARY_IFACE/type" 2>/dev/null || echo 0)
    if [ "$NIC_TYPE" = "1" ]; then
        IS_ETH_NIC=1
    fi
fi
if [ -n "$PRIMARY_IFACE" ]; then
    echo "[INFO] Card mang chinh phat hien: $PRIMARY_IFACE (Ethernet=$IS_ETH_NIC)"
else
    echo "[WARN] Khong phat hien duoc card mang mac dinh (se bo qua tinh chinh NIC/XDP)."
fi

# 1. Cai dat goi cong cu can thiet (khong tuong tac, an toan tren moi distro)
echo "[1/6] Kiem tra cong cu he thong (ipset, nftables, iptables, ethtool)..."
NEED_PKGS=""
for bin_pkg in "ipset:ipset" "nft:nftables" "iptables:iptables" "ethtool:ethtool"; do
    b="${bin_pkg%%:*}"
    p="${bin_pkg##*:}"
    if ! command -v "$b" >/dev/null 2>&1; then
        NEED_PKGS="$NEED_PKGS $p"
    fi
done

if [ -n "$NEED_PKGS" ]; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq >/dev/null 2>&1 || true
        # shellcheck disable=SC2086
        apt-get install -y -qq -o Dpkg::Options::="--force-confold" $NEED_PKGS >/dev/null 2>&1 || true
    elif command -v dnf >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        dnf install -y -q $NEED_PKGS >/dev/null 2>&1 || true
    elif command -v yum >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        yum install -y -q $NEED_PKGS >/dev/null 2>&1 || true
    elif command -v apk >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        apk add --no-cache $NEED_PKGS >/dev/null 2>&1 || true
    fi
fi
echo "      -> Cong cu Kernel: Da san sang."

# 2. Cau hinh Sysctl An Toan (Chi ghi tham so kernel thuc su ho tro -> khong bao gio loi khi reboot)
echo "[2/6] Cau hinh Kernel Linux chong TCP-Amp, UDP Flood & Fragmentation (sysctl)..."
modprobe tcp_bbr >/dev/null 2>&1 || true
modprobe nf_conntrack >/dev/null 2>&1 || true

# Can bang hashsize cho nf_conntrack qua sysfs + modprobe.d (KHONG ghi nf_conntrack_buckets vao sysctl vi read-only tren kernel 5.15+/6.x)
if [ -w /sys/module/nf_conntrack/parameters/hashsize ]; then
    echo 262144 > /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || true
fi
if [ -d /etc/modprobe.d ]; then
    echo "options nf_conntrack hashsize=262144" > /etc/modprobe.d/99-antiddos-conntrack.conf 2>/dev/null || true
fi

SYSCTL_FILE="/etc/sysctl.d/99-antiddos-game.conf"
mkdir -p /etc/sysctl.d 2>/dev/null || true
: > "$SYSCTL_FILE" 2>/dev/null || true
printf "# Anti-DDoS Firewall v4.0 Kernel Tuning (Auto-filtered for current kernel)\n" >> "$SYSCTL_FILE"

add_sysctl() {
    key="$1"
    val="$2"
    proc_path="/proc/sys/$(printf "%s" "$key" | tr '.' '/')"
    if [ -w "$proc_path" ]; then
        printf "%s = %s\n" "$key" "$val" >> "$SYSCTL_FILE"
    fi
}

# SYN Cookie & Backlog
add_sysctl "net.ipv4.tcp_syncookies" "1"
add_sysctl "net.ipv4.tcp_timestamps" "1"
add_sysctl "net.ipv4.tcp_abort_on_overflow" "0"
add_sysctl "net.ipv4.tcp_max_syn_backlog" "65536"
add_sysctl "net.core.somaxconn" "65535"
add_sysctl "net.core.netdev_max_backlog" "262144"
add_sysctl "net.core.netdev_budget" "600"
add_sysctl "net.core.netdev_budget_usecs" "8000"

# Chong TCP-Amp Reflector & don socket ma nhanh
add_sysctl "net.ipv4.tcp_synack_retries" "1"
add_sysctl "net.ipv4.tcp_syn_retries" "2"
add_sysctl "net.ipv4.tcp_rfc1337" "1"
add_sysctl "net.ipv4.tcp_invalid_ratelimit" "500"
add_sysctl "net.ipv4.tcp_challenge_ack_limit" "100"
add_sysctl "net.ipv4.tcp_fin_timeout" "10"
add_sysctl "net.ipv4.tcp_tw_reuse" "1"
add_sysctl "net.ipv4.tcp_max_orphans" "65536"
add_sysctl "net.ipv4.tcp_max_tw_buckets" "2000000"

# Loose RPF (2) - An toan tuyet doi cho VPS nhieu IP / GRE / WireGuard / BGP Anycast
add_sysctl "net.ipv4.conf.all.rp_filter" "2"
add_sysctl "net.ipv4.conf.default.rp_filter" "2"

# Chong Smurf & ICMP Flood
add_sysctl "net.ipv4.icmp_echo_ignore_broadcasts" "1"
add_sysctl "net.ipv4.icmp_ignore_bogus_error_responses" "1"
add_sysctl "net.ipv4.icmp_ratelimit" "100"

# Chong IPv4/IPv6 Fragmentation Exhaustion
add_sysctl "net.ipv4.ipfrag_high_thresh" "4194304"
add_sysctl "net.ipv4.ipfrag_low_thresh" "3145728"
add_sysctl "net.ipv4.ipfrag_time" "10"
add_sysctl "net.ipv6.ip6frag_high_thresh" "4194304"
add_sysctl "net.ipv6.ip6frag_time" "10"

# Ephemeral port & TCP/UDP Buffers (ho tro SO_REUSEPORT + recvmmsg)
add_sysctl "net.ipv4.ip_local_port_range" "32768 60999"
add_sysctl "net.core.rmem_default" "262144"
add_sysctl "net.core.wmem_default" "262144"
add_sysctl "net.core.rmem_max" "33554432"
add_sysctl "net.core.wmem_max" "33554432"
add_sysctl "net.ipv4.tcp_rmem" "4096 87380 33554432"
add_sysctl "net.ipv4.tcp_wmem" "4096 65536 33554432"
add_sysctl "net.ipv4.udp_rmem_min" "16384"
add_sysctl "net.ipv4.udp_wmem_min" "16384"
add_sysctl "net.ipv4.tcp_fastopen" "3"

# Chi bat BBR neu kernel ho tro
if [ -r /proc/sys/net/ipv4/tcp_available_congestion_control ] && \
   grep -qw "bbr" /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    add_sysctl "net.core.default_qdisc" "fq"
    add_sysctl "net.ipv4.tcp_congestion_control" "bbr"
fi

# Conntrack timeouts chong tran bang khi bi flood TCP/UDP
add_sysctl "net.netfilter.nf_conntrack_max" "1048576"
add_sysctl "net.netfilter.nf_conntrack_tcp_be_liberal" "0"
add_sysctl "net.netfilter.nf_conntrack_tcp_timeout_syn_recv" "10"
add_sysctl "net.netfilter.nf_conntrack_tcp_timeout_syn_sent" "15"
add_sysctl "net.netfilter.nf_conntrack_tcp_timeout_time_wait" "30"
add_sysctl "net.netfilter.nf_conntrack_udp_timeout" "15"
add_sysctl "net.netfilter.nf_conntrack_udp_timeout_stream" "45"

if command -v sysctl >/dev/null 2>&1; then
    sysctl -e -p "$SYSCTL_FILE" >/dev/null 2>&1 || true
fi
echo "      -> Cau hinh Kernel TCP/UDP/Frag/Conntrack: Hoan tat."

# 3. Toi uu NIC Ring Buffer & RPS/RFS da nhan CPU
echo "[3/6] Toi uu hoa NIC Ring Buffer & phan tai goi tin da nhan (RPS/RFS)..."
if [ -n "$PRIMARY_IFACE" ]; then
    if command -v ethtool >/dev/null 2>&1; then
        ethtool -G "$PRIMARY_IFACE" rx 4096 tx 4096 >/dev/null 2>&1 || true
    fi
    CPU_COUNT=$(nproc 2>/dev/null || echo 1)
    case "$CPU_COUNT" in
        ''|*[!0-9]*) CPU_COUNT=1 ;;
    esac
    if [ "$CPU_COUNT" -gt 1 ]; then
        MASK_BITS=$CPU_COUNT
        if [ "$MASK_BITS" -gt 31 ]; then
            RPS_MASK="ffffffff"
        else
            RPS_MASK=$(printf '%x' $(( (1 << MASK_BITS) - 1 )))
        fi
        for q in /sys/class/net/"$PRIMARY_IFACE"/queues/rx-*/rps_cpus; do
            [ -w "$q" ] && echo "$RPS_MASK" > "$q" 2>/dev/null || true
        done
        for q in /sys/class/net/"$PRIMARY_IFACE"/queues/rx-*/rps_flow_cnt; do
            [ -w "$q" ] && echo 4096 > "$q" 2>/dev/null || true
        done
        [ -w /proc/sys/net/core/rps_sock_flow_entries ] && echo 32768 > /proc/sys/net/core/rps_sock_flow_entries 2>/dev/null || true
    fi
    echo "      -> Da toi uu card mang $PRIMARY_IFACE ($CPU_COUNT core)."
else
    echo "      -> Bo qua toi uu NIC (khong co card mang mac dinh)."
fi

# 4. Tang gioi han File Descriptors cho ca shell lan systemd
echo "[4/6] Tang gioi han File Descriptors (> 1,000,000 ket noi)..."
if [ -f /etc/security/limits.conf ] && ! grep -q "1048576" /etc/security/limits.conf 2>/dev/null; then
cat << 'EOF' >> /etc/security/limits.conf
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF
fi
if [ -d /etc/systemd ]; then
    mkdir -p /etc/systemd/system.conf.d 2>/dev/null || true
    cat << 'EOF' > /etc/systemd/system.conf.d/99-antiddos-nofile.conf
[Manager]
DefaultLimitNOFILE=1048576
EOF
fi
ulimit -n 1048576 2>/dev/null || true
echo "      -> Gioi han Socket: Da cau hinh."

# 5. Khoi tao bo bam IPSet & Luat bao ve SSH tuyet doi
echo "[5/6] Khoi tao bo bam IPSet & Luat bao ve SSH..."
if command -v iptables >/dev/null 2>&1; then
    iptables -t mangle -C PREROUTING -i lo -j ACCEPT -m comment --comment AntiDDoS_SafeSSH >/dev/null 2>&1 || \
        iptables -t mangle -I PREROUTING 1 -i lo -j ACCEPT -m comment --comment AntiDDoS_SafeSSH >/dev/null 2>&1 || true
    for sp in $SSH_PORTS; do
        iptables -t mangle -C PREROUTING -p tcp --dport "$sp" -j ACCEPT -m comment --comment AntiDDoS_SafeSSH >/dev/null 2>&1 || \
            iptables -t mangle -I PREROUTING 1 -p tcp --dport "$sp" -j ACCEPT -m comment --comment AntiDDoS_SafeSSH >/dev/null 2>&1 || true
    done

    if command -v ipset >/dev/null 2>&1; then
        ipset create antiddos_blacklist hash:ip hashsize 65536 maxelem 1000000 -exist >/dev/null 2>&1 || true
        ipset create antiddos_subnets hash:net hashsize 4096 maxelem 1000000 -exist >/dev/null 2>&1 || true
        iptables -t mangle -C PREROUTING -m set --match-set antiddos_blacklist src -j DROP >/dev/null 2>&1 || \
            iptables -t mangle -A PREROUTING -m set --match-set antiddos_blacklist src -j DROP >/dev/null 2>&1 || true
        iptables -t mangle -C PREROUTING -m set --match-set antiddos_subnets src -j DROP >/dev/null 2>&1 || \
            iptables -t mangle -A PREROUTING -m set --match-set antiddos_subnets src -j DROP >/dev/null 2>&1 || true
    fi
fi
echo "      -> IPSet & SSH Safe Guard: San sang."

# 6. Luat nen tang chong TCP-Amp / UDP Fragmentation / UDP Amplification truoc conntrack
echo "[6/6] Thiet lap lop loc raw/mangle chong TCP-Amp, UDP Amplification & IP Fragment..."
if command -v iptables >/dev/null 2>&1; then
    add_raw_drop() {
        iptables -t raw -C PREROUTING ! -i lo "$@" -j DROP >/dev/null 2>&1 || \
            iptables -t raw -I PREROUTING 1 ! -i lo "$@" -j DROP >/dev/null 2>&1 || true
    }
    add_raw_drop -p tcp --tcp-flags ALL NONE
    add_raw_drop -p tcp --tcp-flags SYN,FIN SYN,FIN
    add_raw_drop -p tcp --tcp-flags SYN,RST SYN,RST
    add_raw_drop -p tcp --tcp-flags FIN,RST FIN,RST
    add_raw_drop -p tcp --tcp-flags FIN,URG,PSH FIN,URG,PSH
    add_raw_drop -p tcp --tcp-flags ALL ALL
    add_raw_drop -f
    add_raw_drop -p udp -m multiport --sports 17,19,69,111,161,389,1900,3283,3702,5353,10001,11211
    iptables -t mangle -C PREROUTING ! -i lo -p tcp -m conntrack --ctstate INVALID -j DROP >/dev/null 2>&1 || \
        iptables -t mangle -A PREROUTING ! -i lo -p tcp -m conntrack --ctstate INVALID -j DROP >/dev/null 2>&1 || true
fi
echo "      -> Anti-TCPAmp + Anti-UDP Raw/Mangle Shield: Da kich hoat."

# Tuy chon cai dat & khoi chay systemd service tu dong (--install-service)
if [ "$INSTALL_SERVICE" -eq 1 ]; then
    echo "------------------------------------------------------------"
    echo "[AUTO-SERVICE] Dang cai dat dich vu systemd: firewall.service..."
    if [ ! -x "$FW_BIN" ]; then
        echo "[LOI] Khong tim thay file thuc thi $FW_BIN"
        exit 1
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        echo "[LOI] He thong nay khong co systemd (systemctl)."
        exit 1
    fi
    XDP_ARGS=""
    if [ "$IS_ETH_NIC" -eq 1 ]; then
        XDP_ARGS="-xdp-interface auto"
    fi
    cat << EOF > /etc/systemd/system/firewall.service
[Unit]
Description=Anti-DDoS High-Performance TCP/UDP Firewall v4.0
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$SCRIPT_DIR
ExecStart=$FW_BIN -config $SCRIPT_DIR/config.txt $XDP_ARGS
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable firewall.service >/dev/null 2>&1 || true
    systemctl restart firewall.service
    echo "[OK] Dich vu firewall.service da duoc kich hoat va dang chay!"
    echo "     Xem log realtime: sudo journalctl -u firewall -f"
    echo "     Trang quan tri mac dinh chi mo tren chinh VPS. Tu may ban chay:"
    echo "       ssh -L 8080:127.0.0.1:8080 root@<IP_VPS>   roi mo http://127.0.0.1:8080"
fi

echo "============================================================"
echo "  [THANH CONG] VPS DA DUOC TOI UU AN TOAN & SAN SANG v4.0!"
echo "  - Cong SSH duoc bao ve tuyet doi (khong lo khoa VPS)."
echo "  - Sysctl tu loc theo kernel hien tai (0 loi khi reboot)."
echo "  - Conntrack Hash 262144 + UDP Buffers + NIC RPS/RFS."
echo "  - Bat khien IP Fragment + UDP Amplification + TCP-Amp."
if [ "$INSTALL_SERVICE" -eq 0 ]; then
    echo ""
    echo "  Khoi dong nhanh (tu dong nhan card mang XDP):"
    echo "    sudo ./firewall-linux-amd64 -xdp-interface auto"
    echo ""
    echo "  Hoac cai chay ngam 24/7 tu dong bang 1 lenh:"
    echo "    sudo ./optimize-vps.sh --install-service"
fi
echo "============================================================"
