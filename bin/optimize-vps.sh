#!/bin/bash
# ============================================================
# SCRIPT TỐI ƯU HÓA LINUX VPS AN TOÀN — CHỐNG DDOS TCP-AMP
# (SYN-ACK REFLECTION), SYN FLOOD & GIẢM PING (KHÔNG KHÓA SSH)
# ============================================================

set -u

if [ "$EUID" -ne 0 ]; then
  echo "[LỖI] Vui lòng chạy script này với quyền root: sudo ./optimize-vps.sh"
  exit 1
fi

echo "============================================================"
echo "  BẮT ĐẦU TỐI ƯU HÓA KERNEL & HỆ THỐNG LINUX CHO FIREWALL"
echo "============================================================"

# Phát hiện cổng SSH hiện tại để bảo vệ tuyệt đối, tránh mất kết nối VPS
SSH_PORTS=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/ {print $2}' /etc/ssh/sshd_config 2>/dev/null | sort -u)
if [ -n "${SSH_CONNECTION:-}" ]; then
    ACTIVE_SSH_PORT=$(echo "$SSH_CONNECTION" | awk '{print $4}')
    SSH_PORTS=$(printf "%s\n%s\n" "$SSH_PORTS" "$ACTIVE_SSH_PORT" | grep -E '^[0-9]+$' | sort -u)
fi
if [ -z "$SSH_PORTS" ]; then
    SSH_PORTS="22"
fi
echo "[SAFE] Bảo vệ cổng SSH không bị khóa: $(echo "$SSH_PORTS" | tr '\n' ' ')"

# 1. Cài đặt IPSet (Hỗ trợ tra cứu và drop IP O(1) siêu tốc)
echo "[1/5] Kiểm tra và cài đặt ipset..."
if ! command -v ipset &> /dev/null; then
    if command -v apt-get &> /dev/null; then
        apt-get update -y && apt-get install -y ipset || true
    elif command -v yum &> /dev/null; then
        yum install -y ipset || true
    elif command -v dnf &> /dev/null; then
        dnf install -y ipset || true
    fi
fi
echo "      -> IPSet: Đã kiểm tra."

# 2. Tối ưu hóa Sysctl An Toàn (Chống TCP-Amp, SYN Flood, không gây rớt multi-IP/tunnel)
echo "[2/5] Cấu hình Kernel Linux chống TCP-Amp & SYN Flood (sysctl)..."
modprobe tcp_bbr 2>/dev/null || true

cat << 'EOF' > /etc/sysctl.d/99-antiddos-game.conf
# Kích hoạt SYN Cookie & TCP Timestamps chống tràn hàng đợi SYN Flood
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_abort_on_overflow = 0

# Tăng dung lượng hàng đợi SYN Backlog & NIC SoftIRQ để gánh PPS cao
net.ipv4.tcp_max_syn_backlog = 65536
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 131072
net.core.netdev_budget = 600
net.core.netdev_budget_usecs = 8000

# Chống bị lợi dụng làm Reflector (tcpamp) & giải phóng backlog ma nhanh
net.ipv4.tcp_synack_retries = 1
net.ipv4.tcp_syn_retries = 2

# Chống RST/Challenge-ACK Reflection & TIME-WAIT Assassination
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_invalid_ratelimit = 500
net.ipv4.tcp_challenge_ack_limit = 100

# Giải phóng nhanh socket FIN_WAIT / Orphan / TIME_WAIT khi bị flood kết nối
net.ipv4.tcp_fin_timeout = 10
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_max_orphans = 65536
net.ipv4.tcp_max_tw_buckets = 2000000

# Loose Reverse Path Filtering (2) - AN TOÀN cho VPS nhiều IP, Failover IP, GRE/WireGuard, BGP Anycast
# (Tránh dùng giá trị 1 vì có thể gây mất mạng trên VPS multi-homed/asymmetric routing!)
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

# Chống Smurf Attack (bỏ qua broadcast echo)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Dải port ephemeral chuẩn (32768-60999), không đè lên cổng dịch vụ phổ biến (1-32767)
net.ipv4.ip_local_port_range = 32768 60999

# Tối ưu bộ đệm TCP (Buffer size) & hỗ trợ TCP Fast Open (client + server)
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_fastopen = 3
EOF

# Chỉ bật BBR nếu kernel thực sự hỗ trợ (tránh lỗi trên OpenVZ/LXC/kernel cũ)
if grep -qw "bbr" /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
cat << 'EOF' >> /etc/sysctl.d/99-antiddos-game.conf

# Thuật toán kiểm soát nghẽn TCP BBR tối ưu ping & thông lượng
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
fi

# Tối ưu nf_conntrack nếu module đã nạp (bắt buộc để lọc INVALID SYN-ACK không bị đầy bảng)
if [ -d /proc/sys/net/netfilter ]; then
cat << 'EOF' >> /etc/sysctl.d/99-antiddos-game.conf

# Mở rộng bảng conntrack & bật kiểm tra trạng thái TCP nghiêm ngặt (đánh dấu SYN-ACK rác là INVALID)
net.netfilter.nf_conntrack_max = 1048576
net.netfilter.nf_conntrack_tcp_be_liberal = 0
net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 10
net.netfilter.nf_conntrack_tcp_timeout_syn_sent = 15
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
EOF
fi

sysctl -p /etc/sysctl.d/99-antiddos-game.conf > /dev/null 2>&1 || true
echo "      -> Cấu hình Kernel chống TCP-Amp & SYN flood: Hoàn tất."

# 3. Tăng giới hạn số lượng file/socket mở đồng thời (File Descriptors)
echo "[3/5] Tăng giới hạn File Descriptors (cho phép gánh > 1,000,000 kết nối)..."
if ! grep -q "1048576" /etc/security/limits.conf 2>/dev/null; then
cat << 'EOF' >> /etc/security/limits.conf
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF
fi
ulimit -n 1048576 2>/dev/null || true
echo "      -> Giới hạn Socket: Đã cấu hình."

# 4. Tạo sẵn IPSet Chain (luôn chèn ACCEPT cho loopback & SSH đứng ĐẦU để không bao giờ khóa VPS)
echo "[4/5] Khởi tạo bộ băm IPSet & Luật bảo vệ SSH..."
if command -v iptables &> /dev/null; then
    iptables -t mangle -C PREROUTING -i lo -j ACCEPT -m comment --comment AntiDDoS_SafeSSH 2>/dev/null || \
        iptables -t mangle -I PREROUTING 1 -i lo -j ACCEPT -m comment --comment AntiDDoS_SafeSSH || true
    for sp in $SSH_PORTS; do
        iptables -t mangle -C PREROUTING -p tcp --dport "$sp" -j ACCEPT -m comment --comment AntiDDoS_SafeSSH 2>/dev/null || \
            iptables -t mangle -I PREROUTING 1 -p tcp --dport "$sp" -j ACCEPT -m comment --comment AntiDDoS_SafeSSH || true
    done

    if command -v ipset &> /dev/null; then
        ipset create antiddos_blacklist hash:ip hashsize 65536 maxelem 1000000 -exist || true
        ipset create antiddos_subnets hash:net hashsize 4096 maxelem 1000000 -exist || true
        iptables -t mangle -C PREROUTING -m set --match-set antiddos_blacklist src -j DROP 2>/dev/null || \
            iptables -t mangle -A PREROUTING -m set --match-set antiddos_blacklist src -j DROP || true
        iptables -t mangle -C PREROUTING -m set --match-set antiddos_subnets src -j DROP 2>/dev/null || \
            iptables -t mangle -A PREROUTING -m set --match-set antiddos_subnets src -j DROP || true
    fi
fi
echo "      -> IPSet & SSH Safe Guard: Sẵn sàng."

# 5. Luật nền tảng chống TCP-Amp / Bogus Flags / Unsolicited SYN-ACK trước conntrack
echo "[5/5] Thiết lập lớp lọc raw/mangle chống TCP-Amp (SYN-ACK Reflection & Bogus Flags)..."
if command -v iptables &> /dev/null; then
    add_raw_drop() {
        iptables -t raw -C PREROUTING ! -i lo "$@" -j DROP 2>/dev/null || \
            iptables -t raw -I PREROUTING 1 ! -i lo "$@" -j DROP || true
    }
    add_raw_drop -p tcp --tcp-flags ALL NONE
    add_raw_drop -p tcp --tcp-flags SYN,FIN SYN,FIN
    add_raw_drop -p tcp --tcp-flags SYN,RST SYN,RST
    add_raw_drop -p tcp --tcp-flags FIN,RST FIN,RST
    add_raw_drop -p tcp --tcp-flags FIN,URG,PSH FIN,URG,PSH
    add_raw_drop -p tcp --tcp-flags ALL ALL
    iptables -t mangle -C PREROUTING ! -i lo -p tcp -m conntrack --ctstate INVALID -j DROP 2>/dev/null || \
        iptables -t mangle -A PREROUTING ! -i lo -p tcp -m conntrack --ctstate INVALID -j DROP || true
fi
echo "      -> Anti-TCPAmp Raw/Mangle Shield: Đã kích hoạt."

echo "============================================================"
echo "  [THÀNH CÔNG] VPS TRUNG GIAN ĐÃ ĐƯỢC TỐI ƯU AN TOÀN!"
echo "  - Cổng SSH được bảo vệ tuyệt đối (không lo khóa VPS)."
echo "  - Loose RPF (rp_filter=2) an toàn cho VPS nhiều IP/tunnel."
echo "  Khởi động firewall (khuyên dùng kèm -xdp-interface eth0):"
echo "  sudo ./firewall-linux-amd64 -xdp-interface eth0"
echo "============================================================"
