#!/bin/bash
# ============================================================
# SCRIPT TỐI ƯU HÓA LINUX VPS CHỐNG DDOS TCP-AMP (SYN-ACK REFLECTION),
# TCP SYN FLOOD & GIẢM PING CHO VPS FIREWALL
# ============================================================

set -e

if [ "$EUID" -ne 0 ]; then
  echo "[LỖI] Vui lòng chạy script này với quyền root: sudo ./optimize-vps.sh"
  exit 1
fi

echo "============================================================"
echo "  BẮT ĐẦU TỐI ƯU HÓA KERNEL & HỆ THỐNG LINUX CHO FIREWALL"
echo "============================================================"

# 1. Cài đặt IPSet (Hỗ trợ tra cứu và drop IP O(1) siêu tốc)
echo "[1/5] Kiểm tra và cài đặt ipset..."
if ! command -v ipset &> /dev/null; then
    if command -v apt-get &> /dev/null; then
        apt-get update -y && apt-get install -y ipset
    elif command -v yum &> /dev/null; then
        yum install -y ipset
    elif command -v dnf &> /dev/null; then
        dnf install -y ipset
    fi
fi
echo "      -> IPSet: Đã sẵn sàng."

# 2. Tối ưu hóa Sysctl Chống TCP-Amp (SYN-ACK Reflection), SYN Flood & Exhaustion
echo "[2/5] Cấu hình Kernel Linux chống TCP-Amp & SYN Flood (sysctl)..."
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

# Chống bị lợi dụng làm Reflector (như scan.c + synack.c của tcpamp) & giảm backlog ma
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

# Bật bảo vệ chống IP Spoofing (Reverse Path Filtering)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Chống Smurf Attack (bỏ qua broadcast echo)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Dải port ephemeral chuẩn (KHÔNG trùng với port dịch vụ 9999/8080/14445)
# Giúp XDP/raw PREROUTING chặn sạch SYN-ACK giả nhắm vào port lắng nghe mà không ảnh hưởng kết nối ra
net.ipv4.ip_local_port_range = 32768 60999

# Tối ưu bộ đệm TCP (Buffer size)
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216

# Bật thuật toán nghẽn TCP BBR (nếu kernel hỗ trợ) để tối ưu ping game
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF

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

sysctl --system > /dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-antiddos-game.conf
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
ulimit -n 1048576 || true
echo "      -> Giới hạn Socket: 1,048,576."

# 4. Tạo sẵn IPSet Chain
echo "[4/5] Khởi tạo bộ băm IPSet chống DDoS..."
ipset create antiddos_blacklist hash:ip hashsize 65536 maxelem 1000000 -exist
ipset create antiddos_subnets hash:net hashsize 4096 maxelem 1000000 -exist
iptables -t mangle -C PREROUTING -m set --match-set antiddos_blacklist src -j DROP 2>/dev/null || iptables -t mangle -I PREROUTING 1 -m set --match-set antiddos_blacklist src -j DROP
iptables -t mangle -C PREROUTING -m set --match-set antiddos_subnets src -j DROP 2>/dev/null || iptables -t mangle -I PREROUTING 1 -m set --match-set antiddos_subnets src -j DROP
echo "      -> IPSet Mangle Chain: Sẵn sàng."

# 5. Luật nền tảng chống TCP-Amp / Bogus Flags / Unsolicited SYN-ACK trước conntrack
echo "[5/5] Thiết lập lớp lọc raw/mangle chống TCP-Amp (SYN-ACK Reflection & Bogus Flags)..."
add_raw_drop() {
    iptables -t raw -C PREROUTING "$@" -j DROP 2>/dev/null || iptables -t raw -I PREROUTING 1 "$@" -j DROP
}
add_raw_drop -p tcp --tcp-flags ALL NONE
add_raw_drop -p tcp --tcp-flags SYN,FIN SYN,FIN
add_raw_drop -p tcp --tcp-flags SYN,RST SYN,RST
add_raw_drop -p tcp --tcp-flags FIN,RST FIN,RST
add_raw_drop -p tcp --tcp-flags FIN,URG,PSH FIN,URG,PSH
add_raw_drop -p tcp --tcp-flags ALL ALL
iptables -t mangle -C PREROUTING -p tcp -m conntrack --ctstate INVALID -j DROP 2>/dev/null || \
    iptables -t mangle -I PREROUTING 1 -p tcp -m conntrack --ctstate INVALID -j DROP
echo "      -> Anti-TCPAmp Raw/Mangle Shield: Đã kích hoạt."

echo "============================================================"
echo "  [THÀNH CÔNG] VPS TRUNG GIAN ĐÃ ĐƯỢC TỐI ƯU HOÀN TOÀN!"
echo "  Khởi động firewall (khuyên dùng kèm -xdp-interface eth0 để"
echo "  chặn TCP-Amp/SYN-ACK Reflection trực tiếp ở tốc độ card mạng):"
echo "  sudo ./firewall-linux-amd64 -xdp-interface eth0"
echo "============================================================"
