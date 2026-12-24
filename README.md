# High-Performance Anti-DDoS TCP/UDP Proxy Firewall (v4.2.0)

[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-blue?style=flat)](https://github.com/LinhMyName/tcp-antiddos-firewall)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Defense](https://img.shields.io/badge/Defense-Lock--Free%20XDP%20%2B%20UDP%20Shield%20%2B%2011%20Layers-red.svg)](README.md)
[![Release](https://img.shields.io/badge/Release-v4.2.0-brightgreen.svg)](https://github.com/LinhMyName/tcp-antiddos-firewall/releases)

Hệ thống **Tường Lửa Anti-DDoS kiêm Reverse Proxy TCP/UDP** hiệu năng cao (Lock-Free XDP/eBPF + Pure-Go Netlink `nftables` + Multi-Layer UDP Shield + Cyber Web Control Plane), chuyên dụng đặt trên VPS trung gian để gánh tải tấn công DDoS, lọc sạch traffic độc hại và giấu kín IP Server gốc (Game Server TCP/UDP, dịch vụ web/API, ứng dụng mạng).

Hỗ trợ chạy native đa nền tảng trên **Linux VPS** (Ubuntu, Debian, CentOS, Rocky, AlmaLinux, Alpine) và **Windows Server**.

---

## 1. Kiến trúc Phòng thủ Đa tầng (v4.0.0)

```text
[ Người Chơi / Traffic Internet (TCP & UDP, IPv4 & IPv6) ]
                         │
                         ▼
┌──────────────────────────────────────────────────────────────────────┐
│  LỚP 0 — LOCK-FREE PER-CPU XDP / eBPF (Tại NIC Driver Linux)         │
│  - Zero bpf_spin_lock (Per-CPU Token Bucket định điểm, không chia)   │
│  - Chặn IPv4/IPv6 Fragmentation Flood trước ip_defrag                │
│  - Chặn nguồn UDP Amplification (DNS/NTP/Memcached/SSDP/CLDAP/...)   │
│  - Per-IP UDP PPS + BPS (LRU_HASH) + UDP Default Policy (Drop/Limit) │
│  - Chặn 100% SYN-ACK phản xạ (tcpamp), cờ TCP dị dạng, SYN tool      │
│  - GeoIP LPM_TRIE & Whitelist Fast-Path (phủ cả TCP + UDP, v4 + v6)  │
└────────────────────────┬─────────────────────────────────────────────┘
                         │
                         ▼
┌──────────────────────────────────────────────────────────────────────┐
│  LỚP KERNEL — Pure-Go Netlink nftables / ipset / Batched Windows FW  │
│  - Đẩy ban bất đồng bộ theo lô 75ms (0 fork/exec trên nftables)      │
│  - Tự hết hạn TTL tại kernel, bảo vệ tuyệt đối cổng SSH & Loopback   │
└────────────────────────┬─────────────────────────────────────────────┘
                         │
                         ▼
┌──────────────────────────────────────────────────────────────────────┐
│  LỚP PROXY GO — Multi-Socket SO_REUSEPORT (TCP Zero-Copy + UDP Batch)│
│  - 64-Shard Lock-Striped Limiter / Behavior / HalfOpen (0 alloc/op)  │
│  - Binary Radix Trie ACL (< 135 ns/op với 10,000 CIDR)               │
│  - UDP Proxy dùng recvmmsg (64 gói/syscall), A2S Cache, Cookie, v2   │
│  - Slowloris Window thật + Write Deadline chống TCP Zero-Window      │
│  - EWMA Surge đóng băng nền khi tấn công + Web Control Plane có Auth │
└────────────────────────┬─────────────────────────────────────────────┘
                         │ (Chỉ chuyển tiếp lưu lượng SẠCH + PROXY v1/v2)
                         ▼
┌──────────────────────────────────────────────────────────────────────┐
│  SERVER GỐC (Backend Game / App Server — Ẩn hoàn toàn sau Firewall)  │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Cập Nhật v4.2.0 — Chống HTTP Flood, Khóa Trang Quản Trị, Cảnh Báo

- **Route `HTTP` / `HTTPS` có thử thách trình duyệt (proof-of-work):** Trước đây tầng L7 chỉ soi gói đầu tiên của kết nối, nên botnet giả trình duyệt lọt qua. Route HTTP/HTTPS nay kiểm tra **từng request**: khách nghi ngờ phải giải một bài toán SHA-256 nhỏ bằng JavaScript rồi mới tới được server gốc. Cookie xác minh ký HMAC, gắn với IP (IPv6 theo /64) và có hạn; firewall không lưu trạng thái cho thử thách chưa giải nên không bị cạn RAM.
  - `http_challenge_mode=auto` chỉ thử thách khi một IP gửi quá nhanh, khi vào đường dẫn nặng khai trong `http_challenge_paths`, hoặc khi cả route bị flood.
  - `http_max_rps_per_ip` giới hạn cứng số request mỗi IP (HTTP 429), kể cả khách đã qua thử thách.
  - Chặn POST nhỏ giọt (RUDY), hỗ trợ WebSocket, tự đọc lại chứng chỉ HTTPS khi gia hạn.
  - Route HTTP không còn kích hoạt chế độ Surge của các cổng game dùng chung firewall.
- **Trang quản trị `:8080` an toàn mặc định:** `web_host` mặc định là `127.0.0.1`; thêm `web_allowed_ips`; **mọi truy cập từ xa bị từ chối khi mật khẩu còn là `admin`**; đoán mật khẩu qua `X-Admin-Key`/`Bearer` bị giới hạn 10 lần/phút; `/api/lookup` yêu cầu đăng nhập (trước đây ai cũng dùng được để xác nhận IP gốc); sửa lỗi CORS chấp nhận `http://localhost.<tên-miền-lạ>`.
- **Cảnh báo & giám sát:** webhook Discord / Slack / Telegram / JSON khi bắt đầu và kết thúc tấn công; `/metrics` cho Prometheus; `/healthz` cho script keepalived / DNS failover.
- **GeoIP tự cập nhật:** dải IP quốc gia cũ hơn `geoip_refresh_hours` được tải lại, từ chối danh sách bị cụt hoặc bất thường, giữ bản cũ ở `.bak`. Thay nguồn dự phòng đã ngừng hoạt động.
- **Log XDP đúng chế độ thật:** trước đây log ghi `native` cả khi đã tự chuyển sang `generic`.

> **Khi nâng cấp:** nếu `config.txt` của bạn vẫn có `web_admin_pass=admin`, trang quản trị chỉ mở được từ chính VPS cho tới khi bạn đổi mật khẩu. File `config.txt` do firewall ghi nay có quyền `0600`.

> `xdp_synproxy_enabled` chỉ lọc dấu vân tay gói SYN của công cụ tấn công, **không phải SYNPROXY**. SYN flood giả mạo IP do SYN cookies của kernel (`optimize-vps.sh` đã bật) và giới hạn SYN trong XDP xử lý.

---

## Cập Nhật v4.1.0 — Audit Logic & Vá Lỗ Hổng Chống DDoS

Bản vá sau khi rà soát toàn bộ logic L4/L7 và đối chiếu khuyến nghị cộng đồng (RFC 9018 DNS Cookies, thiết kế UDP "SYN-cookie" cho game server, `proxy_timeout` của NGINX):

- **Sửa lỗi công bằng của Limiter (L4 TCP):** Trước đây quota *toàn cục* (`max_global_conn_rate`) bị trừ **trước** khi kiểm tra giới hạn per-IP. Một IP flood dù bị từ chối liên tục vẫn "đốt" hết quota toàn cục → người chơi thật bị chặn oan (`Global connection rate limit exceeded`). Nay per-IP được kiểm tra trước, chỉ kết nối hợp lệ mới tiêu quota toàn cục.
- **UDP Cookie chống giả mạo IP dùng HMAC-SHA256:** Cookie cũ dùng FNV-1a 32-bit với secret ghép đầu — kẻ tấn công chỉ cần 1 cookie hợp lệ của chính mình là có thể brute-force trạng thái 32-bit offline rồi **giả mạo cookie cho mọi IP spoof**. Nay thay bằng HMAC-SHA256 (secret 256-bit) theo khuyến nghị keyed-PRF của RFC 9018.
- **Giới hạn session UDP theo IP:** Mỗi session UDP chiếm 1 goroutine + 1 socket tới origin nhưng trước đây không có giới hạn per-IP → 1 máy đổi source port liên tục có thể lấp đầy bảng NAT. Nay session UDP dùng chung bộ giới hạn với TCP: `max_conn_per_external_ip` (đồng thời), `max_conn_rate_external` (tạo mới/giây) và giới hạn toàn cục. IP vượt ngưỡng bị ghi log `UDP_SESSION_LIMIT` và cộng điểm phạt hành vi. *(Quán net/NAT chung IP nên thêm IP vào `whitelist.txt` hoặc tăng `max_conn_per_external_ip`.)*
- **Idle Timeout cho TCP proxy (`idle_timeout_sec`, mặc định 600s, `0` = tắt):** Chặn kiểu tấn công botnet mở kết nối rồi "treo" im lặng để chiếm hết `max_global_active`. Kết nối chỉ bị đóng khi **cả hai chiều** đều im lặng quá thời gian — tải file/stream 1 chiều không bị ngắt nhầm. Áp dụng cho cả chế độ `strict` lẫn `l4_fast` (splice).
- Thêm test hồi quy cho cả 4 bản vá (`go test ./...`).

> Ghi chú: chương trình XDP/eBPF (`pkg/kernel/bpf/xdp.c`) được rà soát và giữ nguyên — các map trạng thái per-IP đã là `LRU_HASH` nên không bị bypass khi spoof đầy bảng.

## 2. Điểm Mới Nổi Bật Trong Phiên Bản v4.0.0

- **Viết lại động cơ XDP/eBPF hoàn toàn không khóa (`pkg/kernel/bpf/xdp.c`):** Loại bỏ toàn bộ `bpf_spin_lock` gây nghẽn đa nhân, thay bằng Per-CPU Token Bucket định điểm không phép chia, map cổng `BPF_MAP_TYPE_ARRAY` tra cứu `O(1)` và `fw_banned_ips` dạng `LRU_HASH` 131,072 mục không bao giờ lỗi đầy bảng `E2BIG`.
- **Lá chắn UDP Đa tầng (XDP + Kernel + Go):**
  - Chặn **IPv4/IPv6 Fragmentation Flood** ngay tại XDP/raw trước bộ ghép mảnh kernel.
  - Chặn nguồn phản xạ **UDP Amplification** (Memcached `11211`, SSDP `1900`, CLDAP `389`, CharGEN `19`, QOTD `17`, SNMP `161`, WSD `3702`, RPC `111`, TFTP `69`, mDNS `5353`, ARD `3283`, Ubiquiti `10001`, cùng DNS `53` / NTP `123` nhắm vào cổng dịch vụ mà không làm hỏng DNS/NTP outbound của VPS).
  - Giới hạn **Per-Source-IP UDP PPS & BPS** riêng biệt để 1 IP flood không làm ảnh hưởng người chơi thật.
  - Hỗ trợ `udp_default_policy` (`ratelimit` / `drop` / `pass`) và `udp_port_limits` chỉnh nóng ngay từ `config.txt` hoặc Web UI.
- **Động cơ UDP Reverse Proxy Hiệu năng cao (`pkg/proxy/udp_engine.go`):** Hỗ trợ đầy đủ route `UDP`, `UDP-GAME`, `UDP-RAKNET` (Minecraft Bedrock / Rust), `UDP-A2S` (Source Engine kèm **A2S Response Cache** trên RAM chống query flood), `UDP-QUIC` (kiểm tra RFC 9000 Initial >= 1200 byte), sử dụng đa socket `SO_REUSEPORT` + `recvmmsg` (`ReadBatch`), tùy chọn Stateless UDP Cookie và **PROXY Protocol v2 DGRAM**. Cho phép chạy đồng thời TCP và UDP trên cùng một số cổng.
- **GeoIP XDP `LPM_TRIE` & Tự động nhận diện Card mạng (`-xdp-interface auto`):** Đẩy danh sách quốc gia xuống thẳng XDP lọc cả TCP + UDP + IPv4 + IPv6; tự động tìm card mạng Ethernet mặc định ra Internet mà không cần dò tay `eth0`/`ens3`/`enp1s0`.
- **Kernel Blocker Không Chặn (Netlink `nftables` + Batched Windows Firewall):** Thay thế bão `exec.Command` bằng hàng đợi batch nền: dùng Pure-Go Netlink `google/nftables` (0 fork/exec, auto-TTL) trên Linux (tự fallback `ipset restore` / `iptables`) và gom 500 IP/rule trên Windows Firewall.
- **Tối ưu Lõi Go 0-Alloc & Vá Lỗi Logic:** `atomic.Pointer[Config]`, Binary Radix Trie ACL, 64-shard `netip.Addr` cho Limiter/Behavior/HalfOpen, sửa triệt để false-positive byte `0x12`/SOCKS trên gói game nhị phân, thực thi thật `slowloris_timeout_sec`/`slowloris_min_bytes` + chống Slow-Read, đóng băng nền EWMA Surge khi đang bị flood, dọn rò rỉ bộ nhớ `blocked24`/`blocked16`.
- **Khóa chặt Bảo mật Web Control Plane (`:8080`):** Bắt buộc xác thực `web_admin_pass` (qua `X-Admin-Key`, `Authorization: Bearer` hoặc phiên đăng nhập HttpOnly cookie chống brute-force), giới hạn timeout HTTP và giới hạn kích thước JSON 256 KB.
- **Tự động hóa 1 lệnh trên Linux VPS:** `optimize-vps.sh` tương thích thuần POSIX `/bin/sh`, tự lọc các tham số `sysctl` theo kernel hiện tại (không bao giờ lỗi khi reboot), cấu hình `nf_conntrack` hashsize chuẩn qua `modprobe.d`, và hỗ trợ `--install-service` tự cài + chạy ngầm `systemd` chỉ với 1 dòng lệnh.

---

## 3. Hướng Dẫn Triển Khai Nhanh (1-Click Tự Động)

### Cách A: Triển khai trên Linux VPS (Khuyên dùng — Tự động hoàn toàn)

Yêu cầu: VPS Linux 64-bit (Ubuntu 20.04/22.04/24.04, Debian 11/12, CentOS/Rocky/Alma 8/9) có quyền `root`/`sudo`.

#### Bước 1: Tải bản phát hành mới nhất (hoặc clone repo)
```bash
git clone https://github.com/LinhMyName/tcp-antiddos-firewall.git
cd tcp-antiddos-firewall/bin
```

*(Hoặc tải trực tiếp từ mục [GitHub Releases](https://github.com/LinhMyName/tcp-antiddos-firewall/releases/latest) rồi đặt chung 1 thư mục gồm `firewall-linux-amd64`, `optimize-vps.sh`, `config.txt`, `whitelist.txt`, `blacklist.txt`.)*

#### Bước 2: Chỉnh địa chỉ Server gốc & đổi mật khẩu Web Dashboard
```bash
nano config.txt
```
Tối thiểu cần chỉnh 4 dòng sau:
```ini
firewall_port=9999             # Cổng công khai trên VPS Firewall
backend_host=IP_SERVER_GOC     # IP máy chủ Game/App gốc cần bảo vệ
backend_port=14445             # Cổng gốc trên máy chủ backend
web_admin_pass=MatKhauManh123  # BẮT BUỘC đổi mật khẩu mặc định "admin"
```

#### Bước 3: Tối ưu VPS & Tự cài dịch vụ chạy ngầm 24/7 (1 lệnh duy nhất)
```bash
sudo chmod +x optimize-vps.sh firewall-linux-amd64
sudo ./optimize-vps.sh --install-service
```

Lệnh trên sẽ **tự động thực hiện toàn bộ**:
1. Tự dò cổng SSH đang dùng và chèn luật `ACCEPT` ưu tiên cao nhất (cam kết không khóa VPS).
2. Tự cài đặt `ipset`, `nftables`, `iptables`, `ethtool` không cần bấm xác nhận.
3. Tự lọc & áp dụng cấu hình `sysctl`, `nf_conntrack` hashsize `262144`, bộ đệm UDP 32MB, mở rộng Ring Buffer + RPS/RFS đa nhân và giới hạn `1,048,576` File Descriptors cho cả shell lẫn `systemd`.
4. Tự tạo, kích hoạt và khởi chạy `/etc/systemd/system/firewall.service` với chế độ `-xdp-interface auto` (tự động nhận đúng tên card mạng `eth0`/`ens3`/`enp1s0` và tự fallback Generic XDP nếu NIC ảo không hỗ trợ Native XDP).

#### Các lệnh quản lý nhanh sau khi cài dịch vụ:
```bash
# Xem log hoạt động & trạng thái XDP theo thời gian thực
sudo journalctl -u firewall -f

# Khởi động lại / kiểm tra trạng thái
sudo systemctl status firewall
sudo systemctl restart firewall

# Hoặc chạy trực tiếp trên màn hình (nếu không dùng --install-service):
sudo ./optimize-vps.sh
sudo ./firewall-linux-amd64 -xdp-interface auto
```

---

### Cách B: Triển khai trên Windows Server

1. Tải bản mới nhất từ [GitHub Releases](https://github.com/LinhMyName/tcp-antiddos-firewall/releases/latest) hoặc vào thư mục `bin/`.
2. Chỉnh `config.txt` (IP/Port backend và đổi `web_admin_pass`).
3. Nhấn chuột phải vào **`firewall.exe`** chọn **Run as administrator** (cho phép Firewall đồng bộ các rule chặn theo lô 500 IP/rule trên Windows Firewall).

---

### Truy cập Web Control Plane (cổng `8080`)

1. Trang quản trị mặc định chỉ mở trên chính VPS. Từ máy của bạn chạy `ssh -L 8080:127.0.0.1:8080 root@<IP_VPS>` rồi mở `http://127.0.0.1:8080`.
   Nếu muốn mở trực tiếp: đặt `web_host=0.0.0.0`, đổi `web_admin_pass` và điền `web_allowed_ips` bằng IP của bạn. Kết nối trực tiếp là HTTP không mã hóa, nên SSH tunnel vẫn an toàn hơn.
2. Nhập mật khẩu `web_admin_pass` đã cấu hình trong `config.txt` khi được yêu cầu đăng nhập (phiên đăng nhập lưu bằng HttpOnly Cookie).
3. Tại tab **Cổng & Máy chủ**, bạn có thể thêm không giới hạn Endpoint TCP và UDP:
   - **TCP:** `TCP+SYN`, `GAME-NRO`, `RAW-TCP`
   - **Web:** `HTTP`, `HTTPS` (thử thách trình duyệt, giới hạn request; server gốc nhận HTTP thường kèm `X-Forwarded-For` / `X-Real-IP`)
   - **UDP:** `UDP-GAME`, `UDP-RAKNET` (Minecraft Bedrock/Rust), `UDP-A2S` (Source Engine + A2S Cache), `UDP-QUIC`, `UDP`
4. Tại tab **Phòng thủ & Cấu hình**, bạn có thể bật/tắt nóng **Khiên UDP đa tầng**, **Chặn Fragment**, **Chặn UDP Amplification**, **Chính sách UDP mặc định**, **XDP SYN Fingerprint**, **GeoIP Quốc tế (IN & OUT)** và lưu thẳng xuống `config.txt`.

> Lưu ý cho VPS chỉ chạy Game TCP: có thể chuyển `udp_default_policy=drop` (trong `config.txt` hoặc Web UI) để khóa cứng mọi lưu lượng UDP đi vào các cổng không khai báo ngay tại tầng XDP. Chế độ này cũng chặn gói DNS/NTP trả về cho chính VPS, nên hãy thêm IP máy chủ DNS vào `whitelist.txt` trước khi bật.

---

## 4. Tham Số Cấu Hình Chính (`config.txt`)

```ini
# Cổng lắng nghe chính & Server gốc
firewall_host=0.0.0.0
firewall_port=9999
backend_host=127.0.0.1
backend_port=14445

# Web Control Plane
web_enabled=true
web_host=127.0.0.1             # 0.0.0.0 = mở ra Internet (phải đổi mật khẩu trước)
web_port=8080
web_public_domain=
web_admin_pass=admin           # Còn là "admin" thì mọi truy cập từ xa bị từ chối
web_allowed_ips=               # VD: 113.160.1.2,10.0.0.0/8

# HTTP Flood Shield (route HTTP / HTTPS)
http_challenge_mode=auto       # auto | always | off
http_challenge_difficulty=16
http_challenge_ttl_sec=3600
http_challenge_rps=20
http_challenge_global_rps=200
http_challenge_paths=          # VD: /login,/search
http_challenge_exempt_paths=   # VD: /webhook,/api/mobile (client không chạy JavaScript)
http_max_rps_per_ip=50
http_max_conn_per_ip=32
http_max_conn_rate=20
http_tls_cert_file=            # Bắt buộc cho route HTTPS
http_tls_key_file=

# Cảnh báo
alert_webhook_url=             # Discord / Slack / Telegram / JSON
alert_telegram_chat_id=
alert_blocked_per_sec=100
alert_xdp_drop_pps=2000
alert_min_interval_sec=300

# PROXY Protocol (off | v1 | v2 — v2 hỗ trợ cả TCP STREAM và UDP DGRAM)
proxy_protocol=off

# Công tắc lớp phòng thủ (Hot-Reload)
layer_tcpamp_enabled=true
layer_udp_shield_enabled=true
layer_signature_enabled=true
layer_halfopen_enabled=true
layer_slowloris_enabled=true
layer_subnet_enabled=true
layer_surge_enabled=true
lockdown_whitelist_only=false

# TCP-Amp, XDP SYN Fingerprint & ICMP Shield
tcpamp_syn_limit_per_sec=1000
tcpamp_synack_global_pps=500
tcpamp_rst_global_pps=500
xdp_synproxy_enabled=true
xdp_geoip_enforce=true
icmp_global_pps=50

# UDP Multi-Layer Shield & UDP Proxy
udp_drop_fragments=true
udp_block_amplifiers=true
udp_default_policy=ratelimit   # ratelimit | drop | pass
udp_global_pps=5000
udp_per_ip_pps=300
udp_per_ip_bps=2097152         # 2 MB/s mỗi IP nguồn
udp_port_limits=               # VD: 27015:5000,19132:3000,1900:0
udp_min_payload_bytes=1
udp_max_payload_bytes=1472
udp_session_timeout_sec=30
udp_cookie_challenge=false

# GeoIP Quốc tế (hỗ trợ cả TCP + UDP trên XDP LPM_TRIE & Kernel)
geoip_enabled=false
geoip_allowed_countries=VN
geoip_blocked_countries=
geoip_direction=both           # both | in | out
geoip_kernel_enforce=false
geoip_refresh_hours=168        # 0 = không tự cập nhật
```

Xem thêm hướng dẫn cấu hình PROXY Protocol v1/v2 chi tiết cho Java/C#/Node.js/Go/Python/Nginx tại [`HUONG_DAN.md`](HUONG_DAN.md).

### Giám sát bằng Prometheus

```yaml
scrape_configs:
  - job_name: firewall
    authorization: { credentials: "<web_admin_pass>" }
    static_configs: [{ targets: ["127.0.0.1:8080"] }]
```

---

## 5. Tham Số Dòng Lệnh (CLI Flags)

| Tham số | Mô tả |
| :--- | :--- |
| `-config <file>` | Đường dẫn file cấu hình (mặc định `config.txt`) |
| `-xdp-interface <nic\|auto>` | Gắn XDP eBPF lên card mạng Linux (`eth0`, `ens3`, hoặc `auto` tự nhận diện) |
| `-xdp-generic` | Ép dùng Generic XDP nếu muốn bỏ qua bước thử Native XDP |
| `-xdp-udp-limits <port:pps,...>` | Giới hạn bổ sung theo cổng UDP từ CLI (`0` = chặn toàn bộ cổng đó) |
| `-xdp-tcp-syn-limits <port:pps,...>` | Giới hạn SYN riêng theo cổng TCP trên XDP |
| `-listen <host:port>` | Ghi đè địa chỉ lắng nghe chính |
| `-backend <host:port>` | Ghi đè địa chỉ backend gốc |
| `-web <host:port\|off>` | Ghi đè cổng Web Dashboard hoặc tắt (`off`) |
| `-proxy-protocol <off\|v1\|v2>` | Ghi đè chế độ PROXY Protocol |
| `-geoip <true\|false>` / `-countries <VN,SG>` | Bật nhanh lọc quốc gia từ CLI |

---

## 6. Kết Quả Benchmark Hiệu Năng (v4.0.0)

Đo bằng `go test -bench=. -benchmem` trên CPU AMD Ryzen 5 3500U:

| Thành phần đường nóng | Độ trễ trung bình | Bộ nhớ cấp phát |
| :--- | :--- | :--- |
| `ACL.CheckAddr` (Radix Trie 10,000 CIDR) | **132.2 ns/op** | **0 B/op (0 allocs)** |
| `Limiter.CheckAddrPacketRate` (64-shard sliding window) | **91.05 ns/op** | **0 B/op (0 allocs)** |
| `Signatures.InspectFirstPacketWithProfile` (DPI + Entropy) | **2,511 ns/op** | **0 B/op (0 allocs)** |

---

## 7. Biên Dịch Từ Mã Nguồn & Kiểm Thử

Yêu cầu: [Go 1.26+](https://go.dev/dl/) (và `clang` hoặc `zig cc` hỗ trợ target `bpfel` nếu muốn biên dịch lại `pkg/kernel/bpf/xdp.c`).

```bash
# Chạy toàn bộ unit test + race detector
go vet ./...
go test -race -count=1 ./...

# Kiểm thử XDP trực tiếp trong nhân Linux (trên máy Linux có quyền root)
sudo FIREWALL_TEST_XDP=1 go test -v ./pkg/kernel -run '^TestXDP'

# Biên dịch lại eBPF XDP bytecode (khi sửa pkg/kernel/bpf/xdp.c)
clang -target bpfel -mcpu=v3 -O2 -g -fdebug-compilation-dir=. -Wall -Werror -c pkg/kernel/bpf/xdp.c -o pkg/kernel/bpf/xdp_bpfel.o
# Hoặc trên Windows dùng Zig:
zig cc -target bpfel-freestanding -mcpu=v3 -O2 -g -fdebug-compilation-dir=. -Wall -Werror -c pkg/kernel/bpf/xdp.c -o pkg/kernel/bpf/xdp_bpfel.o

# Build binary Linux & Windows
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/firewall-linux-amd64 ./cmd/firewall
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o bin/firewall.exe ./cmd/firewall
```

---

## 8. Giấy Phép (License)

Dự án được phát hành theo giấy phép [MIT License](LICENSE).
