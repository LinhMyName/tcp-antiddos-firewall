# HƯỚNG DẪN TRIỂN KHAI ANTI-DDOS TCP FIREWALL v3.9.0
*(Chạy đa nền tảng: Linux VPS & Windows — Tích hợp XDP TCP-Amp Shield, Web Control Plane & GeoIP IN/OUT)*

Dự án này là hệ thống **Firewall kiêm TCP Reverse Proxy trung gian** chuyên dụng để đặt trên VPS chặn trước Server Game gốc, có khả năng gánh tải, phát hiện và phân tán các đợt tấn công DDoS TCP Flood với **9 lớp bảo vệ chuyên sâu**, **Chặn Quốc Tế (GeoIP IN/OUT)** và **Giao diện Web Hacker Control Plane** trực quan.

---

## 1. Cấu Trúc Thư Mục Build Sẵn Trong `bin/`

Trong thư mục `D:\MOD BUILD\FW\bin\`:
* `firewall.exe`: File chạy trực tiếp trên **Windows** (x86_64).
* `firewall-linux-amd64`: File chạy trực tiếp trên **Linux VPS** (Ubuntu, Debian, CentOS, Rocky Linux).
* `config.txt`: File cấu hình toàn bộ thông số port, IP và thuật toán.
* `whitelist.txt`: Danh sách IP tin cậy (Admin, máy chủ thanh toán, IP nội bộ).
* `blacklist.txt`: Danh sách IP bị cấm vĩnh viễn (tự động cập nhật khi phát hiện botnet).

---

## 2. Cách Cấu Hình Để Cắm Vào VPS Trung Gian Nối Ra Server Game Gốc

Mở file `config.txt`:
```ini
# Port firewall lắng nghe trên VPS trung gian để Client Game kết nối vào
firewall_host=0.0.0.0
firewall_port=9999

# IP & Port của Server Game Gốc cần bảo vệ (nơi chạy logic game thực sự)
backend_host=103.xxx.xxx.xxx
backend_port=14445
```

> **Nguyên lý hoạt động:**
> - Toàn bộ người chơi sẽ kết nối vào IP VPS Trung Gian (`firewall_host:9999`).
> - Firewall sẽ lọc sạch các kết nối botnet, SYN flood, socket ngoại (SOCKS/HTTP proxy).
> - Chỉ những kết nối hợp lệ mới được chuyển tiếp (forward) về Server Game gốc (`backend_host:14445`).
> - IP thật của Server Game gốc hoàn toàn được giấu kín sau VPS trung gian.

### 2.1. Cấu hình đẩy IP gốc của người chơi về Server Backend (PROXY Protocol v1 & v2)

Mặc định khi đi qua TCP Reverse Proxy (`proxy_protocol=off`), Server Game gốc sẽ chỉ thấy IP của VPS Firewall kết nối tới. Để chuyển tiếp **IP thật & Port thật của Client** về Server gốc, bật HAProxy PROXY Protocol trên Firewall và cấu hình khớp tương ứng ở Server gốc.

#### A. Bật trên Firewall (Toàn cục, CLI hoặc riêng từng Route)
1. **Trong `config.txt` (áp dụng toàn cục cho mọi route để `inherit`):**
   ```ini
   # off: Tắt (mặc định) | v1: Text ASCII | v2: Binary nhị phân (khuyên dùng)
   proxy_protocol=v2
   ```
2. **Ghi đè bằng cờ dòng lệnh khi chạy:**
   ```bash
   sudo ./firewall-linux-amd64 -config config.txt -proxy-protocol v1
   # hoặc:
   sudo ./firewall-linux-amd64 -config config.txt -proxy-protocol v2
   ```
3. **Chỉnh riêng từng Route trên Web Control Plane (`02 ORIGIN ⇄ FW ENDPOINTS`):**
   - Mỗi Route có mục `PROXY PROTOCOL`: `inherit` (dùng theo `config.txt`), `off`, `v1`, hoặc `v2`.

#### B. Bảng đối chiếu khớp Firewall $\leftrightarrow$ Server gốc

| Cấu hình trên Firewall | Cấu hình bắt buộc phía Server gốc | Định dạng gói Firewall gửi đầu kết nối | Ghi chú chọn phiên bản |
| :--- | :--- | :--- | :--- |
| `proxy_protocol=off` | **Tắt** PROXY Protocol | Không chèn header (chỉ dữ liệu gốc) | Server gốc thấy IP của VPS Firewall |
| `proxy_protocol=v1` | **Bật** đọc PROXY **v1** (hoặc Auto v1/v2) | Chuỗi ASCII kết thúc bằng `\r\n` (tối đa 107 byte) | Dễ debug bằng mắt/log, tương thích rộng |
| `proxy_protocol=v2` | **Bật** đọc PROXY **v2** (hoặc Auto v1/v2) | Binary Big-Endian: **28 byte** (IPv4) / **52 byte** (IPv6) | Parse nhanh nhất, ít overhead nhất (khuyên dùng) |

> **⚠️ 3 nguyên tắc BẮT BUỘC để không lỗi kết nối & không bị fake IP:**
> 1. **Phải khớp phiên bản 100%:** Nếu Firewall bật `v1`/`v2` mà Server gốc không bóc header, Server sẽ nhận nhầm chuỗi `PROXY ...` hoặc 12 byte chữ ký `0D 0A...` thành dữ liệu game và tự ngắt kết nối. Ngược lại, nếu Server bật PROXY Protocol mà Firewall để `off`, Server sẽ từ chối kết nối ngay (hoặc chỉ dùng Auto-Detect cho phép cả 3 chế độ `off`/`v1`/`v2`).
> 2. **Xử lý đúng luồng TCP (Stream Framing):** Firewall gửi header PROXY rồi gửi ngay gói dữ liệu đầu tiên của Client (bằng 1 lệnh `writev`). Trên TCP, 1 lần `recv()`/`read()` thường nhận **cả header + dữ liệu game dính liền nhau**, hoặc **chỉ một phần header**. Luôn đọc đúng hết độ dài header qua `PushbackInputStream`/`BufferedInputStream`/`bufio.Reader` và **giữ nguyên phần byte dư phía sau** để chuyển tiếp cho logic game.
> 3. **Khóa Firewall trên Server gốc để chống giả mạo IP (IP Spoofing):** Trên Server gốc, **chỉ mở cổng Backend cho đúng IP của VPS Firewall** (`iptables`/`ufw`/Windows Firewall). Nếu để hở cổng Backend ra Internet, kẻ xấu có thể tự gửi header `PROXY TCP4 1.2.3.4 ...` trực tiếp để giả mạo IP Admin!

#### C. Đặc tả định dạng byte chính xác mà Firewall xuất ra (`pkg/proxy/protocol.go`)

- **PROXY Protocol v1 (ASCII Text):**
  - IPv4: `PROXY TCP4 <Client_IP> <Firewall_IP> <Client_Port> <Firewall_Port>\r\n`
    - Ví dụ: `PROXY TCP4 203.0.113.195 198.51.100.1 54321 9999\r\n`
    - **Lưu ý quan trọng khi tự tách chuỗi:**
      - Nếu tách **cả dòng** (`"PROXY TCP4 203.0.113.195 198.51.100.1 54321 9999"`): `parts[0]="PROXY"`, `parts[1]="TCP4"`, **`parts[2]` = Client IP**, `parts[3]` = Firewall IP, `parts[4]` = Client Port.
      - Nếu bạn **đã đọc nuốt 6 byte `"PROXY "` trước đó** rồi mới tách phần còn lại (`"TCP4 203.0.113.195 198.51.100.1 54321 9999"`): `fields[0]="TCP4"`, **`fields[1]` = Client IP**, `fields[2]` = Firewall IP, `fields[3]` = Client Port! (Rất hay bị lỗi lấy nhầm `fields[2]` thành IP của VPS Firewall!)
  - IPv6: `PROXY TCP6 <Client_IP> <Firewall_IP> <Client_Port> <Firewall_Port>\r\n`
  - Fallback không xác định: `PROXY UNKNOWN\r\n`
- **PROXY Protocol v2 (Binary, Big-Endian):**
  - **Byte `0..11` (12 byte):** Chữ ký cố định `0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A` (`\r\n\r\n\0\r\nQUIT\n`)
  - **Byte `12` (`ver_cmd`):** `0x21` = Version 2 + lệnh `PROXY` (có IP thật); `0x20` = Version 2 + lệnh `LOCAL` (giữ nguyên IP socket)
  - **Byte `13` (`fam_proto`):** `0x11` = IPv4 TCP (`AF_INET`/`STREAM`), `0x21` = IPv6 TCP (`AF_INET6`/`STREAM`), `0x00` = `UNSPEC`
  - **Byte `14..15` (`addrLen`):** `uint16` Big-Endian — độ dài phần địa chỉ phía sau:
    - Với `0x11` (IPv4): `addrLen = 12` (tổng header = **28 byte**):
      - `16..19`: Client IPv4 (4 byte)
      - `20..23`: Firewall IPv4 (4 byte)
      - `24..25`: Client Port (`uint16` Big-Endian)
      - `26..27`: Firewall Port (`uint16` Big-Endian)
    - Với `0x21` (IPv6): `addrLen = 36` (tổng header = **52 byte**):
      - `16..31`: Client IPv6 (16 byte)
      - `32..47`: Firewall IPv6 (16 byte)
      - `48..49`: Client Port (`uint16` Big-Endian)
      - `50..51`: Firewall Port (`uint16` Big-Endian)
    - Lưu ý: Luôn đọc trọn `addrLen` byte (kể cả khi `addrLen > 12` hoặc `> 36` do có TLV mở rộng) rồi mới bắt đầu đọc dữ liệu game.

---

#### 🛠️ Hướng dẫn tích hợp chi tiết phía Server gốc (Khớp cả `v1`, `v2` & `off`)

##### Cách 1: Server có sẵn hỗ trợ PROXY Protocol (Nginx Stream, HAProxy, Minecraft)
- **Nginx Stream** (tự động nhận cả **v1** và **v2** trên cùng dòng `proxy_protocol`):
  ```nginx
  stream {
      server {
          listen 14445 proxy_protocol;
          # Chỉ cho phép IP VPS Firewall kết nối vào cổng nhận PROXY Protocol:
          allow <IP_VPS_FIREWALL>;
          deny all;

          # Biến $proxy_protocol_addr chứa IP thật của Client
          proxy_pass 127.0.0.1:24445;
      }
  }
  ```
- **Nginx HTTP** (nếu bảo vệ Web/API):
  ```nginx
  server {
      listen 80 proxy_protocol;
      set_real_ip_from <IP_VPS_FIREWALL>;
      real_ip_header proxy_protocol;
  }
  ```
- **HAProxy Backend:**
  ```haproxy
  frontend game_in
      bind *:14445 accept-proxy   # Hỗ trợ tự động cả v1 và v2
      default_backend game_local
  ```
- **Minecraft (Velocity / BungeeCord / Paper / Purpur):**
  - Velocity (`velocity.toml`): `haproxy-protocol = true` (hỗ trợ cả v1 & v2).
  - BungeeCord (`config.yml`): `proxy_protocol: true`.
  - Paper (`config/paper-global.yml`): `proxies.proxy-protocol: true`.

---

##### Cách 2: Server tự viết — Bộ parser **Auto-Detect cả `off` / `v1` / `v2`** (Khuyên dùng)
> Dùng mẫu Auto-Detect bên dưới giúp bạn tự do chuyển đổi `proxy_protocol=off`, `v1`, hoặc `v2` trên Firewall bất kỳ lúc nào mà **không cần sửa lại code Server**, đồng thời giữ nguyên 100% gói dữ liệu game đi ngay sau header.

<details>
<summary><b>1. Mẫu code Java (`network.ProxyProtocol` — Phù hợp Server Game NRO / Java Socket, Auto `off`/`v1`/`v2`)</b></summary>

```java
package network;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;

public final class ProxyProtocol {

    private static final byte[] V1_PREFIX = "PROXY ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] V2_SIGNATURE = {
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51,
        0x55, 0x49, 0x54, 0x0a
    };

    public static final class Connection {
        private final PushbackInputStream input;
        private final Optional<InetAddress> clientAddress;
        private final int clientPort;

        private Connection(PushbackInputStream input, Optional<InetAddress> clientAddress, int clientPort) {
            this.input = input;
            this.clientAddress = clientAddress;
            this.clientPort = clientPort;
        }

        public InputStream input() {
            return input;
        }

        public Optional<InetAddress> clientAddress() {
            return clientAddress;
        }

        public int clientPort() {
            return clientPort;
        }
    }

    private ProxyProtocol() {
    }

    /**
     * Tự động nhận diện PROXY Protocol v1, v2 hoặc kết nối thường (off).
     * Đọc từng byte khớp prefix nên KHÔNG bị treo nếu gói game bình thường ngắn hơn 6/16 byte.
     */
    public static Connection inspect(InputStream raw) throws IOException {
        PushbackInputStream input = new PushbackInputStream(raw, 256);
        int first = input.read();
        if (first < 0) {
            throw new EOFException("client closed before data");
        }

        // 1. Thử khớp PROXY v1 ("PROXY ") từng byte
        if (first == V1_PREFIX[0]) {
            byte[] matched = new byte[V1_PREFIX.length];
            matched[0] = (byte) first;
            int count = 1;
            while (count < V1_PREFIX.length) {
                int b = input.read();
                if (b < 0) {
                    input.unread(matched, 0, count);
                    return new Connection(input, Optional.empty(), 0);
                }
                matched[count++] = (byte) b;
                if (matched[count - 1] != V1_PREFIX[count - 1]) {
                    input.unread(matched, 0, count);
                    return new Connection(input, Optional.empty(), 0);
                }
            }
            return readV1(input);
        }

        // 2. Thử khớp PROXY v2 (12 byte signature) từng byte
        if (first == V2_SIGNATURE[0]) {
            byte[] prefix = new byte[16];
            prefix[0] = (byte) first;
            int count = 1;
            while (count < V2_SIGNATURE.length) {
                int b = input.read();
                if (b < 0) {
                    input.unread(prefix, 0, count);
                    return new Connection(input, Optional.empty(), 0);
                }
                prefix[count++] = (byte) b;
                if (prefix[count - 1] != V2_SIGNATURE[count - 1]) {
                    input.unread(prefix, 0, count);
                    return new Connection(input, Optional.empty(), 0);
                }
            }
            // Đã khớp đủ 12 byte chữ ký v2 -> đọc nốt 4 byte header (ver_cmd, fam_proto, addrLen)
            readFully(input, prefix, 12, 4);
            int verCmd = prefix[12] & 0xff;
            if ((verCmd & 0xf0) != 0x20) {
                throw new IOException("Invalid PROXY v2 version: 0x" + Integer.toHexString(verCmd));
            }
            int length = ((prefix[14] & 0xff) << 8) | (prefix[15] & 0xff);
            if (length > 512) {
                throw new IOException("PROXY v2 header too large: " + length);
            }
            byte[] address = new byte[length];
            readFully(input, address, 0, length);
            return parseV2(input, prefix, address);
        }

        // 3. Kết nối thường (không có PROXY header)
        input.unread(first);
        return new Connection(input, Optional.empty(), 0);
    }

    private static Connection readV1(PushbackInputStream input) throws IOException {
        // Lưu ý: "PROXY " (6 byte) đã được đọc phía trên, nên phần còn lại là:
        // "TCP4 <src_ip> <dst_ip> <src_port> <dst_port>\r\n" hoặc "UNKNOWN\r\n"
        ByteArrayOutputStream line = new ByteArrayOutputStream(108);
        int prev = -1;
        for (int i = 0; i < 101; i++) {
            int next = input.read();
            if (next < 0) {
                throw new EOFException("truncated PROXY v1 header");
            }
            line.write(next);
            if (prev == '\r' && next == '\n') {
                String body = new String(line.toByteArray(), 0, line.size() - 2, StandardCharsets.US_ASCII);
                String[] fields = body.split(" ");
                // fields[0]="TCP4"|"TCP6"|"UNKNOWN", fields[1]=Client_IP, fields[2]=FW_IP, fields[3]=Client_Port
                if (fields.length >= 2 && ("TCP4".equals(fields[0]) || "TCP6".equals(fields[0]))) {
                    int port = fields.length >= 4 ? parsePort(fields[3]) : 0;
                    return new Connection(input, Optional.of(InetAddress.getByName(fields[1])), port);
                }
                return new Connection(input, Optional.empty(), 0);
            }
            prev = next;
        }
        throw new IOException("PROXY v1 header too long");
    }

    private static Connection parseV2(PushbackInputStream input, byte[] header, byte[] address) throws IOException {
        int cmd = header[12] & 0x0f;
        if (cmd != 0x01) { // 0x00 = LOCAL -> giữ nguyên IP socket
            return new Connection(input, Optional.empty(), 0);
        }
        int family = (header[13] & 0xf0) >>> 4;
        if (family == 0x1 && address.length >= 12) { // AF_INET (IPv4)
            InetAddress ip = InetAddress.getByAddress(Arrays.copyOfRange(address, 0, 4));
            int port = ((address[8] & 0xff) << 8) | (address[9] & 0xff);
            return new Connection(input, Optional.of(ip), port);
        }
        if (family == 0x2 && address.length >= 36) { // AF_INET6 (IPv6)
            InetAddress ip = InetAddress.getByAddress(Arrays.copyOfRange(address, 0, 16));
            int port = ((address[32] & 0xff) << 8) | (address[33] & 0xff);
            return new Connection(input, Optional.of(ip), port);
        }
        return new Connection(input, Optional.empty(), 0);
    }

    private static int parsePort(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static void readFully(InputStream input, byte[] bytes, int offset, int length) throws IOException {
        int read = 0;
        while (read < length) {
            int count = input.read(bytes, offset + read, length - read);
            if (count < 0) {
                throw new EOFException("truncated PROXY header");
            }
            read += count;
        }
    }
}
```
</details>

<details>
<summary><b>2. Mẫu code C# / .NET (`NetworkStream`) — Auto `off`/`v1`/`v2`</b></summary>

```csharp
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

public sealed class ProxyProtocolResult
{
    public string RealIP { get; init; } = "";
    public int RealPort { get; init; }
    public byte[] Leftover { get; init; } = Array.Empty<byte>(); // Byte đầu gói Game nếu không có PROXY header
}

public static class ProxyProtocolParser
{
    private static readonly byte[] V1Prefix = Encoding.ASCII.GetBytes("PROXY ");
    private static readonly byte[] V2Sig = { 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A };

    public static ProxyProtocolResult Read(NetworkStream stream, IPEndPoint remoteEp, string? trustedFirewallIP = null)
    {
        string sockIP = remoteEp.Address.IsIPv4MappedToIPv6 ? remoteEp.Address.MapToIPv4().ToString() : remoteEp.Address.ToString();
        int sockPort = remoteEp.Port;

        if (!string.IsNullOrEmpty(trustedFirewallIP) && sockIP != trustedFirewallIP)
            return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort };

        int first = stream.ReadByte();
        if (first < 0) throw new EndOfStreamException();

        // 1. Auto-detect v1 ("PROXY ")
        if (first == V1Prefix[0])
        {
            byte[] buf = new byte[V1Prefix.Length];
            buf[0] = (byte)first;
            int n = 1;
            while (n < V1Prefix.Length)
            {
                int b = stream.ReadByte();
                if (b < 0) return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort, Leftover = buf[..n] };
                buf[n++] = (byte)b;
                if (buf[n - 1] != V1Prefix[n - 1])
                    return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort, Leftover = buf[..n] };
            }
            using var ms = new MemoryStream(108);
            int prev = -1;
            for (int i = 0; i < 101; i++)
            {
                int b = stream.ReadByte();
                if (b < 0) throw new EndOfStreamException();
                ms.WriteByte((byte)b);
                if (prev == '\r' && b == '\n')
                {
                    string body = Encoding.ASCII.GetString(ms.ToArray(), 0, (int)ms.Length - 2);
                    string[] fields = body.Split(' ');
                    if (fields.Length >= 4 && (fields[0] == "TCP4" || fields[0] == "TCP6"))
                        return new ProxyProtocolResult { RealIP = fields[1], RealPort = int.Parse(fields[3]) };
                    return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort };
                }
                prev = b;
            }
            throw new InvalidDataException("Invalid PROXY v1 line");
        }

        // 2. Auto-detect v2 (12-byte signature + 4-byte meta + addrLen)
        if (first == V2Sig[0])
        {
            byte[] hdr = new byte[16];
            hdr[0] = (byte)first;
            int n = 1;
            while (n < V2Sig.Length)
            {
                int b = stream.ReadByte();
                if (b < 0) return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort, Leftover = hdr[..n] };
                hdr[n++] = (byte)b;
                if (hdr[n - 1] != V2Sig[n - 1])
                    return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort, Leftover = hdr[..n] };
            }
            ReadExact(stream, hdr, 12, 4);
            byte verCmd = hdr[12];
            byte famProto = hdr[13];
            int addrLen = (hdr[14] << 8) | hdr[15];
            byte[] addr = new byte[addrLen];
            if (addrLen > 0) ReadExact(stream, addr, 0, addrLen);

            if ((verCmd & 0x0F) == 0x01)
            {
                if (famProto == 0x11 && addrLen >= 12)
                    return new ProxyProtocolResult { RealIP = new IPAddress(addr[0..4]).ToString(), RealPort = (addr[8] << 8) | addr[9] };
                if (famProto == 0x21 && addrLen >= 36)
                    return new ProxyProtocolResult { RealIP = new IPAddress(addr[0..16]).ToString(), RealPort = (addr[32] << 8) | addr[33] };
            }
            return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort };
        }

        return new ProxyProtocolResult { RealIP = sockIP, RealPort = sockPort, Leftover = new[] { (byte)first } };
    }

    private static void ReadExact(Stream s, byte[] buf, int off, int count)
    {
        while (count > 0)
        {
            int r = s.Read(buf, off, count);
            if (r <= 0) throw new EndOfStreamException();
            off += r;
            count -= r;
        }
    }
}
```
</details>

<details>
<summary><b>3. Mẫu code Node.js (`net.createServer`) — Auto `off`/`v1`/`v2` + `socket.unshift`</b></summary>

```javascript
const net = require('net');

const V2_SIG = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
const V1_PREFIX = Buffer.from('PROXY ');

function formatIPv6(buf) {
  const parts = [];
  for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(i).toString(16));
  return parts.join(':');
}

function attachProxyProtocol(socket, trustedFirewallIP, onReady) {
  const fallbackIP = socket.remoteAddress;
  const fallbackPort = socket.remotePort;
  if (trustedFirewallIP && fallbackIP !== trustedFirewallIP && fallbackIP !== `::ffff:${trustedFirewallIP}`) {
    return onReady(fallbackIP, fallbackPort);
  }

  let acc = Buffer.alloc(0);
  function onData(chunk) {
    acc = Buffer.concat([acc, chunk]);

    // 1. v2 (16 byte đầu + addrLen)
    if (acc.length >= 12 && acc.subarray(0, 12).equals(V2_SIG)) {
      if (acc.length < 16) return;
      const verCmd = acc[12];
      const famProto = acc[13];
      const addrLen = acc.readUInt16BE(14);
      const totalLen = 16 + addrLen;
      if (acc.length < totalLen) return;

      let realIP = fallbackIP;
      let realPort = fallbackPort;
      if ((verCmd & 0x0f) === 0x01) {
        if (famProto === 0x11 && addrLen >= 12) {
          realIP = `${acc[16]}.${acc[17]}.${acc[18]}.${acc[19]}`;
          realPort = acc.readUInt16BE(24);
        } else if (famProto === 0x21 && addrLen >= 36) {
          realIP = formatIPv6(acc.subarray(16, 32));
          realPort = acc.readUInt16BE(48);
        }
      }
      const leftover = acc.subarray(totalLen);
      socket.off('data', onData);
      if (leftover.length > 0) socket.unshift(leftover); // Trả nguyên gói game về luồng
      return onReady(realIP, realPort);
    }

    // 2. v1 ("PROXY ... \r\n")
    if (acc.length >= 6 && acc.subarray(0, 6).equals(V1_PREFIX)) {
      const endIdx = acc.indexOf('\r\n');
      if (endIdx === -1) {
        if (acc.length > 107) socket.destroy();
        return;
      }
      const parts = acc.subarray(0, endIdx).toString('ascii').split(' ');
      let realIP = fallbackIP;
      let realPort = fallbackPort;
      if (parts.length >= 6 && (parts[1] === 'TCP4' || parts[1] === 'TCP6')) {
        realIP = parts[2];
        realPort = parseInt(parts[4], 10);
      }
      const leftover = acc.subarray(endIdx + 2);
      socket.off('data', onData);
      if (leftover.length > 0) socket.unshift(leftover);
      return onReady(realIP, realPort);
    }

    if (acc.length < 12 && V2_SIG.subarray(0, acc.length).equals(acc)) return;
    if (acc.length < 6 && V1_PREFIX.subarray(0, acc.length).equals(acc)) return;

    // Không có header (off)
    socket.off('data', onData);
    socket.unshift(acc);
    return onReady(fallbackIP, fallbackPort);
  }

  socket.on('data', onData);
}

const server = net.createServer((socket) => {
  attachProxyProtocol(socket, 'IP_VPS_FIREWALL', (realIP, realPort) => {
    socket.realIP = realIP;
    console.log('[PLAYER] Real IP:', realIP, 'Port:', realPort);
    socket.on('data', (gameData) => {
      // Xử lý gói tin game bình thường ở đây
    });
  });
});
server.listen(14445);
```
</details>

<details>
<summary><b>4. Mẫu code Go (`net.Conn` wrapper) — Auto `off`/`v1`/`v2`</b></summary>

```go
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
)

var v2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

type ProxyConn struct {
	net.Conn
	r      *bufio.Reader
	remote net.Addr
}

func (c *ProxyConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *ProxyConn) RemoteAddr() net.Addr       { return c.remote }

func WrapProxyProtocol(conn net.Conn) (net.Conn, error) {
	r := bufio.NewReader(conn)
	remote := conn.RemoteAddr()

	peek, err := r.Peek(6)
	if err != nil {
		return &ProxyConn{Conn: conn, r: r, remote: remote}, nil
	}

	if string(peek) == "PROXY " {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) >= 6 && (parts[1] == "TCP4" || parts[1] == "TCP6") {
			port, _ := strconv.Atoi(parts[4])
			remote = &net.TCPAddr{IP: net.ParseIP(parts[2]), Port: port}
		}
		return &ProxyConn{Conn: conn, r: r, remote: remote}, nil
	}

	if bytes.Equal(peek, v2Sig[:6]) {
		peek12, err := r.Peek(12)
		if err == nil && bytes.Equal(peek12, v2Sig) {
			hdr := make([]byte, 16)
			if _, err := io.ReadFull(r, hdr); err != nil {
				return nil, err
			}
			addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
			addr := make([]byte, addrLen)
			if _, err := io.ReadFull(r, addr); err != nil {
				return nil, err
			}
			if (hdr[12] & 0x0F) == 0x01 {
				switch hdr[13] {
				case 0x11: // IPv4 TCP
					if len(addr) >= 12 {
						remote = &net.TCPAddr{
							IP:   net.IP(append([]byte(nil), addr[0:4]...)),
							Port: int(binary.BigEndian.Uint16(addr[8:10])),
						}
					}
				case 0x21: // IPv6 TCP
					if len(addr) >= 36 {
						remote = &net.TCPAddr{
							IP:   net.IP(append([]byte(nil), addr[0:16]...)),
							Port: int(binary.BigEndian.Uint16(addr[32:34])),
						}
					}
				}
			}
		}
	}
	return &ProxyConn{Conn: conn, r: r, remote: remote}, nil
}
```
</details>

<details>
<summary><b>5. Mẫu code Python (`socket`) — Auto `off`/`v1`/`v2`</b></summary>

```python
import socket, struct

V1_PREFIX = b"PROXY "
V2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"

def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Connection closed while reading PROXY header")
        buf.extend(chunk)
    return bytes(buf)

def parse_proxy_protocol(sock):
    fallback_ip, fallback_port = sock.getpeername()[:2]
    first = read_exact(sock, 1)

    if first == V1_PREFIX[:1]:
        buf = bytearray(first)
        while len(buf) < len(V1_PREFIX):
            b = read_exact(sock, 1)
            buf.extend(b)
            if buf[-1] != V1_PREFIX[len(buf) - 1]:
                return fallback_ip, fallback_port, bytes(buf)
        line = bytearray()
        while not line.endswith(b"\r\n"):
            if len(line) >= 101:
                raise ValueError("Invalid PROXY v1 line")
            line.extend(read_exact(sock, 1))
        fields = line[:-2].decode("ascii").split(" ")
        if len(fields) >= 4 and fields[0] in ("TCP4", "TCP6"):
            return fields[1], int(fields[3]), b""
        return fallback_ip, fallback_port, b""

    if first == V2_SIG[:1]:
        buf = bytearray(first)
        while len(buf) < len(V2_SIG):
            b = read_exact(sock, 1)
            buf.extend(b)
            if buf[-1] != V2_SIG[len(buf) - 1]:
                return fallback_ip, fallback_port, bytes(buf)
        meta = read_exact(sock, 4)
        ver_cmd, fam_proto, addr_len = struct.unpack("!BBH", meta)
        addr = read_exact(sock, addr_len) if addr_len else b""
        if (ver_cmd & 0x0F) == 0x01:
            if fam_proto == 0x11 and len(addr) >= 12:
                return socket.inet_ntop(socket.AF_INET, addr[0:4]), struct.unpack("!H", addr[8:10])[0], b""
            if fam_proto == 0x21 and len(addr) >= 36:
                return socket.inet_ntop(socket.AF_INET6, addr[0:16]), struct.unpack("!H", addr[32:34])[0], b""
        return fallback_ip, fallback_port, b""

    return fallback_ip, fallback_port, first
```
</details>

---

##### Cách 3: Dành cho Server Game đóng mã nguồn (không sửa được source code) trên Linux — dùng `go-mmproxy`
- Cài **`go-mmproxy`** (hỗ trợ cả PROXY Protocol **v1** và **v2**) trên máy Server gốc.
- `go-mmproxy` nhận kết nối kèm header PROXY từ Firewall VPS, bóc IP thật và dùng Linux `IP_TRANSPARENT` (TPROXY) đẩy vào cổng Game cục bộ (`127.0.0.1:14445`), khiến Game Server nhận thẳng **IP thật từ hàm `getpeername()` / `socket.getInetAddress()`** mà không cần sửa 1 dòng code nào!

#### D. Kiểm tra nhanh trên Linux xem Firewall đã gửi đúng v1 / v2 chưa
Trên Server gốc (tạm dừng game server hoặc mở cổng test `14445`):
```bash
# Kiểm tra v1 (sẽ in ra dòng: PROXY TCP4 <Client_IP> <FW_IP> <Client_Port> <FW_Port>):
nc -l -p 14445 | head -c 128

# Kiểm tra v2 (sẽ thấy 12 byte đầu: 0d0a 0d0a 000d 0a51 5549 540a 2111 000c ...):
nc -l -p 14445 | xxd -l 48
```

### 2.2. Cấu hình Chặn Quốc Tế - Chỉ Cho Phép Việt Nam hoặc Một Vài Quốc Gia (Only IN & OUT)

Tính năng **GeoIP International Blocker** cho phép khóa toàn bộ kết nối Quốc tế (cả chiều **IN** và chiều **OUT**), chỉ cho phép lưu lượng từ **Việt Nam (`VN`)** hoặc danh sách các quốc gia chỉ định (`VN,SG,JP,KR...`).

- **Tích hợp sẵn Offline 1,666 dải IP Việt Nam (VNNIC/APNIC)** ngay trong file thực thi (hoạt động 100% offline kể cả khi VPS đã khóa đường truyền quốc tế).
- **Tự động tải & cache** dải IP của bất kỳ quốc gia nào khác vào thư mục `geoip/<mã_quốc_gia>.zone`.
- **Tự cập nhật** các file này khi cũ hơn `geoip_refresh_hours` (mặc định 168 giờ, `0` = tắt). Nếu bạn tự sửa file `.zone`, hãy đặt `0`; bản trước đó luôn được giữ ở `.zone.bak`.

Mở `config.txt` và cấu hình:
```ini
# Bật tính năng lọc theo Quốc gia
geoip_enabled=true

# Danh sách quốc gia ĐƯỢC PHÉP (Mã ISO 2 ký tự, cách nhau bởi dấu phẩy):
# - Chỉ Việt Nam: VN
# - Việt Nam + Singapore + Nhật + Hàn: VN,SG,JP,KR
geoip_allowed_countries=VN

# Hoặc chặn cụ thể một số quốc gia (tùy chọn, ví dụ: CN,RU)
geoip_blocked_countries=

# Hướng kiểm soát:
# - both : Only IN & OUT cho các quốc gia được phép (Chặn quốc tế cả chiều VÀO và RA)
# - in   : Chỉ lọc chiều VÀO (Inbound)
# - out  : Chỉ lọc chiều RA (Outbound)
geoip_direction=both

# Chặn cứng ở tầng Kernel OS trên Linux bằng ipset (O(1) tại PREROUTING & OUTPUT)
geoip_kernel_enforce=false
```

Hoặc chạy nhanh bằng cờ lệnh CLI:
```bash
# Chỉ cho phép Việt Nam cả IN và OUT:
./firewall.exe -geoip true -countries VN -geoip-dir both

# Cho phép Việt Nam, Singapore, Nhật Bản:
./firewall.exe -countries VN,SG,JP -geoip-dir both
```

### 2.3. Giao Diện Web Hacker Control Plane & Cấp Endpoint Nối Server Gốc (`http://<IP_VPS>:8080`)

Từ phiên bản **v3.8**, Firewall tích hợp sẵn trang web điều khiển **AEGIS-X // CYBER DEFENSE MATRIX** nhúng trực tiếp trong file chạy (không cần cài thêm Nginx/Apache/NodeJS).

Mặc định khi khởi động, Web Dashboard tự động mở tại cổng **`8080`**:
- Trên máy local: Mở trình duyệt vào `http://localhost:8080`
- Trên VPS (từ v4.2): trang quản trị mặc định chỉ mở trên chính VPS. Từ máy của bạn chạy `ssh -L 8080:127.0.0.1:8080 root@<IP_VPS_FIREWALL>` rồi mở `http://127.0.0.1:8080`
- Muốn mở trực tiếp ra Internet: đặt `web_host=0.0.0.0`, đổi `web_admin_pass` và điền IP của bạn vào `web_allowed_ips`
- Cấu hình trong `config.txt`:
  ```ini
  web_enabled=true
  web_host=127.0.0.1
  web_port=8080
  web_public_domain=anti.tenmiencuaban.vn
  ```

#### Các tính năng trên Web Control Plane:
1. **Radar Toàn Cầu & Biểu Đồ Lưu Lượng 180 Giây (`01 TELEMETRY & RADAR`):**
   - **Global Edge Topology Radar:** Hiển thị trực quan bằng đồ họa Canvas các luồng kết nối từ quốc tế (`US`, `EU`, `RU`, `CN`, `JP`, `SG`) và nội địa (`HAN`, `SGN`) đi vào lõi Firewall, tự động nổ vòng chắn đỏ khi chặn IP quốc tế hoặc DDoS và chuyển tiếp luồng sạch (màu xanh Cyan) tới Server Gốc.
   - **180-Second Oscilloscope:** Biểu đồ sóng thời gian thực thống kê băng thông `Ingress (RX)` và `Egress (TX)` với nút chuyển đổi đơn vị **`Mbps` / `Gbps` / `PPS (Gói/giây)`**.
   - **Origin $\rightarrow$ Firewall Endpoint Lookup:** Nhập `IP Gốc` + `Port Gốc` để tra cứu nhanh địa chỉ Endpoint Firewall đang bảo vệ và copy 1 chạm.
2. **Cấp IP/Port Server Gốc & Nối Endpoint Firewall (`02 ORIGIN ⇄ FW ENDPOINTS`):**
   - Cho phép thêm không giới hạn các máy chủ gốc (`Origin IP` + `Origin Port`, ví dụ `103.x.x.x:14445`).
   - Tự động cấp Port Firewall (`20001`, `20002`...) hoặc nhập Port tùy chọn (`14445`, `9999`...) để tạo ra địa chỉ Endpoint (`domain:listen_port`) cấp cho Client Game.
   - Mỗi Route có công tắc **ON/OFF** riêng, nút **PING** đo độ trễ TCP thực tế tới máy chủ gốc (`ms`), nút **EDIT** và **COPY ENDPOINT**.
3. **Bảng Công Tắc Bật/Tắt 9 Lớp Phòng Thủ (`03 DEFENSE ON/OFF MATRIX`):**
   - Bật/tắt tức thì (Hot-Reload, tự lưu vào `config.txt`) cho:
     - `GeoIP International Blocker (VN Only / Multi-Country)`
     - `Linux Kernel ipset GeoIP Enforcement`
     - `OS Kernel Packet Dropper (iptables / netsh)`
     - `29-Pattern L7 Attack Signature Engine`
     - `Half-Open SYN & Handshake Shield`
     - `Slowloris & Short-Lived Flood Detector`
     - `Botnet /24 & /16 Subnet Auto-Ban`
     - `Dynamic Surge Auto-Elevation`
     - `Emergency Whitelist-Only Lockdown`
4. **Luồng Sự Kiện Tấn Công & Quản Lý ACL (`04 THREAT STREAM & ACL`):**
   - Theo dõi trực tiếp từng IP bị chặn kèm lý do, bấm **BAN IP** 1 chạm hoặc thêm/xóa trực tiếp **Whitelist / Blacklist** ngay trên giao diện web.

---

## 3. Hướng Dẫn Chạy Trên Windows

1. Mở Command Prompt (`cmd`) hoặc PowerShell với quyền **Run as Administrator** (để firewall có quyền gọi Kernel-level drop bằng Windows Firewall `netsh`).
2. Di chuyển vào thư mục:
   ```cmd
   cd /d "D:\MOD BUILD\FW\bin"
   ```
3. Khởi động Firewall:
   ```cmd
   firewall.exe
   ```
   Hoặc ghi đè trực tiếp tham số qua dòng lệnh:
   ```cmd
   firewall.exe -listen 0.0.0.0:9999 -backend 103.xxx.xxx.xxx:14445
   ```

---

## 4. Hướng Dẫn Chạy Trên Linux VPS (Ubuntu / Debian / CentOS)

### Bước 1: Copy file lên VPS
Dùng WinSCP / FileZilla / SCP để đẩy 3 file lên thư mục `/opt/firewall`:
- `firewall-linux-amd64`
- `config.txt`
- `whitelist.txt`

### Bước 2: Cấp quyền thực thi và chạy thử
```bash
cd /opt/firewall
chmod +x firewall-linux-amd64

# Chạy với quyền root (để kích hoạt iptables kernel blocking):
sudo ./firewall-linux-amd64
```

### Bước 3: Cài đặt làm Service tự khởi động (Systemd Service)
Tạo file service:
```bash
sudo nano /etc/systemd/system/game-firewall.service
```
Dán nội dung sau:
```ini
[Unit]
Description=Anti-DDoS TCP Proxy Firewall for Game Server
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/firewall
ExecStart=/opt/firewall/firewall-linux-amd64 -config /opt/firewall/config.txt
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Kích hoạt và chạy service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable game-firewall
sudo systemctl start game-firewall

# Xem log hoạt động thời gian thực:
sudo journalctl -u game-firewall -f
```

---

## 5. Tóm Tắt 8 Lớp Bảo Vệ & Tính Năng Chống DDoS

1. **Layer 1 (Access Control):** Whitelist/Blacklist hỗ trợ cả IP đơn và dải CIDR (`10.0.0.0/8`, `/24`), tự động hot-reload mỗi 60s không làm gián đoạn game.
2. **Layer 2 (Rate Limiting):** Phân chia quota kết nối giữa IP Whitelist (200 conns) và IP ngoài (5 conns, 3 conn/s, 50 gói/s).
3. **Layer 3 (Half-Open SYN Defense):** Đặt deadline 3 giây cho kết nối gửi gói tin đầu tiên; nếu chỉ mở TCP 3-way handshake rồi treo socket để làm nghẽn server (SYN Flood) $\rightarrow$ Đóng ngay lập tức và phạt điểm.
4. **Layer 4 (Attack Signature Engine):** 29 chữ ký tấn công chuyên sâu:
   - Chặn **Socket Ngoại** (SOCKS4, SOCKS4a, SOCKS5, HTTP CONNECT proxy, Shadowsocks).
   - Chặn tool flood (LOIC, HOIC, Slowloris, RUDY, MHDDoS, Hammer Head, Xerxes, Tor's Hammer).
   - Quét Entropy (chặn các luồng byte ngẫu nhiên rác hoặc uniform byte `0x00`, `0xFF`, `0x41`...).
5. **Layer 5 (Behavioral Analysis):** Cơ chế tích lũy điểm phạt: phạt lũy tiến từ 30s $\rightarrow$ 2 phút $\rightarrow$ 10 phút $\rightarrow$ 24 giờ $\rightarrow$ Đưa vào Blacklist vĩnh viễn.
6. **Layer 6 (Slowloris & Frame Validation):** Kiểm tra lượng byte tối thiểu và thông lượng gói tin.
7. **Layer 7 (Distributed & Subnet Cluster Detection):**
   - Khi phát hiện đợt tấn công từ nhiều IP botnet cùng dải: tự động khóa cả dải `/24` hoặc `/16`.
   - Chế độ Cluster Attack tự động drop các IP lạ trong thời gian đột biến.
8. **Layer 8 (Adaptive Throttling & Surge):** Tự động điều chỉnh trạng thái phòng thủ (`NORMAL` $\rightarrow$ `ELEVATED` $\rightarrow$ `CRITICAL`).
9. **Kernel-Level OS Dropping:**
   - Trên **Windows**: Tự động tạo rule trong `netsh advfirewall` để drop packet tại tầng network driver.
   - Trên **Linux**: Tự động chèn rule vào `iptables` để loại bỏ packet trước khi chạm vào user space.
## Lọc ingress bằng XDP & Chống TCP-Amp (SYN-ACK Reflection) trên Linux

XDP chạy trong đường nhận của driver ở chế độ native và loại gói trước khi đi qua Netfilter/conntrack. Bật theo từng NIC bằng cờ khởi động. Dùng Linux 5.15+ trên máy little-endian, quyền root và card mạng Ethernet có driver hỗ trợ native XDP. Nếu driver thiếu hỗ trợ, dùng `-xdp-generic` để lọc ở đường nhận chung của kernel.

```bash
ip -br link
sudo ./bin/optimize-vps.sh
sudo ./bin/firewall-linux-amd64 -config config.txt -xdp-interface eth0 \
  -xdp-udp-limits 27015:5000,1900:0 \
  -xdp-tcp-syn-limits 9999:1000
```

Khi `layer_tcpamp_enabled=true` (mặc định bật), Firewall tự động kích hoạt khiên chống các công cụ khuếch đại/phản xạ TCP (`tcpamp`, SYN-ACK reflection, SYN/RST flood, port scanner tốc độ cao):
- **XDP (Layer 0, trước `sk_buff` & `conntrack`):**
  - Chặn 100% gói `TCP SYN+ACK` giả nhắm vào mọi cổng lắng nghe được bảo vệ (`firewall_port`, `web_port`, và tất cả route đang bật), không phát sinh `RST` phản hồi và không tốn bảng `conntrack`.
  - Chặn toàn cục gói TCP dị dạng (header `< 20` byte, `doff < 5`, cờ `NULL`, `SYN+FIN`, `SYN+RST`, `FIN+RST`, `XMAS`, `FIN/PSH/URG` thiếu `ACK`).
  - Giới hạn tốc độ `SYN` theo từng cổng bảo vệ (`tcpamp_syn_limit_per_sec` hoặc `-xdp-tcp-syn-limits`), đồng thời giới hạn `SYN+ACK` (`tcpamp_synack_global_pps`) và `RST` (`tcpamp_rst_global_pps`) toàn cục nếu kẻ tấn công nhắm vào cổng ngẫu nhiên/ephemeral.
- **Linux Kernel (`iptables raw` + `mangle` + `sysctl` trong `optimize-vps.sh`):** Chạy tự động khi có quyền root (kể cả khi không gắn XDP) để chặn `SYN+ACK` vào cổng lắng nghe & cờ TCP dị dạng tại bảng `raw PREROUTING` trước conntrack, chặn gói `ctstate INVALID` tại `mangle PREROUTING`, và dùng `TCP_DEFER_ACCEPT` + `SO_LINGER=0` cho kết nối bị từ chối.

Thay `eth0` bằng NIC ingress và dùng cổng đích nhìn thấy trên NIC, trước DNAT. Ví dụ trên chia một ngân sách 5.000 gói/giây cho UDP cổng 27015 trên toàn NIC, cộng chung IPv4/IPv6 và mọi CPU. Mức `0` chặn datagram UDP của cổng 1900. Ngưỡng là tham số cấu hình, có thể điều chỉnh theo tải hợp lệ. Bỏ `-xdp-udp-limits` để chỉ dùng lớp drop IP/subnet và khiên TCP-Amp. XDP lọc dịch vụ UDP hiện có, không mở socket hay chuyển tiếp UDP. Fragment sau fragment đầu tiên đi tiếp xuống kernel vì không mang cổng đích. Lớp drop sớm giảm tải máy nhưng không giải phóng băng thông đã dùng trên đường truyền đến máy.

Khi `kernel_block_enabled=true`, các ban áp dụng qua kernel blocker được đồng bộ sang XDP. IP đơn dùng BPF hash map với tra cứu trung bình O(1), còn CIDR dùng LPM trie. Linux tiếp tục dùng `ipset` cho ban IPv4/IPv6 khi có, hoặc luật iptables/ip6tables khi không khởi tạo được set tương ứng. Các mục chỉ có trong file ACL vẫn được xử lý ở TCP proxy. Khi XDP gắn thất bại, tiến trình báo cảnh báo và lớp lọc XDP không chạy (lớp `iptables raw/mangle` vẫn hoạt động nếu có quyền root). Xem `system.xdp` trong JSON của `GET /api/overview` để biết chế độ đính kèm và tổng gói drop theo từng lý do (`banned`, `invalid_udp`, `udp_rate_limited`, `invalid_tcp`, `tcp_synack_dropped`, `tcp_syn_rate_limited`, `tcp_rst_rate_limited`).

Kiểm tra verifier và hành vi pass/drop trên Linux bằng `FIREWALL_TEST_XDP=1 sudo --preserve-env=FIREWALL_TEST_XDP "$(command -v go)" test -v ./pkg/kernel -run '^TestXDP(Packets|TCPAmpDefense|ConcurrentUDPBudget)$'`. Nếu chỉnh mã C, tạo lại object nhúng bằng `go generate ./pkg/kernel` với Clang hỗ trợ BPF.
