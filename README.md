# Xetun — Multi-Protocol Proxy Manager & Smart Traffic Router

**Xetun** is a fast, lightweight, single-binary desktop proxy manager and per-application traffic router built with **Rust**, powered by **[sing-box](https://github.com/SagerNet/sing-box)** and **[WhiteDNS](https://github.com/WhiteDNS)** ([MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN)).

---

## ✨ Key Features

- **15+ Protocols Out of the Box**
  - **VLESS** (XTLS-Vision, Reality, TLS, WebSocket, gRPC, HTTPUpgrade)
  - **VMess**, **Trojan**, **Shadowsocks**, **AnyTLS**
  - **QUIC**: **Hysteria 2**, **Hysteria**, **TUIC v5**
  - **WireGuard** (including Cloudflare WARP reserved bytes & `.conf` import)
  - **DNS Tunneling**: **WhiteDNS** (`whitedns://`, `masterdns://`, `stormdns://`, `soar://`)
  - **Standard**: **SSH**, **SOCKS4 / SOCKS5** (`tg://socks`), **HTTP / HTTPS**
- **4 Operating Modes & Dynamic 3D Split-Cube Tray Icon**
  - **Off (Grey)**: Zero background proxy overhead; system proxy cleared.
  - **Proxy Ports (Green)**: Serves the local Mixed HTTP+SOCKS5 port (`127.0.0.1:10808`) and any enabled **Dedicated Local Ports** (`127.0.0.1:2080+`) without touching OS-wide routing.
  - **Auto-Switch Smart Router (Split Cube)**: Routes specific desktop apps (`chrome`, `firefox`, IDE language servers, CLI tools), domains, or IP/CIDRs to different proxies or Load Balancers simultaneously — with live right-half color feedback matching active proxy traffic. Supports both **System-Wide TUN** and **System Proxy** + simultaneous Mixed Port.
  - **Tunnel (Red)**: Strict full-system TUN routing through a single chosen config or Load Balancer.
- **Multi-Stream Load Balancers**
  - Automatic per-group Load Balancers (`⚡ Auto LB`) plus custom cross-group Load Balancers (`Round-Robin`, `Least Connections`, `URLTest`).
- **Dedicated Local Port per Config**
  - Bind any individual proxy to its own persistent `127.0.0.1:<port>` HTTP+SOCKS5 listener with a single inline checkbox.
- **Instant `Ctrl+V` Import & Subscription Groups**
  - Paste single/bulk URIs, Base64 lists, WireGuard configs, or subscription URLs directly anywhere in the window, complete with live traffic quota & expiration tracking.
- **Region-Aware Connectivity Testing**
  - Built-in real HTTP/TLS probes for **Cloudflare**, **Google**, **Google Gemini** (detects geo-blocks & HTTP 403/451 restrictions accurately), **GitHub**, plus custom test targets.
- **Zero-RAM Background Architecture & Single-Binary Self-Healing Engine**
  - Closing the window frees the WebView process completely while the lightweight Rust daemon + System Tray + `sing-box` keep running silently.
  - Embedded engines are stored in a locked, owner-only runtime directory (`0500`) and verified automatically on startup.
- **Theme Studio & In-App Self-Updater**
  - Built-in presets (`Emerald`, `Ocean`, `Cobalt`, `Amethyst`, `Crimson`) with Dark/Light/OS sync, custom palette builder, JSON backup/restore, and streaming GitHub Release updates.

---

## 🚀 Installation & Build

### Download Prebuilt Releases
Download the installer or portable binary for your OS from the [**Releases**](https://github.com/itsonyx24/xetun/releases) page:

- **Ubuntu (22.04 / 24.04), Linux Mint (21 / 22), Debian 12, Pop!_OS**:
  Download `xetun_<version>_amd64.deb` and install via double-click or:
  ```bash
  sudo apt install ./xetun_*_amd64.deb
  ```
- **Arch, Manjaro, Fedora & Other Linux Distros (Portable)**:
  Download `xetun-linux-x86_64`:
  ```bash
  chmod +x xetun-linux-x86_64
  ./xetun-linux-x86_64
  ```
- **Windows 10 & Windows 11 (x64)**:
  - **Installer**: Download and run `xetun-windows-x64-setup.exe`
  - **Portable**: Download and run `xetun-windows-x64.exe` directly *(run as Administrator only when using TUN mode; System Proxy & Proxy Ports work without admin rights)*

*(In-app updates can be checked and installed directly from **Settings ▾ → Check for Updates** on both Linux and Windows.)*

### Build from Source (Linux)

Install WebKitGTK & AppIndicator development headers:

```bash
# Ubuntu / Linux Mint / Debian
sudo apt update && sudo apt install -y \
  build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev \
  libayatana-appindicator3-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev

# Build optimized single binary
cargo build --release
./target/release/xetun
```

Start minimized directly in the System Tray:

```bash
./target/release/xetun --minimized
```

---

## 🙏 Credits & Acknowledgements

Xetun stands on the shoulders of outstanding open-source networking engines:

- **[sing-box](https://github.com/SagerNet/sing-box)** — Universal proxy platform powering Xetun's multi-protocol core, TUN stack, and rule router.
- **[WhiteDNS](https://github.com/WhiteDNS)** ([WhiteDNS-Desktop](https://github.com/WhiteDNS/WhiteDNS-Desktop)) & **[MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN)** (by Amin Mahmoudi / [@masterking32](https://github.com/masterking32)) — High-resilience DNS tunneling protocol and client engine integrated for restricted networks.

---

## 📄 License

This project is open-source software licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see the [LICENSE](LICENSE) file for details. Bundled MasterDNS client components retain their original MIT license ([bundled/MasterDNS-LICENSE.txt](bundled/MasterDNS-LICENSE.txt)).
