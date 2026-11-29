# Xetun — Linux System-Wide Proxy & Multi-Protocol Router

Lightweight Rust + `sing-box` desktop proxy manager and traffic router for Linux (KDE Plasma / GNOME), featuring a dual-color System Tray icon, per-application / domain / IP rules, and a 1,000-request RAM ring buffer.

## Features
- **Protocols**: VLESS (Reality, TLS, XTLS-Vision, WS, gRPC), VMess, Trojan, SSH, SOCKS4/5, HTTP/HTTPS.
- **URI Import**: Paste `vless://`, `vmess://`, `trojan://`, `ssh://`, `socks5://`, or `http://` links directly.
- **3 Operating Modes**:
  - `Direct`: Bypassed (`sing-box` stopped, system proxy cleared).
  - `Auto-Switch`: Priority routing by Linux App (`process_name`), Domain/Regex, IP/CIDR, or Port.
  - `Fixed Proxy`: Routes all traffic through one selected proxy.
- **Dual-Color System Tray Icon**:
  - **Outer Ring**: Unique color per proxy profile (enforced unique) or fixed Crimson (`#dc2626`) for Auto-Switch, Dark Gray for Direct.
  - **Inner Core**: Emerald (`#10b981`) when active, Muted Gray (`#52525b`) when Direct, Amber (`#f59e0b`) on error.
- **Zero-RAM Background UI**: Closing the settings window destroys the WebKitGTK child process while the Rust daemon + System Tray + `sing-box` keep running silently.
- **1,000-Request Ring Buffer**: Live request monitor stored strictly in RAM.

## Build & Run
```bash
cargo build --release
./target/release/xetun
# Or start directly minimized to system tray:
./target/release/xetun --minimized
```

### Enabling System-Wide TUN Mode (Optional, No Root GUI)
```bash
sudo setcap cap_net_admin,cap_net_bind_service=+ep /usr/bin/sing-box
```
