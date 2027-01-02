<p align="center">
  <img src="Assets/AppIcon-preview.png" width="128" alt="Icon">
</p>

<h1 align="center">Static Exit Manager</h1>

<p align="center"><a href="README.md">中文</a> | <b>English</b></p>

<p align="center">A static-IP exit manager for macOS: domestic (China) traffic goes direct, while overseas traffic is relayed through your proxy subscription and exits from your own static IP.<br>Ships with a built-in Mihomo core. No Clash Verge required.</p>

<p align="center">
  <a href="../../releases/latest"><b>⬇ Download the latest release</b></a>
</p>

## Screenshot

![Connection overview: current public exit, relay node, exit settings and static IP library](docs/screenshot.png)

> Subscription names and IP addresses in the screenshot are sample data. The app UI is in Chinese.

## What it does

Many services judge account risk by IP address, and switching IPs too often can trigger verification or even get accounts banned. Static Exit Manager keeps your overseas traffic leaving from the same static IP, without slowing down domestic sites:

- **Domestic traffic goes direct**: China sites and your LAN are not rerouted, so they stay fast.
- **Overseas traffic exits from your static IP**: overseas TCP traffic is relayed through a node from your subscription and leaves from your static IP (SOCKS5).
- **Verified exit**: every connection measures the real public exit IP and its location. The app shows "Connected" only after the static exit, the system TUN and DNS takeover have all been verified.

## Features

**Subscriptions and nodes**
- Accepts subscription URLs or Clash/Mihomo YAML files, and shows used traffic, total quota, expiry date and days remaining.
- Supports "Auto Select (Fastest Relay)" mode (primary subscription first with automatic fallback, plus clicking Recheck while connected switches to the lowest-latency relay node), as well as manual node selection and single-node or full-subscription latency tests. Switching nodes while connected reconnects and re-verifies the exit automatically.
- Can import the subscriptions and static exit from an existing Clash Verge setup in one step.

**Static IP library**
- Manage multiple static IPs: import a provider CSV or add them by hand. Passwords are stored in the macOS Keychain.
- Filter and sort by available / expiring soon / expired, with days remaining shown before expiry.
- When no static IP is selected, you can connect through a relay node alone.

**Exit settings**
- **Route domestic traffic through the static IP too**: everything except local and LAN traffic exits from the static IP.
- **Time zone follows the exit**: while connected, the system time zone matches the exit IP's location, and is restored when you disconnect.
- **Chrome language**: automatically matches Chrome's interface and web request languages to your verified exit IP's country/region, or pins a chosen language; applies automatically on the next Chrome restart without force-closing an active session, and can be reverted anytime.
- **Direct-connection allowlist**: listed domains (with * and ? wildcards), IPs and apps (including all their helper processes) always use your local network directly. Changes take effect immediately.
- **Relay-only exceptions**: a shared list across all static IPs (up to 128 domains, URL hosts, IPv4 addresses or aligned CIDRs) whose new connections bypass the static exit and leave through the current relay node without dropping existing connections.
- **Enterprise VPN gateways** use real IPv4 addresses resolved on the physical interface. Traffic to those IPs bypasses the TUN for every app.

**Hassle-free**
- Takes over system traffic and DNS only while connected, and fully restores them afterwards. Permanent system proxy and DNS settings are never changed.
- If a switch fails, the last working configuration is restored automatically.
- Built-in update check (one-click manual check in the toolbar, linked to GitHub Releases): automatically matches the installer for your Mac's architecture (Apple Silicon / Intel), previews Markdown release notes, downloads and verifies in the background with live progress while keeping your current connection active, and checks SHA-256, code signature, and architecture before switching when you click "重启使用新版本" (Restart to Use New Version).

## Requirements

- Mac with Apple Silicon (M-series) or Intel (x86_64) processor
- macOS 14 or later

Nothing else to install: no Python, Clash or other software is needed.

## Installation

1. Download the installer matching your Mac's chip (check Apple menu  → About This Mac) from [Releases](../../releases/latest):
   - Apple Silicon (M-series): `StaticExitManager-<version>-arm64.dmg`
   - Intel: `StaticExitManager-<version>-x86_64.dmg`
2. Open the dmg and drag the app into Applications.
3. If macOS says the developer cannot be verified the first time you open it, go to System Settings → Privacy & Security and click "Open Anyway" near the bottom of the page.
4. In the app, click "安装网络服务" (Install Network Service) and enter your login password once.

## Usage

1. Turn off other VPNs that take over the default route and disable the system proxy. For split-tunnel enterprise VPNs, see below.
2. Add a subscription, or import your Clash Verge configuration.
3. Add a static IP, choose a relay node and click Connect.
4. Disconnect releases everything the app took over. Closing the window does not disconnect, and the app does not connect automatically after a restart.

### Enterprise VPN gateways

Update the bundled network service when you can disconnect. In “出口设置 → 绕过 TUN · 企业 VPN”, enter one gateway hostname, IPv4 address or subnet per line. For `https://vpn.example.com:4433`, enter `vpn.example.com`. You can add up to eight gateway names with 32 distinct IPv4 addresses in total. Save and sign in to the VPN again.

Only exact gateway names receive real addresses. Subdomains and internal DNS keep their existing settings. Use dedicated gateways because other services sharing those IPs also bypass the static exit.

The service checks the DNS answers visible to applications and the routes to the gateway IPs. It uses the built-in private routes for RFC 1918 addresses; if your intranet resolves gateways inside `100.64.0.0/10`, add the corresponding IP or subnet in the configuration file explicitly. VPN sign-in and resource access still depend on the VPN client.

The service rechecks gateways on DNS expiry, a network change or wake once the physical network and TUN are ready, even if the relay is unavailable. Switching nodes or subscriptions preserves the current addresses. Choose “更新网关地址” at any time while connected or reconnect to use new addresses. DNS then returns only the new addresses. To protect existing tunnels, up to the 32 most recent previous public IPs keep bypassing the TUN until you remove their hostname or disconnect.

Applying changes while connected can interrupt downloads or SSH sessions. If verification fails, the running service restores the previous configuration and gateway addresses from memory. Disconnecting or restarting the service clears that snapshot.

## Privacy

- All data stays on your Mac, with no telemetry or cloud sync. Static IP passwords are stored in the macOS Keychain.
- To look up the exit location, the app sends only the public exit IP to [ipwho.is](https://ipwhois.io/). It never sends your subscriptions, accounts or passwords.

## Known limitations

- Overseas UDP and public IPv6 are blocked (except for allowlisted destinations) so they cannot bypass the static exit.
- Only Clash/Mihomo YAML subscriptions that contain a `proxies` list are supported.
- There is no kill switch if the connection drops.

## Build from source

This repository ships both Apple Silicon (`arm64`) and Intel (`x86_64`) Mihomo core archives (`vendor/mihomo-*.gz`). Building locally requires Xcode Command Line Tools and [uv](https://docs.astral.sh/uv/):

```zsh
# First time only: install standalone Python 3.12 for the current machine
uv python install 3.12

# Build for the current machine's architecture (arm64 or x86_64) and install to /Applications
./build.sh

# Package a DMG for the current architecture under dist/StaticExitManager-<version>-<arch>.dmg
./make_dmg.sh
```

- To install into a custom directory, run `./build.sh "$HOME/Applications"`.
- To cross-build for the other architecture, install its standalone Python first (`uv python install cpython-3.12-macos-<aarch64|x86_64>`), then run `ARCH=arm64|x86_64 ./make_dmg.sh`.

## Third-party components

[Mihomo](https://github.com/MetaCubeX/mihomo) (GPL-3.0), [Python](https://www.python.org/) (PSF License), [PyYAML](https://github.com/yaml/pyyaml) (MIT).

## Disclaimer

This project is for learning and personal network management only. Please comply with the laws and regulations where you live.
