<p align="center"><img src="docs/assets/hero.svg" width="1120" alt="ARA VPN, a self-hosted network with an entry point and multiple exits"></p>

<h1 align="center">ARA VPN</h1>
<p align="center"><strong>Run your own VPN to reach blocked sites</strong><br>Choose a route for each service and decide what happens when the connection drops.</p>

<p align="center">
<a href="docs/RELEASE_NOTES_0.1.5.md"><img alt="ARA VPN source 0.1.5" src="https://img.shields.io/badge/source-v0.1.5-2563eb?style=flat-square"></a>
<a href="https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/verify.yml"><img alt="CI" src="https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/verify.yml/badge.svg"></a>
<a href="LICENSE"><img alt="AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-16866d?style=flat-square"></a>
<a href="docs/GETTING_STARTED.md"><img alt="Debian native" src="https://img.shields.io/badge/platform-Debian-a81d33?style=flat-square"></a>
<a href="docs/RELEASE_0.1.5.md"><img alt="amd64: Intel and AMD 64-bit" src="https://img.shields.io/badge/amd64-Intel_%2F_AMD_64--bit-2563eb?style=flat-square"></a>
<a href="docs/RELEASE_0.1.5.md"><img alt="Debian armhf (ARMv7)" src="https://img.shields.io/badge/ARMv7-armhf-136e68?style=flat-square"></a>
<a href="docs/RELEASE_0.1.5.md"><img alt="Debian arm64" src="https://img.shields.io/badge/ARM64-arm64-136e68?style=flat-square"></a>
</p>

[Русский](README.md) · [Install](#install) · [Release notes](docs/RELEASE_0.1.5.md) · [Screenshots](docs/SCREENSHOTS.md)

ARA VPN helps you reach blocked services through servers you control. Choose an exit for each service, issue subscriptions and monitor both legs of the route. If a provider stops passing UDP between two servers, new connections can use a standby TCP channel to the same exit. Users keep their subscription links.

![Client listeners and an automatic backup connection](docs/screenshots/network-013.png)

## Two paths to the same exit

Start with two servers. Your phone connects to the entry point. The entry server sends selected sites through the exit you choose. Give the servers two ways to reach each other, for example Hysteria2 over UDP and Trojan over TCP. If UDP becomes unavailable, new connections can use the TCP path. Try AnyTLS as a third option and measure each path in both directions before choosing an order.

All three paths can fail together if the exit itself goes offline. Add an independent exit for that case, or block the affected traffic if it must stay in the chosen country. Client-side DIRECT rules apply on the device.

## What to build

- **One VPS** gives your first device a direct VPN connection.
- **Two VPSs** let you keep an entry point nearby and choose a different exit for specific services.
- **A home entry and a rented exit** require a reachable public IP at home and a router that can forward the required TCP and UDP ports. Port forwarding alone cannot get through carrier-grade NAT.
- **A family or team network** can give each device its own access. Revoke a lost phone while keeping a laptop online.

Put two profiles in one subscription, one for service rules and one for a fixed exit. Set a separate speed and data allowance for each. The user's overall limit applies across profiles. Available choices include VLESS over TCP or WebSocket with TLS, VLESS REALITY, Trojan, Hysteria2 and AnyTLS. Check support in your client first.

![Choosing protocols for a subscription](docs/screenshots/protocols-013.png)

## Install

For a fresh Debian 13 (amd64, arm64, armhf) server with systemd, curl, OpenSSL and iproute2, run the following command as an administrator.

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ARA-VPN-Project/ARA-VPN/main/install.sh | sudo sh
```

For a preview without installation, save the launcher and explicitly pass `--check`. Omitting `sudo` alone does not select preview mode.

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/ARA-VPN-Project/ARA-VPN/main/install.sh \
  -o ara-install.sh
sh ara-install.sh server --check
```

The wizard asks for a domain or IP, port and certificate. Save the private login URL and credentials. Clients must be able to reach the subscription URL and trust its certificate. Set up your exit before linking it to the entry server. [Role guide](docs/INSTALL_ROLES.md) · [First hour](docs/QUICK_START_013.md)

Test one device first. Confirm the exit IP, load two sites that should take different routes, then check what happens to a new connection during a failure. The charts below use demo data.

![Monitoring a link](docs/screenshots/overview-013.png)

## Upgrading an existing node

Back up your database, keys and configuration. Verify the [signed release files](docs/PUBLICATION.md), update the installed components together on each host and check an existing subscription before moving on. The command above is for fresh installations. [Upgrade guide](docs/RELEASE_0.1.5.md) · [Ingress CLI](docs/INGRESS_CLI.md)

**Missed a release?** With 0.1.5, publishers can enable an [update channel](docs/UPDATE_CHANNEL.md) that signs a fresh timestamp every six hours. You can still select a supported release a month later. Its Debian packages stay identical. You decide when to install them and restart services.

The installer uses the published version pinned in `install.sh`. It selects the packages for Debian amd64, arm64 or armhf (ARMv7). Check your architecture with `dpkg --print-architecture`.

## License and feedback

ARA VPN is licensed under [AGPL-3.0-or-later](LICENSE). Dependencies retain their own licenses. [Notices](NOTICE) · [Source archives](SOURCES.md)

[Report an issue](https://github.com/ARA-VPN-Project/ARA-VPN/issues) with your client and server versions and the step that failed. Remove credentials, subscription links, QR codes and private addresses first.

Maintained by [Viacheslav Fomenko](https://github.com/viacheslav-fomenko) · [More projects](https://github.com/viacheslav-fomenko#choose-a-project).
