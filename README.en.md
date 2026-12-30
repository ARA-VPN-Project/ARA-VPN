<picture>
  <source media="(max-width: 700px)" srcset="docs/assets/hero-mobile.en.svg">
  <img src="docs/assets/hero.en.svg" width="100%" alt="Choose a protocol to reach the Russian entry. Traffic exits locally or takes one of three links to the Netherlands. Hysteria2 is primary. Trojan and AnyTLS are on standby.">
</picture>

<h1 align="center">ARA VPN</h1>
<p align="center"><strong>Run your own VPN to reach blocked services</strong><br>Choose which sites use a different exit. Apply the same rules to your phone and home router.</p>

<p align="center">
<a href="docs/RELEASE_NOTES_0.1.7.md#english"><img alt="ARA VPN release 0.1.7" src="https://img.shields.io/badge/release-v0.1.7-2563eb?style=flat-square"></a>
<a href="https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/verify.yml"><img alt="CI" src="https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/verify.yml/badge.svg"></a>
<a href="LICENSE"><img alt="AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-16866d?style=flat-square"></a>
<a href="docs/GETTING_STARTED.en.md"><img alt="Debian native" src="https://img.shields.io/badge/platform-Debian-a81d33?style=flat-square"></a>
<a href="docs/RELEASE_0.1.7.en.md"><img alt="amd64: Intel and AMD 64-bit" src="https://img.shields.io/badge/amd64-Intel_%2F_AMD_64--bit-2563eb?style=flat-square"></a>
<a href="docs/RELEASE_0.1.7.en.md"><img alt="Debian armhf (ARMv7)" src="https://img.shields.io/badge/ARMv7-armhf-136e68?style=flat-square"></a>
<a href="docs/RELEASE_0.1.7.en.md"><img alt="Debian arm64" src="https://img.shields.io/badge/ARM64-arm64-136e68?style=flat-square"></a>
</p>

<p align="center"><a href="#install">Install</a> · <a href="docs/USE_CASES.en.md">Use cases</a> · <a href="#mobile-data-and-the-50-gb-proposal">Mobile data</a> · <a href="#inside-the-dashboard">Screenshots</a> · <a href="docs/RELEASE_0.1.7.en.md">Upgrade</a> · <a href="https://ara-vpn-project.github.io/ARA-VPN/#en">Downloads</a> · <a href="README.md">Русский</a></p>

**ARA VPN** brings your servers together in one dashboard. You can stream video through a server in the Netherlands while local sites see your home IP address. A single subscription covers your phone and home router.

When your streaming service adds a domain, edit the rule in the dashboard and apply it to the entry server. It applies to the TV on your home network and your phone on the road. Both devices keep their existing subscription link.

## How traffic reaches a site

**1. Your phone connects to the entry server.** In the diagram, the entry is in Russia and the phone uses VLESS over TCP with TLS. You can offer other options, such as Hysteria2, in the same subscription.

**2. The entry server picks a route.** With the **Server routing rules** profile, the entry server (Edge) checks the destination of each new connection. In this example, music and video use an exit in the Netherlands. Other sites see a Russian IP address.

**3. Edge uses one of three links to the exit.** Here it tries Hysteria2 over UDP first, then Trojan and AnyTLS over TCP. You set the order. The phone keeps using VLESS even when the link between the two servers changes.

[Full diagram](docs/assets/hero.en.svg) · [Phone layout](docs/assets/hero-mobile.en.svg) · [Protocols by link](docs/PROTOCOLS.en.md)

| Setup | What you need | What to check |
| --- | --- | --- |
| Single server | A Debian VPS with a reachable port | A good first setup. Sites see this server’s address |
| Home entry | A home server and a VPS abroad | A **public IP** and port forwarding. Forwarding alone won't work behind carrier-grade NAT. Home upload speed affects playback on the road |
| Entry on a domestic VPS | A domestic and a foreign server | Compare latency between the servers and check both providers’ bandwidth allowances. No changes to your home router |
| Family or small team | A dashboard and individual accounts | Track usage per user and revoke a lost device separately |

## Mobile data and the 50 GB proposal

**What does a carrier see if your entry is in Russia?** Your phone opens a connection to a Russian IP address. For the sites you select, the entry server opens a separate connection to the exit abroad.

**The transfer still uses mobile data.** Download a 1 GB file and your phone receives roughly 1 GB plus overhead. Your carrier decides how to classify that traffic. Your hosting providers may also meter the transfer between servers.

In December 2026, [Kommersant](https://www.kommersant.ru/doc/9183890) and [RBC](https://www.rbc.ru/technology_and_media/14/12/2026/6b1fb2eb514011a35229b852) reported on a proposed 50 GB monthly threshold for international mobile traffic in Russia. Your own plan determines what you pay. [Compare your carrier’s usage figures with your host’s](docs/USE_CASES.en.md#mobile-data).

## One link, several profiles

**For friends and family, we recommend a separate subscription for each person with just the Server routing rules profile.** In this example, Russia is the default exit. Only selected services go abroad. Someone watching a video can open a banking app, Ozon or Samokat without switching VPN profiles.

This exposes the overseas exit IP to fewer services. [One hypothesis](https://amnezia.org/blog/hosting-issues-fall-2026-amnezia-investigation) is that these addresses may be reported for blocking. We have no evidence that any particular company submits them. [Set up a single profile and review the evidence](docs/USE_CASES.en.md#sharing-access-with-friends-and-family).

Offer **Via the Netherlands** separately to people who need the same exit for everything in the tunnel. It can have its own speed and data limits. The account’s overall allowance applies to every profile.

Choose the protocols enabled on your entry that the client app supports. Options include VLESS over TCP or WebSocket with TLS, VLESS REALITY, Trojan, Hysteria2 and AnyTLS.

![Protocols and profiles in one subscription](docs/screenshots/protocols-013.png)

## When the exit answers ping but sites stop loading

Start with **Overview**. Your phone may still reach the entry even if the entry has lost its connection to the exit. Each exit card shows the active protocol, the current route and the round-trip time for each path.

**If one protocol fails**, Edge can try [the next one in your list](docs/TRANSIT_NEXT.md#ordered-transport-alternatives). Include both TCP and UDP where possible. Measure throughput and latency between your servers before choosing a primary link.

**If all eligible links fail**, ARA can use [two standby paths](docs/EMERGENCY_PATHS.en.md) with WireGuard over IPIP or GRE. In automatic mode it checks both paths while ordinary traffic flows. Once the ordinary route is stable again, ARA tries to switch back. Some sessions may reconnect. Subscription links stay the same.

<picture>
  <source media="(max-width: 700px)" srcset="docs/screenshots/paths-mobile-017.en.png">
  <img src="docs/screenshots/paths-017.en.png" width="100%" alt="Demo exit with Trojan active, Hysteria2 and VLESS available, and two standby paths ready">
</picture>

Both paths depend on network support for the selected IP protocols and lead to the same exit. If that server goes offline, you’ll need a second exit. For sites that must stay in one country, you can block connections when their assigned exit fails.

## Install

Start with a clean **Debian 13** host running systemd. You'll need administrator access, curl, OpenSSL and iproute2. The installer selects amd64, arm64 or armhf (ARMv7) packages. Run `dpkg --print-architecture` to check your host.

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ARA-VPN-Project/ARA-VPN/main/install.sh | sudo sh
```

1. Choose a domain or IP address, port and certificate type. Save the full dashboard URL, username and password. Public subscription links need a reachable address and a certificate your phone trusts.
2. For a two-server setup, [configure the exit and link it to your entry](docs/INSTALL_ROLES.md#english). Check ports and protocols under **Network**.
3. Create a user and subscription under **Access**. Import the link into the client app.
4. Open two sites that use different routes. Verify the exit address, download a file and test a new connection with the primary link unavailable.

<details><summary>Preview the installation without changing your system</summary>

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/ARA-VPN-Project/ARA-VPN/main/install.sh \
  -o ara-install.sh
sh ara-install.sh server --check
```

Inspect the downloaded script first. Keep `--check` to preview the plan.
</details>

[Getting started](docs/GETTING_STARTED.en.md) · [Deployment examples](docs/USE_CASES.en.md) · [Edge listeners and CLI](docs/INGRESS_CLI.md#english) · [Automation](docs/AGENT_QUICKSTART.md#english)

## Upgrade an existing server

**Version 0.1.7** adds two optional standby paths to the same exit. It also fixes a Hysteria2 transfer stall when switching to a route with a smaller MTU. The installer preserves existing settings. To apply the fix to an existing link, [regenerate the Hysteria2 configuration at both ends](docs/EMERGENCY_PATHS.en.md#checking-hysteria2-after-a-route-change).

Back up your database, keys and configuration. Allow for a brief interruption. Upgrade one exit at a time, then the entry. After each step, open a site with an existing subscription and check the exit address.

[Upgrade and recovery](docs/RELEASE_0.1.7.en.md) · [Download a fresh ZIP](https://ara-vpn-project.github.io/ARA-VPN/#en) · [ZIP expiry](docs/UPDATE_CHANNEL.md#english) · [Verify the release](docs/PUBLICATION.md#english)

## Inside the dashboard

Check the traffic and latency charts side by side to see whether a slowdown coincided with a traffic spike. The gallery shows a sample network. Some screenshots use the Russian interface.

![Traffic and latency by node](docs/screenshots/overview-013.png)

<table>
<tr><td width="50%"><strong>Service presets</strong><br>Review the domains in each group and select an exit.</td><td width="50%"><strong>Subscription profiles</strong><br>Offer a fixed exit alongside the default routing rules.</td></tr>
<tr><td><img src="docs/screenshots/presets-desktop.png" alt="Service groups in ARA VPN"></td><td><img src="docs/screenshots/subscription-desktop.png" alt="Fixed and rule-based profiles"></td></tr>
<tr><td><strong>Routing rules</strong><br>Match a domain, network or port and choose an action.</td><td><strong>Public page</strong><br>Set the page visitors see and keep the sign-in URL private.</td></tr>
<tr><td><img src="docs/screenshots/rule-editor-desktop.png" alt="Rule editor"></td><td><img src="docs/screenshots/start-page-settings-desktop.png" alt="Public page settings"></td></tr>
</table>

[Full gallery, including mobile views](docs/SCREENSHOTS.en.md)

## License and feedback

ARA VPN is licensed under [AGPL-3.0-or-later](LICENSE). See the [license guide](docs/LICENSE_REVIEW.md#english) for sing-box and third-party components. [Package contents](docs/SBOM.md#english) · [Source archives](SOURCES.md) · [Notices](NOTICE)

When [reporting an issue](https://github.com/ARA-VPN-Project/ARA-VPN/issues), include your ARA and client versions, network type and the step that failed. Remove dashboard URLs, keys, QR codes and subscription links.

If you’ve found ARA VPN useful, I’d appreciate a star on GitHub.

By [Viacheslav Fomenko](https://github.com/viacheslav-fomenko) · [Other projects](https://github.com/viacheslav-fomenko#choose-a-project).
