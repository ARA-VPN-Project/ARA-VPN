<picture>
  <source media="(max-width: 700px)" srcset="docs/assets/hero-mobile.en.svg">
  <img src="docs/assets/hero.en.svg" width="100%" alt="Choose a protocol to reach the Russian entry. Traffic exits locally or takes one of three links to the Netherlands. Hysteria2 is primary. Trojan and AnyTLS are on standby.">
</picture>

<h1 align="center">ARA VPN</h1>
<p align="center"><strong>Run your own VPN to reach blocked services</strong><br>One subscription for your phone and router. A separate route for each service.</p>

<p align="center">
<a href="docs/RELEASE_NOTES_0.1.7.md#english"><img alt="ARA VPN release 0.1.7" src="https://img.shields.io/badge/release-v0.1.7-2563eb?style=flat-square"></a>
<a href="https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/verify.yml"><img alt="CI" src="https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/verify.yml/badge.svg"></a>
<a href="LICENSE"><img alt="AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-16866d?style=flat-square"></a>
<a href="docs/GETTING_STARTED.en.md"><img alt="Debian native" src="https://img.shields.io/badge/platform-Debian-a81d33?style=flat-square"></a>
<a href="docs/RELEASE_0.1.7.en.md"><img alt="amd64: Intel and AMD 64-bit" src="https://img.shields.io/badge/amd64-Intel_%2F_AMD_64--bit-2563eb?style=flat-square"></a>
<a href="docs/RELEASE_0.1.7.en.md"><img alt="Debian armhf (ARMv7)" src="https://img.shields.io/badge/ARMv7-armhf-136e68?style=flat-square"></a>
<a href="docs/RELEASE_0.1.7.en.md"><img alt="Debian arm64" src="https://img.shields.io/badge/ARM64-arm64-136e68?style=flat-square"></a>
</p>

<p align="center"><a href="#install">Install</a> · <a href="docs/USE_CASES.en.md">Use cases</a> · <a href="#mobile-data-and-the-50-gb-proposal">Mobile data</a> · <a href="#inside-the-dashboard">Screenshots</a> · <a href="docs/RELEASE_0.1.7.en.md">Upgrade</a> · <a href="README.md">Русский</a></p>

Start a video on your phone during your commute and finish it on your TV at home. Both devices can reach the video service through a server in the Netherlands. If you route local traffic through an exit at home, local sites see your home IP. If you use a VPS for that exit, they see the server’s IP. When the video service adds a domain, update the rule once on the server. Everyone keeps the same subscription link.

**ARA VPN** brings entry points, exits and subscriptions into one dashboard. You run the servers and decide where each route begins, which services use a remote exit and what happens when a link fails.

## How traffic reaches a site

**1. Device → entry in Russia.** The user chooses a profile from the subscription. Here the phone connects using VLESS over TCP with TLS. Other enabled options, such as Hysteria2, are available in the app.

**2. Entry → website.** With the Server rules profile, Edge checks each destination against your rules. In this example, video and music use the exit in the Netherlands. Other sites see a Russian IP address.

**3. Entry → remote exit.** The servers share three links. Edge selects one for new connections. The primary in this example is Hysteria2 over UDP. If it fails, Trojan is next, then AnyTLS, both over TCP. You set the order independently of the protocol on the phone.

[Full diagram](docs/assets/hero.en.svg) · [Phone layout](docs/assets/hero-mobile.en.svg) · [Protocols by link](docs/PROTOCOLS.en.md)

| Setup | What you need | What to check |
| --- | --- | --- |
| Single server | A Debian VPS with a reachable port | A good first setup. Sites see this server’s address |
| Home entry | A home server and a VPS abroad | A **public IP** and port forwarding. Forwarding alone won't work behind carrier-grade NAT. Home upload speed affects playback on the road |
| Entry on a domestic VPS | A domestic and a foreign server | Compare latency between the servers and check both providers’ bandwidth allowances. No changes to your home router |
| Family or small team | A dashboard and individual accounts | Track usage per user and revoke a lost device separately |

## Mobile data and the 50 GB proposal

With an entry in Russia, your phone connects to a Russian address. The entry server makes a separate connection abroad for selected destinations. A direct profile connects your phone to the foreign server instead.

A carrier that classifies traffic solely by the first server’s IP address may count the first leg as domestic. **The transfer still uses mobile data.** Your carrier defines the billing rules. Your home ISP and VPS provider may also have separate caps.

As of 18 December 2026, [the proposed 50 GB monthly threshold](https://www.kommersant.ru/doc/9183890) was still under discussion in Russia. [The ministry’s response to RBC](https://www.rbc.ru/technology_and_media/14/12/2026/6b1fb2eb514011a35229b852) did not confirm a mandatory start on 1 January 2027. [Compare routes and check your plan](docs/USE_CASES.en.md#mobile-data).

## One link, several profiles

Offer **Server rules** for everyday use and **Via the Netherlands** for all traffic that enters the tunnel. Set a lower speed or data cap on the second profile. The user’s overall allowance applies to both.

Choose the protocols enabled on your entry that the client app supports. Options include VLESS over TCP or WebSocket with TLS, VLESS REALITY, Trojan, Hysteria2 and AnyTLS.

![Protocols and profiles in one subscription](docs/screenshots/protocols-013.png)

## When the exit answers ping but sites stop loading

A phone may still reach your entry while the entry has lost its path to the exit. In **Overview**, check which protocol is carrying traffic and which route it takes.

**If one protocol fails**, Edge can try the next one. Configure [more than one transport](docs/TRANSIT_NEXT.md#english) on each link. Include both TCP and UDP where possible and test them on your own servers.

**If all eligible transports fail**, an optional [emergency path](docs/EMERGENCY_PATHS.en.md) can carry those same connections over WireGuard through IPIP or GRE. In automatic mode, the ordinary network has priority. The standby paths stay ready. ARA checks for recovery before moving back. Your users keep their subscription links. Some sessions may reconnect.

<picture>
  <source media="(max-width: 700px)" srcset="docs/screenshots/paths-mobile-017.en.png">
  <img src="docs/screenshots/paths-017.en.png" width="100%" alt="Demo exit with Trojan active, Hysteria2 and VLESS available, and two standby paths ready">
</picture>

Both servers must support the selected IP protocols. If the exit server goes offline, you need a second exit or a rule that stops those connections. You choose whether traffic may change countries.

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

**0.1.7** adds optional emergency paths and improves Hysteria2 transfers when a route changes to a smaller MTU. To use the new Hysteria2 settings on an existing link, regenerate the transport configuration for both ends. Installing packages preserves your existing files.

Back up the database, keys and configuration. Allow for a brief interruption. Upgrade one server at a time, starting with the exit. Test an existing subscription before moving on.

[Upgrade and recovery](docs/RELEASE_0.1.7.en.md) · [Signed update channel](docs/UPDATE_CHANNEL.md#english) · [Release verification](docs/PUBLICATION.md#english)

## Inside the dashboard

Compare traffic peaks with latency and check which link carried traffic at the time. The screenshots use a sample network and show the Russian interface.

![Traffic and latency by node](docs/screenshots/overview-013.png)

<table>
<tr><td width="50%"><strong>Service presets</strong><br>Review the domains in each group and select an exit.</td><td width="50%"><strong>Subscription profiles</strong><br>Offer a fixed exit alongside the default routing rules.</td></tr>
<tr><td><img src="docs/screenshots/presets-desktop.png" alt="Service groups in ARA VPN"></td><td><img src="docs/screenshots/subscription-desktop.png" alt="Fixed and rule-based profiles"></td></tr>
<tr><td><strong>Routing rules</strong><br>Match a domain, network or port and choose an action.</td><td><strong>Public page</strong><br>Set the page visitors see and keep the sign-in URL private.</td></tr>
<tr><td><img src="docs/screenshots/rule-editor-desktop.png" alt="Rule editor"></td><td><img src="docs/screenshots/start-page-settings-desktop.png" alt="Public page settings"></td></tr>
</table>

[Full gallery, including mobile views](docs/SCREENSHOTS.en.md)

## License and feedback

ARA VPN is licensed under [AGPL-3.0-or-later](LICENSE). sing-box and other components have their own terms. [Notices](NOTICE) · [Dependency sources](SOURCES.md)

When [reporting an issue](https://github.com/ARA-VPN-Project/ARA-VPN/issues), include your ARA and client versions, network type and the step that failed. Remove dashboard URLs, keys, QR codes and subscription links.

If you’ve found ARA VPN useful, I’d appreciate a star on GitHub.

By [Viacheslav Fomenko](https://github.com/viacheslav-fomenko) · [Other projects](https://github.com/viacheslav-fomenko#choose-a-project).
