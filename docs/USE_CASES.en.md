# Choosing a network layout

[Русский](USE_CASES.md) · [Getting started](GETTING_STARTED.en.md) · [Debian packages by role](INSTALL_ROLES.md#english)

Which IP address should a site see when you connect? If one address works for everything, a single server is enough. If different sites need different exits, pick an entry your phone can reach reliably on both Wi-Fi and mobile data. Then connect the exits you need.

| Your situation | Start with | Check first |
| --- | --- | --- |
| One VPS | A profile connecting directly to that server | The site is accessible from the server |
| A public IP at home | A home entry and a remote exit | Port forwarding and home upload speed |
| Carrier-grade NAT or unreliable power at home | A domestic VPS and an exit abroad | Packet loss between servers and bandwidth charges |
| Services that require specific countries | One entry and multiple exits | Rules for each group and the result of an outage |

## Your first server

1. Install ARA on Debian. Choose a domain or IP address, port and certificate type. Save the full dashboard URL, username and password. If you use a local certificate, set up trust on your device.
2. Open the dashboard using the URL you saved. Under **Network**, enter the role, name, country, entry address and TLS hostname. Follow the [setup guide](GETTING_STARTED.en.md) to prepare the certificate, client listener and Edge configuration. Some steps require the console. Adding a node to the dashboard alone does not open a port.
3. Under **Access**, create a user and a subscription. Choose the expiry, data cap, device count and protocols. Open **Link and QR** and import the subscription into a compatible app.
4. Turn off Wi-Fi and connect from your phone. Visit the site, check the exit address and download a file. Confirm that the dashboard records usage for the right device.

**Direct to a node** is a VPN connection to that server. A **DIRECT** rule in the client app sends the request outside the tunnel. ARA never sees that request.

## A home entry and an exit in the Netherlands

Suppose local sites should see your home address, while a video service should see a Dutch IP. You need a Debian computer or VM at home, a **public IP** and a router that supports port forwarding. Port forwarding alone won't get you past carrier-grade NAT. A dynamic public address works if DNS stays up to date.

```mermaid
flowchart LR
  P["Phone"] --> R["Home router"] --> H["Debian entry"]
  H -->|Video| N["VPS in the Netherlands"]
  H -->|Local sites| L["Home internet"]
```

Set up the exit first. Give the home computer a fixed LAN address and forward the required TCP or UDP port to it. If the home server hosts the subscription, make the subscription HTTPS port reachable too. The admin dashboard can stay private.

Link the servers, select the video service preset and review its domains. Save the rules and apply them to Edge. Choose the home exit for other sites. Test both routes from outside your home network. Streaming on your phone sends data from home to you, so measure home upload speed too.

## Sharing access with friends and family

**Give each person a separate subscription with just the Server routing rules profile.** Say you turn on the VPN to watch a video, then open a banking app or order groceries. With the rules below, you can leave the VPN on. The video service sees the overseas exit, while Ozon, Samokat and your bank see a Russian IP address.

### Set up one profile

In this example, the entry server (Edge) is in Russia and is configured as the dashboard’s local entry. It has a Russian exit and a link to a second server abroad.

1. Under **Routes → Unmatched traffic**, set **Default route** to **Russia**. Send only selected services abroad. If others already use this entry, check how the change will affect them first.
2. Review rule order. The first match wins. If a broad rule sends a bank or retailer abroad, narrow the rule or add a more specific **Russia** rule above it. Include services on your carrier’s allowlist in this review.
3. Under **Route check**, enter a domain or IP address and port, then click **Test route**. Compare a local site with the video service. This previews the rules in the dashboard. Click **Save to Control Center**, review how many subscriptions are affected, confirm and then deploy the configuration to Edge.
4. Go to **Access → Issue a subscription**. Enter the username. Under **Configs in one subscription**, select only **Server routing rules** for your entry. Choose one connection method supported by the app. Leave fixed foreign exits and direct connections to foreign servers unchecked.
5. Click **Create subscription**. Send the link or QR code privately. After import, check which profile appears and try both services on Wi-Fi and mobile data.

<picture>
  <source media="(max-width: 700px)" srcset="screenshots/server-rules-017-mobile.en.png">
  <img src="screenshots/server-rules-017.en.png" width="100%" alt="One Server routing rules profile with VLESS over TCP and TLS selected">
</picture>

The example uses VLESS over TCP with TLS. If you need a backup protocol, add it to the same route. Your app may show another entry, but both will use the same rules. For a second phone belonging to the same person, create a [separate device link](DEVICE_LINKS_013.md).

**If the option is unavailable**, the dashboard may require a foreign exit profile for an entry managed by another panel. To issue the rules profile alone, open the dashboard that manages this entry locally.

### Why limit the choice?

A fixed foreign exit handles everything sent into that tunnel. A service that works locally can then see the overseas IP even though it never needed that route.

[RKS Global](https://rks.global/en/research/vpn-detection/) found that some Android apps can detect VPN use. We’re also concerned that the IP of a foreign exit could be reported for inclusion on a blocklist. [Amnezia’s investigation](https://amnezia.org/blog/hosting-issues-fall-2026-amnezia-investigation) discusses that hypothesis. We have no evidence that a specific retailer, bank or delivery service submitted our server addresses for blocking.

Apps may still detect a VPN on the phone. If the carrier allows only sites on its allowlist, the entry server itself may be unreachable. To send a request directly from the phone outside the tunnel, configure `DIRECT` in the client.

## A domestic VPS as the entry

![A phone or router connects to an entry in Russia. Video and music use the Dutch exit. Other sites use the local exit.](assets/routes.en.svg)

If your home network cannot accept incoming connections, put the entry on a VPS. The table shows three possible routes for an entry in Russia. Start with the first and offer the other two on request.

| Profile name | Route | When to use it |
| --- | --- | --- |
| Server routing rules | Phone → Russia → exit selected by rule | Everyday use |
| Netherlands via Russia | Phone → Russia → Netherlands | All traffic inside the tunnel needs the same exit |
| Netherlands direct | Phone → Netherlands | The foreign server has a client listener and a reliable direct connection |

You can give the second profile a lower monthly allowance and speed cap. Switching profiles preserves the user’s total usage. The administrator supplies the country label. Verify the actual exit IP with a request matching the rule.

## Both servers answer ping, yet sites time out

A phone connects to the entry and the exit still answers ping. The actual HTTPS request fails. Check the exit card. If one transport is down, an eligible alternative can take over. If the route between the hosts stops carrying the whole set, changing the client profile will not repair that route.

Prepare [emergency paths](EMERGENCY_PATHS.en.md) on both hosts while you have access. Automatic mode keeps ordinary traffic on the normal network and checks the alternatives in the background. After a switch, try a full download using the existing subscription and check the exit address. If the exit itself fails, use your separate policy for choosing another server.

## Mobile data

**How does your carrier count the data?** In December 2026, [Kommersant](https://www.kommersant.ru/doc/9183890) and [RBC](https://www.rbc.ru/technology_and_media/14/12/2026/6b1fb2eb514011a35229b852) covered a proposal for a monthly threshold of 50 GB of international mobile traffic in Russia. Both sources are in Russian. Check your own plan before choosing a route based on potential charges.

| Entry | Your phone connects to | The international leg runs |
| --- | --- | --- |
| Home in Russia | Your home address | From your home ISP to the remote exit |
| VPS in Russia | The domestic VPS address | Between hosting providers |
| Foreign server | A foreign address | From your phone to the server |

A carrier that classifies traffic by the first server’s IP may count a connection to a Russian entry as domestic. Other criteria may apply. Requests outside the tunnel and direct connections to a foreign server follow their own routes.

**Take a 1 GB download.** The phone receives about 1 GB plus overhead. With two servers, the file also travels between them. Check how both hosts bill outbound traffic. If your entry runs at home, include your home ISP’s terms.

1. Record your carrier’s and hosting provider’s usage figures. In ARA, open the device’s usage history.
2. Turn off Wi-Fi. Connect through the domestic entry and download a small file that the phone hasn’t cached.
3. Give both providers time to update their figures and compare all three readings. If the carrier shows only a total, you can’t tell which category it used.

If the price of traffic between the servers changes, review the profile limits before your next billing cycle. [ARA releases](https://github.com/ARA-VPN-Project/ARA-VPN/releases).

## Backup links and multiple exits

<picture>
  <source media="(max-width: 700px)" srcset="assets/hero-mobile.en.svg">
  <img src="assets/hero.en.svg" width="100%" alt="Choose a protocol to reach the Russian entry. Traffic exits locally or takes one of three links to the Netherlands. Hysteria2 is primary. Trojan and AnyTLS are on standby.">
</picture>

The two servers in this example have three links. **Edge selects one for new connections.** While Hysteria2 over UDP is healthy, both TCP links remain on standby. If the primary fails, Trojan is next in line, followed by AnyTLS. You set the order.

Compare AnyTLS over TCP and Hysteria2 over UDP between the same two servers. Try Trojan over TCP if you need a third option. Measure throughput both ways and latency under load. [Order the links based on your results](TRANSIT_NEXT.md#ordered-transport-alternatives). Multiple links to one server can handle a transport failure. A server outage requires another exit.

Under **Routes**, review the preset domains and rule order. Add the rules to the draft, save and use plan, apply and sync to deliver them to Edge. If the country matters, pin the exit and stop connections when it fails. For services that need continuity, choose an acceptable backup. Test new connections with one link down and then with the whole exit unavailable.

## Families and linked dashboards

Set the device limit on the subscription. Use **Add device** and give each device a separate QR code. You can then revoke a lost phone while the laptop stays connected. Copies of the same key are indistinguishable.

To use a node managed by another dashboard, send a one-time admin invitation and grant only the permissions needed. Publish the allowed nodes separately. Add the remote profile to a subscription in the primary dashboard and choose a name that tells the user which route it takes. The initial exchange and transport setup require console access.

Test connectivity, revocation, speed and quotas at the serving node. Distributed accounting needs a subscription owner that grants limited usage rights. Seeing a profile in the catalog confirms import. Transfer data to verify enforcement.

## When an administrator or agent handles setup

The owner specifies addresses, roles, ports and failure policies. The operator [reviews the plan](AGENT_QUICKSTART.md#english), makes a backup, configures the nodes and verifies connectivity, usage, revocation and recovery after a restart. The owner gets the dashboard URL and test results. Each user gets their own subscription link and a short description of the profiles.

Use the [public page](PUBLIC_PAGE.md#english) for a project description or instructions. Keep the dashboard address, subscription links and keys private.
