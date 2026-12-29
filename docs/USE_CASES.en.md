# Choosing a network layout

[Русский](USE_CASES.md) · [Getting started](GETTING_STARTED.en.md) · [Debian packages by role](INSTALL_ROLES.md#english)

Start with two questions. Which server can your phone reach reliably? Which IP address should each site see? If a single address works for everything, one server is enough. If different sites need different exits, put an entry close to your users and link it to one or more remote exits.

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

## A domestic VPS as the entry

![A phone or router connects to an entry in Russia. Video and music use the Dutch exit. Other sites use the local exit.](assets/routes.en.svg)

If your home network cannot accept incoming connections, put the entry on a VPS. Here are three profiles for a setup with an entry in Russia. Offer only the routes your users need.

| Profile name | Route | When to use it |
| --- | --- | --- |
| Server rules | Phone → Russia → exit selected by rule | Everyday use |
| Netherlands via Russia | Phone → Russia → Netherlands | All traffic inside the tunnel needs the same exit |
| Netherlands direct | Phone → Netherlands | The foreign server has a client listener and a reliable direct connection |

You can give the second profile a lower monthly allowance and speed cap. Switching profiles preserves the user’s total usage. The administrator supplies the country label. Verify the actual exit IP with a request matching the rule.

## Both servers answer ping, yet sites time out

A phone connects to the entry and the exit still answers ping. The actual HTTPS request fails. Check the exit card. If one transport is down, an eligible alternative can take over. If the route between the hosts stops carrying the whole set, changing the client profile will not repair that route.

Prepare [emergency paths](EMERGENCY_PATHS.en.md) on both hosts while you have access. Automatic mode keeps ordinary traffic on the normal network and checks the alternatives in the background. After a switch, try a full download using the existing subscription and check the exit address. If the exit itself fails, use your separate policy for choosing another server.

## Mobile data

**What would a 50 GB threshold mean?** As of 18 December 2026, Russia was [discussing a surcharge on international mobile data above 50 GB a month](https://www.kommersant.ru/doc/9183890). [The ministry’s response to RBC](https://www.rbc.ru/technology_and_media/14/12/2026/6b1fb2eb514011a35229b852) did not confirm a mandatory start on 1 January 2027. Both sources are in Russian. Check your carrier’s published terms before budgeting for any change.

| Entry | Your phone connects to | The international leg runs |
| --- | --- | --- |
| Home in Russia | Your home address | From your home ISP to the remote exit |
| VPS in Russia | The domestic VPS address | Between hosting providers |
| Foreign server | A foreign address | From your phone to the server |

A carrier that classifies traffic solely by the first server’s IP may treat the Russian entry as domestic. **There is no guarantee of an exemption.** The carrier may use other criteria. Traffic outside the tunnel and a profile connecting directly abroad follow separate routes.

For example, downloading a 1 GB file through two servers still delivers roughly 1 GB plus overhead to the phone. The servers also transfer the data between them. A VPS plan may meter outbound traffic or charge for usage beyond a monthly allowance. Check both plans, including your home ISP if applicable. If hosting terms change, review profile caps before the next billing cycle.

**Check actual usage.** Record the counters from your carrier and host. On mobile data, download a small uncached file through the domestic entry. Allow time for billing statistics to update, then compare the results with device usage in ARA. An aggregate counter alone cannot tell you which category the carrier used. Follow your plan terms and [ARA releases](https://github.com/ARA-VPN-Project/ARA-VPN/releases). Your provider determines the bill.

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
