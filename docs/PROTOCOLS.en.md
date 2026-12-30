# Choosing a protocol in ARA VPN 0.1.7

[Русский](PROTOCOLS.md) · [First installation](GETTING_STARTED.en.md) · [Network diagram](assets/hero.en.svg)

Your phone can reach the entry over VLESS with WebSocket while the two servers use Hysteria2. If UDP stops working between the servers, Edge can try Trojan over TCP. The phone keeps using the same profile and subscription link.

| Connection | Options | Where to configure it |
| --- | --- | --- |
| Device to Edge | VLESS over TCP or WebSocket with TLS, VLESS REALITY, Trojan, Hysteria2 or AnyTLS | [Client listeners](INGRESS_CLI.md#english) and [subscription profiles](SUBSCRIPTIONS_NEXT.md#client-transport-variants) |
| Edge to exit | VLESS or Trojan over TCP, WebSocket or gRPC with TLS. VLESS REALITY with optional Vision. AnyTLS over TCP or Hysteria2 over UDP | [Server links](TRANSIT_NEXT.md#english) |
| [Emergency paths to the same exit](EMERGENCY_PATHS.en.md) | WireGuard over IPIP and WireGuard over GRE | Prepare both paths on the entry and the exit. They stay outside the mobile subscription |
| Separate system tunnel | OpenVPN or WireGuard | Provision the system packages and keys separately. For automatic switching between IPIP and GRE, use the emergency paths above |

## Connect a phone

Start with one option the app supports, such as VLESS over TCP with TLS. Under **Network**, wait for Edge to report that the listener is ready. Under **Access**, enable that option on the subscription route. Refresh the subscription in the app and open a site.

Keep at least one VLESS option for the bundled ARA client. A profile offering only Hysteria2 or AnyTLS needs a compatible third-party app. Leave `flow` empty for client VLESS REALITY. Vision is available on the link between servers.

## Test a backup link

Set up [two links to the same exit](TRANSIT_NEXT.md#ordered-transport-alternatives), for example Hysteria2 over UDP and Trojan over TCP.

1. Record your exit IP. Check DNS, a TCP request and a UDP transfer.
2. On a test network, take the primary link offline. Start a new connection and download a file. Check the exit address, the active link and the subscription’s usage counter.
3. Bring the primary link back and verify the [selection order](FAILOVER_NEXT.md#english) on a new connection.

Both links lead to the same server. If it goes offline, you’ll need a second exit to keep traffic flowing. If a service must stay in the same country, block its connections when the assigned exit fails.

## When all transports fail

Suppose the exit answers ping but both TCP and UDP time out. If you’ve [prepared emergency paths](EMERGENCY_PATHS.en.md), ARA can carry the same protocols to the same server through IPIP or GRE. In **Overview**, check both the active protocol and the network path it takes.
