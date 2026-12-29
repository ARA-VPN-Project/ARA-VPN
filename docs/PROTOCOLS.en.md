# Choosing a protocol in ARA VPN 0.1.7

[Русский](PROTOCOLS.md) · [First installation](GETTING_STARTED.en.md) · [Network diagram](assets/hero.en.svg)

Your phone can connect to Edge using VLESS over WebSocket while Edge sends traffic to the exit over Hysteria2. If the link between the two servers fails, Edge can switch to another transport for the same exit. The phone keeps its subscription link.

| Connection | Options | Where to configure it |
| --- | --- | --- |
| Device to Edge | VLESS over TCP or WebSocket with TLS, VLESS REALITY, Trojan, Hysteria2 or AnyTLS | [Client listeners](INGRESS_CLI.md#english) and [subscription profiles](SUBSCRIPTIONS_NEXT.md#client-transport-variants) |
| Edge to exit | VLESS or Trojan over TCP, WebSocket or gRPC with TLS. VLESS REALITY with optional Vision. AnyTLS over TCP or Hysteria2 over UDP | [Server links](TRANSIT_NEXT.md#english) |
| A separate tunnel between hosts | OpenVPN or WireGuard | Install the system packages and provision the keys separately. These tunnels stay outside the mobile subscription |

## Connect a phone

Start with one option the app supports, such as VLESS over TCP with TLS. Under **Network**, wait for Edge to report that the listener is ready. Under **Access**, enable that option on the subscription route. Refresh the subscription in the app and open a site.

Keep at least one VLESS option for the bundled ARA client. A profile offering only Hysteria2 or AnyTLS needs a compatible third-party app. Leave `flow` empty for client VLESS REALITY. Vision is available on the link between servers.

## Test a backup link

Set up [two links to the same exit](TRANSIT_NEXT.md#ordered-transport-alternatives), for example Hysteria2 over UDP and Trojan over TCP. Check the exit IP, DNS, a TCP request and a UDP transfer. On a test network, take the primary link offline and open a new connection. Check which link Edge chose and whether the usage counter advanced. Bring the primary link back and verify the [selection order](FAILOVER_NEXT.md#english).

Both links need the same exit server to be online. For a server outage, add a second exit or block traffic that must stay on the original route.

## When all transports fail

Transport priority and [emergency paths](EMERGENCY_PATHS.en.md) are separate settings. The first chooses a protocol. The second keeps the same exit reachable over a different network path. An outage of the server itself requires a second exit.
