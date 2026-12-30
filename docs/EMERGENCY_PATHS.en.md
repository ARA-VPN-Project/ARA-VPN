# Emergency paths between Edge and Exit

[Русский](EMERGENCY_PATHS.md) · [Node transports](TRANSIT_NEXT.md) · [Health checks and recovery](FAILOVER_NEXT.md)

> Available in ARA VPN 0.1.7. Upgrade both hosts before enabling the feature. [Upgrade and recovery](RELEASE_0.1.7.en.md).

The exit still answers ping, but websites stop loading and SSH times out. At that point it can be hard to configure a backup from the far end. Set up both tunnels while the ordinary link is working.

In `auto` mode, the entry (Edge) uses the ordinary network while at least one allowed ARA transport can reach the exit. Both tunnels exchange probes in the background. If all those transports fail, the two hosts can switch paths on their own.

```text
Client ── Edge ──┬── standard network ─────────┬── Exit
                 ├── WireGuard over IPIP ─────┤
                 └── WireGuard over GRE ──────┘
```

Only traffic to the selected exit ports changes paths. Users keep their keys, subscription URLs, connection protocol and limits. Country selection rules stay in force. Some sessions may reconnect during the switch.

## Prerequisites

- Both hosts run Linux with systemd. Install a build of `ara-engine` that includes `ara-backbone`. Each host needs `iproute2`, `wireguard-tools`, `nftables` and kernel support for WireGuard, IPIP and GRE. Installing the package alone does not activate the feature.
- Each host needs a stable IPv4 address assigned directly to its network interface. Confirm that the provider and host firewalls permit **IP protocols 4 and 47** in both directions between those two peers. These are IP protocol numbers. Opening TCP or UDP ports 4 and 47 will have no effect.
- Deploy the [standard transports](TRANSIT_NEXT.md). For automatic mode, configure the link under `ARA_TRANSIT_DIR` and make sure Edge writes fresh per-transport probes to its `status_file`. The adapters must connect to the exit IPv4 in the plan. If using a hostname, check for alternate addresses and IPv6.
- Reserve a free private `/28`, a unique slot from 1 to 500 and three consecutive ports per pair. The first two UDP ports carry WireGuard inside the outer tunnels. The third is for encrypted internal probes and as a TCP and UDP source port for testing the ordinary path. None of these ports needs to be exposed to the internet.
- Record the **dedicated inter-node ports on Exit**. A typical three-adapter deployment might use two TCP ports and one UDP port. The policy cannot distinguish services sharing the same address, protocol and port. Check for overlapping policies before installation and prepare a backup and rollback before removing a conflicting route.

ARA leaves existing nftables, UFW and provider policies in place. They must allow the selected outer protocols from the peer, inner WireGuard packets on `arao-<name>-i/g`, probes and agreed service ports on `araw-<name>-i/g`. If a trial fails, check both peers without disabling the firewall.

## Panel setup

1. In **Network**, select the emergency option when creating a link. For an existing link, use **Emergency paths → Configure**.
2. Pick a short name and run the key command on each machine. Copy only its public key into the corresponding field. Verify the two addresses. Repeating the command with the same name and side reuses the key.
3. Choose **Automatic** and select IPIP → GRE or GRE → IPIP. If only one protocol is supported, select that path alone. The wizard fills in ports reported by Edge. Check TCP and UDP assignments against the running services. With older descriptors, enter the first port from the deployment plan and select **Fill from profiles**. Enter the actual ports if you changed them manually.
4. Optionally select **Allow SSH over private addresses**. Save the plan and the private addresses. Compare the plan checksum on both hosts. Before initial installation you can run a two-sided trial without changing application routes.
5. Open both consoles first and run the apply commands within 30 seconds of each other. Creating the interfaces requires one privileged operation on each host. The panel never stores SSH credentials. Changes to ports, addresses or the set of paths require a new plan. You can change the mode and priority of installed paths in the panel without SSH.

The dashboard reports the route in use, the individual ARA transports and round-trip times for the standby paths. A check mark identifies the current route. A ready path has completed an encrypted exchange. Standard transport probes exercise the application path. Standby probes measure a round trip to the peer. During an emergency, a healthy ARA transport may be running over WireGuard. After a route change, wait for **ARA transport verified**. It requires a fresh application probe. Expand **Interfaces and MTU** to check the outer interface, WireGuard and the most recent handshake on each path.

![Selecting Automatic mode and the first standby in a demo network](screenshots/paths-settings-017.en.png)

## Command line

Replace the example addresses, link ID, ports and paths with your own. The `ara node backbone pair` subcommand and the standalone `ara-backbone` tool share the same interface. An exit needs only the `ara-engine` package and the prerequisites above.

```sh
# On Edge
sudo ara-backbone keygen --name west --side edge

# On Exit
sudo ara-backbone keygen --name west --side exit
```

On one machine, set the following variables to the active link ID and the two public keys from the previous step.

```sh
ara-backbone plan --name west --link "$LINK_ID" --mode auto \
  --edge 192.0.2.10 --edge-key "$EDGE_PUBLIC" \
  --exit 192.0.2.20 --exit-key "$EXIT_PUBLIC" \
  --subnet 10.77.82.0/28 --slot 11 --wg-port 51900 \
  --tcp 20441,20443 --udp 20442 --paths ipip,gre \
  --out west.json
```

To use the ports in a fresh Edge report, replace `--tcp 20441,20443 --udp 20442` with `--edge-status "$EDGE_STATUS_FILE"` and keep the same `--link`. If the report has expired or omits port data, the command stops. You can list the ports manually. New `ara node transport render --all-alternatives` deployments include the transport and service port in each adapter descriptor. Add `--legacy-descriptor` when preparing files for an older Edge. Existing deployments can keep their descriptors.

Include `--rescue-ssh` when creating the plan to allow SSH on the private addresses. This option is off by default. You can cap the MTU with `--mtu` from 1280 to 1408. Otherwise the service considers the physical interface MTU and reduces the packet size if needed.

Transfer the same `west.json` to both hosts through a trusted channel. It contains addresses and public keys. Keep it private. Run `ara-backbone plan --config west.json` on each host, compare the `hash` and set `HASH` to that value. Scripts can read `data.hash` with `--json`.

```sh
# Trial before first installation. Run one command on each host at about the same time
sudo ara-backbone test --config west.json --side edge --hash "$HASH"
sudo ara-backbone test --config west.json --side exit --hash "$HASH"

# On Edge, use the actual status_file and the panel service account
sudo ara-backbone apply --config west.json --side edge --hash "$HASH" \
  --edge-status "$EDGE_STATUS_FILE" --panel-user "$PANEL_USER"

# On Exit
sudo ara-backbone apply --config west.json --side exit --hash "$HASH"
```

Omit `--panel-user` if you only need the CLI. Each host tests every requested path before committing its settings. On a failed apply, each machine restores its own previous state. If interrupted, check both machines individually. The two hosts do not share an atomic transaction.

```sh
# Run the matching command on each host
ara-backbone status --name west --side edge
ara-backbone status --name west --side exit

# On Edge, choose one of the following
sudo ara-backbone set --name west --hash "$HASH" --mode emergency --primary gre
sudo ara-backbone set --name west --hash "$HASH" --mode direct
sudo ara-backbone set --name west --hash "$HASH" --mode auto --primary ipip
sudo ara-backbone set --name west --hash "$HASH" --mode auto --retry-direct
```

## Switching rules

The controller probes each tunnel every three seconds. During ordinary service it uses small packets and checks the full size about once per minute. During setup, after missed replies and while using an emergency path it checks the selected MTU. If a smaller packet succeeds while full-size packets repeatedly fail, the service steps down as far as 1280 bytes.

| Observation | Action in `auto` mode |
|---|---|
| One of several eligible transports fails | ARA uses an eligible alternative on the ordinary network. |
| All eligible transports report down continuously for 15 seconds | Edge switches to a ready standby. Detection by the adapters and coordination with the peer take additional time. |
| Reports expire or the link is revoked | Missing evidence does not trigger a new failover. |
| The active standby is silent for 15 seconds | The service selects the other healthy path. |
| The preferred standby recovers | Three minutes of uninterrupted replies restore its priority. If the current path fails, a healthy path can take over immediately. |
| All standbys fail | The selected ports have no usable emergency route on Edge. Probes continue. Choosing a different exit is a separate policy. |
| The same ordinary TCP or QUIC endpoint responds for three minutes | Edge tries the ordinary network again. Normal application probes verify the result. |

If you pin a single transport in ARA, only that service port can start the return timer. Other protocols may come back sooner without affecting your choice. Older deployments may lack port metadata. If several ports are configured and a single profile is pinned, refresh the deployment descriptor or request a direct trial manually. An expired Edge report or a new port map resets the stability window.

Recovery probes use a separate path from client traffic. The service tests TCP connections and [QUIC version negotiation](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1) on Hysteria2 ports. A reply is a signal to try the path and cannot authenticate the service. Request a manual retry if the server does not answer these probes. When both standbys are down in `auto` mode, Exit restores the ordinary reply path to the same ports after three minutes without contact from Edge. Edge keeps the restriction until its own recovery checks succeed or an operator intervenes.

`direct` keeps the standard inter-node route. It has no effect on a client's DIRECT rule. `emergency` forces the selected services onto an encrypted standby even while the ordinary network is healthy. Both modes keep testing the tunnels.

## Checking Hysteria2 after a route change

The peer addresses stay the same when traffic moves to a tunnel with a smaller MTU. An existing QUIC connection can keep sending packets that are too large. A short health check may still pass while websites stop loading.

ARA sets `initial_packet_size: 1200` and `disable_path_mtu_discovery: true` at both ends of a Hysteria2 transit link. The packet and its IP and UDP headers fit even at the minimum tunnel MTU of 1280. Client profiles keep their own settings.

Upgrading the binaries leaves existing configuration files in place. Back up both files, move new connections to another healthy transport and let active sessions finish. Run `ara node transport render` again with the same link ID, profile ID, endpoint, ports, certificate and key paths. Validate both files with `sing-box check` and apply them on their respective nodes. After testing, restore the previous priority and automatic selection.

Use the local SOCKS port of the Hysteria2 adapter for an HTTPS transfer of at least 256 KiB in each direction before and after the switch. If you host your own `canary.txt`, place the expected marker at the end of a roughly 1.5 KiB response body. Keep the entire response, including headers, within 8 KiB.

## Access and rollback

When enabled, private SSH connects from Edge to the Exit addresses shown in the plan. This example uses `10.77.82.2` for IPIP and `10.77.82.4` for GRE. Use an existing account and a verified host key. SSH on Exit must listen on port 22 at those addresses. The service leaves public SSH, logins and keys unchanged. It keeps running without the web panel or public SSH.

A stopped pair reserves its slot, subnet and tunnel ports until rollback. Use a separate pair for each exit address on an ingress host. Different exits may use the same service ports.

To restore the previous plan, use the installed plan hash on both hosts. Arrange independent console access before taking down a path used for administration.

```sh
sudo ara-backbone rollback --name west --side exit --hash "$HASH"
sudo ara-backbone rollback --name west --side edge --hash "$HASH"
```

If there is no previous installation, rollback disables this instance and removes its interfaces, rules and pair table. The private key remains at `/etc/ara-backbone/<name>-<side>/private.key`. For diagnostics, use `journalctl -u ara-backbone@west-edge.service` or `journalctl -u ara-backbone@west-exit.service`.

## Migrating an existing tunnel

SSH and a route lookup without a service port may use the ordinary interface while a separate WireGuard device handles just the inter-node services. Check both the request and its return path. Use the actual peer addresses and repeat these lookups for each service port.

```sh
# Edge
ip -4 route get 192.0.2.20 from 192.0.2.10 ipproto tcp dport 20441
ip -4 route get 192.0.2.20 from 192.0.2.10 ipproto udp dport 20442

# Exit
ip -4 route get 192.0.2.10 from 192.0.2.20 ipproto tcp sport 20441
ip -4 route get 192.0.2.10 from 192.0.2.20 ipproto udp sport 20442
```

If a service already uses another table or interface, the trial stops with `existing route conflict`. ARA leaves the existing tunnel under its original management.

1. Make sure both consoles are accessible independently of this link. Save the previous configuration, policy rules and recovery procedure. Identify any service that restores them at boot.
2. Schedule a maintenance window. If the standard network is already down, traffic may stop until the new standby is ready. Remove only the overlapping rules on each side. Keep the previous configuration available for recovery.
3. Run the trial and apply the plan. Check the route on both hosts, exchange data through an existing subscription and test a separate SSH session. If the migration fails, roll back the applied plan on each host and restore the old rules separately. The `rollback` command only manages ARA resources.

## Offline testing

The [Debian test harness](../tests/transport/standby/README.md) creates separate Edge and Exit namespaces inside a disposable VM with no external interface. It exercises both priority orders, private SSH, real traffic accounting with a single test subscription, and rollback.

## Scope

Both paths depend on the same two hosts. A powered-off exit needs a second exit. If the network does not carry either outer protocol, the pair will fail its trial.

On a Linux router, `--side router` is an alias for Edge. Policy routing covers locally originated traffic matching the selected address and service ports. For manual operation without a local Edge status file use `--mode direct` or `--mode emergency`. LAN forwarding, NAT and default-route changes are outside this feature.
