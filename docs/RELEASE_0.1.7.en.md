# Upgrading a running node to ARA VPN 0.1.7

[Русский](RELEASE_0.1.7.md) · [Update channel](UPDATE_CHANNEL.md#english) · [New installation](GETTING_STARTED.en.md)

**Plan for a brief interruption.** The upgrade restarts running services when Debian replaces their executables. Upgrade one exit at a time. Test traffic through that exit before moving to the next server. Upgrade Edge last.

## What changes on this server

- An ordinary upgrade keeps your links, user keys and subscription URLs. The new `ara-backbone` executable and systemd template ship in `ara-engine`. No emergency pair starts until an administrator prepares it on both hosts.
- If the hosts already use emergency paths, record their current settings, configuration, local keys and enabled instances. A package upgrade can temporarily interrupt even a private SSH session that runs through this pair. Have an independent console or a tested local rollback ready.
- On an existing Hysteria2 link, installing the new executable leaves the old transport files in place. Follow the [two-sided checklist](EMERGENCY_PATHS.en.md) to adopt the new QUIC settings. Do not rotate credentials or change the exit address as part of this upgrade.

## Before you start

Make a consistent backup of the panel database. Save the Edge state, certificates, keys, configuration, systemd unit files and previous packages. Check free disk space and make sure you can reach the console independently of the VPN. Record the exit IP for each route in an existing subscription.

Check the architecture, installed packages and running services. ARA VPN 0.1.7 supports Debian `amd64`, `arm64` and `armhf` (ARMv7).

```sh
dpkg --print-architecture
dpkg-query -W -f='${Package}\t${Version}\t${db:Status-Status}\n' | awk '$1 ~ /^ara(-engine|-edge|-control)?$/'
systemctl list-units --type=service --state=running 'ara-*.service'
```

Choose the method that matches the packages on this machine. Upgrade all installed ARA components together.

| Installed packages | Upgrade method |
| --- | --- |
| Includes `ara`, as on a client, an ingress node or a server configured by the panel wizard | Use `ara update`. The CLI selects the installed components for your architecture from the ZIP |
| Only `ara-engine` on an exit | Install the verified `ara-engine` DEB |
| Only `ara-control`, or several components without the CLI | Install the verified DEBs for all installed ARA components in a single command |

## Upgrade with the CLI

Check the signed archive for **0.1.7** without installing it. This URL stays on 0.1.7 when `stable.zip` moves to the next release.

```sh
sudo ara update check --url https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip
```

Starting with 0.1.5, the CLI uses the public key bundled with `ara` when `/etc/ara/update-root.keys` is absent. If you have an older CLI and no local key file, add `--trusted-root` followed by the path to a [verified copy of the key](PUBLICATION.md#english) to both commands. An explicit path takes priority.

Proceed only if the check succeeds and reports **0.1.7**. Use the same state directory throughout. If you specified `--state-dir`, keep it for recovery too.

```sh
sudo ara update apply --url https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip --install
```

If the node has been offline for a few weeks, use the [update channel](UPDATE_CHANNEL.md#english) URL again. The publisher signs a fresh timestamp every six hours. A ZIP saved earlier may have expired. Refreshing the timestamp does not install packages or restart your services.

## Upgrade without the CLI

[Verify the release signature and checksums](PUBLICATION.md#english). From the directory containing the verified DEBs, preview the operation. This example assumes the exit has only `ara-engine` installed.

```sh
sudo dpkg --no-act --install "./ara-engine_0.1.7_$(dpkg --print-architecture).deb"
```

If the preview succeeds, install the same package.

```sh
sudo dpkg --force-confold --install "./ara-engine_0.1.7_$(dpkg --print-architecture).deb"
```

For a panel-only node, replace `ara-engine` with `ara-control` in both commands. For several components, list all their DEB paths after `--install`. Include only the packages installed on the node and use its architecture.

## Which services restart

The installer checks running systemd units matching `ara-*.service`, including instances such as `ara-transit@eu.service`. It verifies the running executable, the systemd start command and the Debian package that owns the file. Custom unit names work when they follow this pattern and run a supported program directly from its package. Check wrappers, separate copies of executables and units with other names manually.

ARA restarts services even when the new executable has identical contents but the old process still holds a deleted file open. It restarts adapters one at a time. Each restart allows up to 120 seconds for the new process and its previous listeners to become ready. Checks cover TCP, Unix sockets, UDP and the Edge child gateway, including Hysteria2 when it shares a port number with TCP. On services with mixed socket types, the check excludes temporary UDP ports in the dynamic range.

During an upgrade from 0.1.5, the old CLI handles the standard panel, Edge and agent units. The Debian package scripts handle other supported names. Starting with 0.1.6, the CLI records running units before it installs the packages. Stopped services stay off. Retrying recovery leaves a healthy, updated process running.

## Verify the upgrade and recover from errors

```sh
sudo dpkg --audit
systemctl --failed --type=service
systemctl list-units --type=service --state=running 'ara-*.service'
```

Repeat the package version check. Compare the running services with your original list, open the panel and connect with an existing subscription. Test a real request, the exit IP, DNS and data transfer through each exit. A service can report `active` in systemd before its client ports open.

If a service fails to restart, pause the rollout. Keep the update journal. Use `systemctl status` and `journalctl -u` with the affected unit name to find the cause. If a configuration error stopped a previously running service, restore its working configuration and start that service.

- For an interrupted CLI upgrade, run `sudo ara update recover` with the original state directory. If a package script fails during the upgrade from 0.1.5, ARA keeps the pending restart records under `/var/lib/ara-service-update/` and removes them after successful verification.
- For a direct Debian installation, check `sudo dpkg --audit`. Once you have fixed the cause, finish configuring only the affected pending packages. If the sole pending package on an exit is `ara-engine`, run `sudo dpkg --configure ara-engine`.

Repeat the client tests. If you need to roll back, restore the previous packages and their matching data backup together.

## Verify an existing pair

Use the pair name from your configuration instead of `west`. Run the first command on the entry and the second on the exit.

```sh
sudo ara-backbone status --name west --side edge --json
sudo ara-backbone status --name west --side exit --json
```

1. Compare the selected route and peer confirmation. The two sides must agree. Check the last probe, MTU and round-trip time for every configured path.
2. On Edge compare the operating mode with your plan. `auto` checks the ordinary path while on a standby. `emergency` keeps traffic on the standbys even if ordinary TCP starts working again. `direct` uses the ordinary route. Here “direct” refers to the path **between servers**.
3. Check that the ARA transport has passed a fresh application probe. With an existing subscription, verify the expected exit address and transfer data in both directions. Test Hysteria2 with a full HTTPS request. A ping alone cannot demonstrate that a transfer works.
4. If the mode or destination changed unexpectedly, stop before upgrading the next host. Preserve the journal and restore the known-good configuration. The `ara-backbone rollback` command removes or reverts the managed pair on one host. It does not roll back Debian packages. Never remove the only working management path during a remote session.

For a new pair, finish upgrading both hosts first. Then follow the [panel and CLI guide](EMERGENCY_PATHS.en.md). The [isolated Debian test](../tests/transport/standby/README.md) includes simulated outages. Use a disposable guest for those tests.

## What we verified before release

On Debian 13 arm64 we upgraded a running 0.1.6 installation using the signed ZIP and repeated the installation with Debian packages. After each step we checked the panel, TLS at the entry, TCP and UDP on the gateway, transit traffic and the state of unrelated services. We also upgraded a pair carrying traffic over GRE, restored the previous packages and installed 0.1.7 again. The pair kept its keys.

In an isolated network we interrupted ordinary connections, disabled IPIP and GRE in turn and tested the loss of both paths. After each switch we repeated client requests and checked usage against the same subscription. Each Hysteria2 transfer test sent 256 KiB in each direction over HTTPS.

We checked four packages and ran 14 data transfers per architecture. Arm64 ran in a virtual machine. The amd64 and ARMv7 tests used QEMU. These results cover software compatibility. Verify that your network carries IPIP and GRE before moving production traffic.
