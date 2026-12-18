# Upgrading a running node to ARA VPN 0.1.6

[Русский](RELEASE_0.1.6.md) · [Update channel](UPDATE_CHANNEL.md#english) · [New installation](GETTING_STARTED.en.md)

**Plan for a brief interruption.** The upgrade restarts running services when Debian replaces their executables. Upgrade one exit at a time. Test traffic through that exit before moving to the next server. Upgrade Edge last.

## Before you start

Make a consistent backup of the panel database. Save the Edge state, certificates, keys, configuration, systemd unit files and previous packages. Check free disk space and make sure you can reach the console independently of the VPN. Record the exit IP for each route in an existing subscription.

Check the architecture, installed packages and running services. ARA VPN 0.1.6 supports Debian `amd64`, `arm64` and `armhf` (ARMv7).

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

Check the signed archive for **0.1.6** without installing it. This URL stays on 0.1.6 when `stable.zip` moves to the next release.

```sh
sudo ara update check --url https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.6.zip
```

Starting with 0.1.5, the CLI uses the public key bundled with `ara` when `/etc/ara/update-root.keys` is absent. If you have an older CLI and no local key file, add `--trusted-root` followed by the path to a [verified copy of the key](PUBLICATION.md#english) to both commands. An explicit path takes priority.

Proceed only if the check succeeds and reports **0.1.6**. Use the same state directory throughout. If you specified `--state-dir`, keep it for recovery too.

```sh
sudo ara update apply --url https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.6.zip --install
```

If the node has been offline for a few weeks, use the [update channel](UPDATE_CHANNEL.md#english) URL again. The publisher signs a fresh timestamp every six hours. A ZIP saved earlier may have expired. Refreshing the timestamp does not install packages or restart your services.

## Upgrade without the CLI

[Verify the release signature and checksums](PUBLICATION.md#english). From the directory containing the verified DEBs, preview the operation. This example assumes the exit has only `ara-engine` installed.

```sh
sudo dpkg --no-act --install "./ara-engine_0.1.6_$(dpkg --print-architecture).deb"
```

If the preview succeeds, install the same package.

```sh
sudo dpkg --force-confold --install "./ara-engine_0.1.6_$(dpkg --print-architecture).deb"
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

## What we tested

We compared both versions in an isolated Debian 13 ARM64 virtual machine running systemd 257. The synthetic usage journal contained **611,320,170 bytes** across 3,024,352 records for seven subscriptions and seven devices. All subscription and device counters matched.

| Measurement | 0.1.5 | 0.1.6 |
| --- | ---: | ---: |
| Edge initialization, including usage recovery | 20.843 s | 2.4146 s |
| Bytes read by the process during initialization | 6.11 GB | 611 MB |
| Bytes written by the process during initialization | 611 MB | 0 bytes |
| First lookup of counters for all seven devices | 14.03 s | 22 µs |

Edge initialized **8.6 times faster** in this test. The timing excludes shutdown of the old process, transport startup and client reconnection. Read and write volumes come from process counters. Actual disk activity depends on caching.

Edge now reads the current month’s journal once to restore usage, device limits and outstanding reservations. If all records belong to the current month, Edge skips the temporary copy. It handles older formats and previous months separately. A damaged journal stops startup. Preserve the journal for recovery. Look for `EDGE_DATAPATH_INITIALIZED` in the Edge service log to measure initialization on your own node.

- We tested the 0.1.5 CLI upgrade over local HTTPS with test signing keys, a repeat installation with the 0.1.6 CLI and a direct `dpkg` installation. Each scenario covered ten services. Two panels, Edge and seven transport instances received new processes. We checked HTTP, TLS, SOCKS, child gateway ports and configuration integrity. An unrelated process retained its PID and inactive units stayed off.
- With the Edge configuration deliberately missing, both the upgrade and the first recovery attempt reported failure. Restoring the file and starting Edge allowed the next recovery attempt to complete.
- We completed **42 TCP and UDP transfer checks** across three architectures in total. ARM64 ran natively in the guest. AMD64 and ARMv7 ran under QEMU. We also checked seven installer previews on each architecture.
