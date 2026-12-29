# Emergency paths on an offline Debian guest

[Operator guide](../../../docs/EMERGENCY_PATHS.en.md) · [Инструкция на русском](../../../docs/EMERGENCY_PATHS.md)

Use a fresh, **disposable** Debian VM with systemd. The lab creates two network namespaces, test accounts, a local certificate, a temporary SSH daemon, a new control database and two systemd instances. It runs with root privileges. Never run it on a live node. The VM must have only the loopback interface and no existing namespaces or ARA state. Discard its disk after each run.

## Prepare the guest

1. Install the matching `ara-engine` package, Python 3, OpenSSL, OpenSSH client and server, `kmod`, `iproute2`, `wireguard-tools`, `nftables`, `passwd` and `util-linux`. The kernel needs veth, IPIP, GRE, WireGuard and nftables. Leave the host network manager and firewall unconfigured on the test guest.
2. On the build host, build `./tests/transport/standbyfixture` for the guest using `go build -trimpath -o "$ARA_BIN/standbyfixture" ./tests/transport/standbyfixture`. Set `GOOS=linux`, `CGO_ENABLED=0` and the appropriate `GOARCH` when cross-compiling. Use the same build tree as the package.
3. Put `ara`, `ara-edge`, `ara-control`, `ara-backbone`, `sing-box` and `standbyfixture` in one directory on the guest. The two engine binaries must match the installed package. If `SHA256SUMS` is present, all files listed in it are checked. Copy the `tests/transport` directory with its relative paths intact.
4. Remove all virtual NICs before booting the test disk. Use its console. The test only uses documentation addresses and a private subnet.

## Run once per clean boot disk

From the repository root in the VM as root, replace the binary path as needed.

```sh
export ARA_BIN=/opt/lab/bin
export ARA_DISPOSABLE_BACKBONE_LAB=1
bash tests/transport/standby_lab.sh
```

Set `ARA_TEST_DIRECT_QUIC=1` before running to include the full three-minute return window with only UDP restored. Set `ARA_TEST_BOTH_OFFLINE=1` to restore the standard network while the encrypted paths remain down. Set `ARA_TEST_MTU=1280` to test both encrypted links at the minimum supported MTU. The default uses automatic sizing. You can combine all three options. The short run requests a direct trial manually. The script refuses an ordinary networked host. Nothing inside the guest needs an Internet connection.

## What must pass

- A pre-existing WireGuard route that covers only one service port stops the trial on both hosts. Kernel routes, policy rules, devices and firewall tables stay unchanged.
- The panel and both command-line entry points agree on the service ports and checksum. Missing authentication, a missing service port and a stale plan are rejected.
- The trial leaves no policy route or interface. The approved setup starts the systemd instances. Control runs without root privileges.
- The client uses its issued VLESS credential throughout. Its TCP and UDP payloads reach an echo server bound only inside Exit. Accounting for that subscription increases on the foreign route.
- Losing the TCP transports and public SSH leaves Hysteria2 on the standard route. Losing UDP too activates WireGuard over IPIP while the panel is shut down. Once IPIP fails the same services use GRE. SSH works on the corresponding private addresses with a pinned host key and a restricted test account.
- With only Hysteria2 blocked, ARA selects VLESS and keeps traffic on the standard path. Restoring UDP brings Hysteria2 back to first place without a restart. The client also verifies a 1,350-byte UDP echo that exceeds a single 1,200-byte QUIC packet.
- A verified TLS round trip sends and returns the same 256 KiB of random data through the Hysteria2 adapter on the ordinary path, over both encrypted paths and after recovery. The test warms up QUIC before switching and keeps the adapters running. A different working transport cannot hide a stalled Hysteria2 connection.
- After usage exceeds a temporary limit set through the real panel, the same credential cannot exchange data over IPIP or GRE even as the healthy route changes. Restoring the budget allows the next request.
- When all paths fail, Exit sees no payload. Restoring the paths, reversing priority from the panel, failing the newly preferred path, returning to standard transports and rolling back all succeed. The local SSH and unrelated DNS routes stay unchanged.

A successful run ends with `PASS-E2E`. This test demonstrates functional switching. Measure throughput and provider support separately.


## Dashboard regression check

From the repository root, run `node cmd/ara-control/testdata/backbone.cjs`. This independent check exercises the English and Russian dashboard renderers. It checks delayed per-adapter reports, stale round-trip times, the active route and distinct exit counts. It requires no server privileges.
