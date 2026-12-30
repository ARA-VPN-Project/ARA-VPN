# ARA VPN 0.1.7 on Debian 13

[Русский](GETTING_STARTED.md) · [First hour checklist](QUICK_START_013.md#english) · [Screenshots](SCREENSHOTS.en.md)

You’ll use two different links. The first opens your private dashboard. The second lets a user import a subscription on their device. The installer helps you sign in to the dashboard. From there you’ll set up the entry and issue the first subscription.

Already serving users on this machine? [Go to the upgrade instructions](#upgrade-an-existing-node).

## Choose a role

Choose **server** for your first machine. It runs the dashboard and the entry server (Edge) that your devices connect to. When you need selected sites to see a different IP address, set up a second machine and choose **exit**. You can also run the dashboard and Edge on separate machines. [Compare installation roles](INSTALL_ROLES.md#english).

Use Debian 13 with systemd, curl, OpenSSL and iproute2. Run `dpkg --print-architecture` to check your machine. The supported architectures are `amd64`, `arm64` and `armhf` (ARMv7).

## Install the main server

Run this in an interactive terminal on a fresh server. If you are already logged in as root, replace `sudo sh` with `sh`.

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ARA-VPN-Project/ARA-VPN/main/install.sh | sudo sh
```

The bootstrap script verifies the installer and package list for 0.1.7. To preview the plan, save the script as `ara-install.sh` and run `sh ara-install.sh server --check`. For an exit on a second machine, replace `sudo sh` in the command above with `sudo sh -s -- exit`.

## Set up HTTPS and sign in

1. **Hostname or IP.** Enter the DNS name or IPv4 address without a scheme, port or path. The default, `127.0.0.1`, keeps the panel local. You can reach it from the server or through an SSH tunnel. The same address on a phone points to the phone itself.
2. **Port.** The default is **29445**. The built-in listener accepts ports 1024–65535. To use 443, put an HTTPS reverse proxy in front of the panel. For direct remote access, answer `y` to **Listen publicly?** and allow the selected TCP port in the server and provider firewalls.
3. **Certificate.** For a public domain, point DNS to the server and choose Let’s Encrypt. Port 80 TCP must be available for the HTTP-01 check. Schedule certificate renewal separately. Without a domain, you can use the local certificate, valid for 30 days. Verify it and install it on each device that needs to trust it. You can also supply the paths to an existing PEM certificate chain and private key.
4. **Sign in.** After the HTTPS check, the wizard prints a private URL, username and password. Save all three in a password manager. Open the full URL, including its private path. The public home page has no sign-in form.

To display the details again on a standard installation, run the following command in a private terminal. Once you change the password under **Settings**, the command shows only the address and username.

```sh
sudo -u ara-control ara-control --state-dir /var/lib/ara-control --admin-credentials
```

## Connect your first device

For a friend or family member, start with a separate subscription and just the **Server routing rules** profile. [See which options to select](USE_CASES.en.md#sharing-access-with-friends-and-family).

1. Open **Network**. If you have a separate exit, [configure the link](INSTALL_ROLES.md#english) and start the transport on both machines. The country selector sets a label. Check the actual exit IP from a connected device.
2. Configure Edge and its TLS certificate. Open **Network → Client connections** and verify that the [protocol](INGRESS_CLI.md#english) you want is ready. Allow the corresponding TCP or UDP port. The panel and the VPN listen on separate ports.
3. In **Routes**, choose an exit for the sites you want to route through it. Set the default for other traffic and decide what should happen when the exit is unavailable.
4. In **Access**, create a user and issue a subscription. Choose a route and a protocol supported by the client app. Select **Link and QR**. Share only the subscription URL or QR code with the user. The device must be able to reach that HTTPS address and trust its certificate.
5. Import the subscription, connect and open a site. Check the exit IP, try a site covered by a different rule and confirm that the usage counter increases. To track a second phone separately, use [Add device](DEVICE_LINKS_013.md#english).

If the subscription downloads but sites fail to load, check the Edge listener, firewall and exit link in that order. A successful download confirms that the device can reach the subscription service. To change the public home page, open [Settings → Start page](PUBLIC_PAGE.md#english).

## Upgrade an existing node

Back up the panel database, service configuration, certificates, keys and usage data. Keep the previous packages and a way to reach the server independently. Choose a maintenance window. Active connections may drop while services restart.

On machines with the `ara` command, choose a versioned HTTPS ZIP from the [update channel](UPDATE_CHANNEL.md#english). Follow the check and install steps in the channel guide. Confirm the version before you apply it. For an engine-only exit, use the [verified Debian package](PUBLICATION.md#english). Update exits one at a time and Edge last.

During an upgrade to 0.1.7, ARA restarts running `ara-*.service` units that use the replaced package binaries directly. Check custom wrappers and units with other names yourself. Test an existing subscription after each upgrade. If the upgrade stops, keep the update journal and follow the [recovery procedure](RELEASE_0.1.7.en.md).

With two servers, you can [prepare emergency paths](EMERGENCY_PATHS.en.md) after testing a subscription. This step is optional. Installing the packages leaves the existing link in place.
