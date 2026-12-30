# Inside ARA VPN

[Русский](SCREENSHOTS.md) · [Connect a device](GETTING_STARTED.en.md) · [Choose a protocol](PROTOCOLS.en.md)

These screenshots show a sample network on desktop and mobile. Access links and QR codes are hidden.

## Emergency paths in 0.1.7

The dashboard separates the transport used for a request from the network path it takes. In this example Trojan is active. Both encrypted paths are ready. The times come from a demonstration network.

![Dashboard exit card](screenshots/paths-017.en.png)

[Full desktop view of the settings](screenshots/paths-settings-017.en.png) · [Phone layout](screenshots/paths-mobile-017.en.png) · [Set up a pair](EMERGENCY_PATHS.en.md)

## A single configuration for a friend

This entry supports six connection methods. The owner selected just one and enabled only **Server routing rules**. Once the subscription is imported, the user can switch apps without having to pick a country each time.

[Desktop](screenshots/server-rules-017.en.png) · [Phone](screenshots/server-rules-017-mobile.en.png) · [Step-by-step guide](USE_CASES.en.md#sharing-access-with-friends-and-family)

## Which link carried the traffic in 0.1.3?

The next two desktop views use a 1440 × 960 window. The phone view is 390 pixels wide. These examples use the Russian interface.

In this example the primary link went offline. New connections use the backup. Compare the selected link with the traffic and latency graphs.

![Primary and backup links](screenshots/network-013.png)

![Traffic and latency by exit](screenshots/overview-013.png)

## What appears in the app?

First enable the listener on Edge. Then choose which options to include in a particular subscription.

![Listeners on the entry node](screenshots/ingress-013.png)

![Protocols selected for a subscription](screenshots/protocols-013.png)

<p align="center"><img src="screenshots/network-mobile-013.png" width="285" alt="Network view on a phone"> <img src="screenshots/protocols-mobile-013.png" width="285" alt="Protocol selection on a phone"></p>

## Earlier interface in 0.1.1

The remaining screenshots come from a Debian test VM. The routes, presets and subscription pages show a 1280 × 720 desktop window. The node names are examples. Check the actual exit IP and connection from a client.

| Task | What to look for |
| --- | --- |
| [Review routes](screenshots/routes-desktop.png) · [Phone layout](screenshots/routes-mobile.png) | Check the default route, failure policy, rules and the time of the last Edge report |
| [Choose a service](screenshots/presets-desktop.png) | Expand the domains and IP networks before adding the rules to your draft |
| [Edit a rule](screenshots/rule-editor-desktop.png) | Match the destination and choose an action |
| [Create a subscription](screenshots/subscription-desktop.png) | Compare direct and transit profiles. Check remote limits on the serving node |
| [Edit the public page](screenshots/start-page-settings-desktop.png) · [Visitor view](screenshots/public-page-desktop.png) | Preview the title and text. Keep the private panel URL separate |
| [Sign in](screenshots/signin-desktop.png) · [Mobile login](screenshots/signin-mobile.png) | Use the full private address. The site root only shows the public page |
| [Name a profile](screenshots/configuration-mobile.png) | Choose the name shown to the user and check the speed and monthly data caps |
| [Inspect a first subscription](screenshots/fresh-install-subscription-desktop.png) | This example has three device slots. Connect a client to verify the listener |

[Original test report in Russian](ACCEPTANCE_0.1.1.md) · [Upgrade to 0.1.7](RELEASE_0.1.7.en.md)
