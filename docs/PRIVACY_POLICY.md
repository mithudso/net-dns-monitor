# Net-DNS-Monitor Privacy Policy

> **Source of the published policy.** The public copy is
> <https://llms-explorer.com/net-dns-monitor/privacy/>, rendered from
> `site/src/pages/net-dns-monitor/privacy.astro` in the `llms-explorer`
> repository; that URL is what App Store Connect (App Information → Privacy
> Policy URL) and the store build's `NDMPrivacyPolicyURL` carry. Change the
> wording here first, then mirror it there. Guideline 5.1.1(i) also requires a
> link to it inside the app; the App Store build shows one in its menu.

**Publisher:** Mitchell Hudson
**Contact:** mitchphudson@gmail.com
**Original effective date:** 2026-09-27

This source clarifies edition differences as of 2026-12-30. The separate
App Store policy page may still carry the earlier wording.

## Summary

Net-DNS-Monitor checks your Mac's network and DNS connectivity and helps you
work out what is wrong when it breaks. The publisher does not receive,
collect, sell or track any of your data. The app has no analytics, no
advertising and no account.

Data leaves your Mac only in the cases below. The connectivity checks happen
with the default settings. The announcement to nearby copies of the app is on
by default in the direct download and off by default in the Mac App Store
edition. The rest happen only after you configure them.

## What stays on your Mac

The App Store edition uses its container. The direct edition uses local
settings and data folders under your account by default. These files stay on your Mac.

- Settings you choose.
- Incident reports, a forensic journal and connection history. They can
  contain IP addresses, network interface names, domain names and log text.
- The Claude permission choice in the App Store edition.

Credentials you enter (an Anthropic API key, a Slack webhook URL, an SMTP
password or a fleet key) are stored in your macOS Keychain.

Removing the app alone can leave data behind. Remove its container or
the configured settings, report and log folders to clear local files.
Remove saved credentials separately in Keychain Access. The forensic journal
rotates at 50 MB and keeps one older copy.

## Connectivity checks

To test your connection, the app contacts the network addresses in its
settings. By default these are Cloudflare (1.1.1.1 and 2606:4700:4700::1111) and
Google (8.8.8.8 and 2001:4860:4860::8888). If none of
those answers a ping, it pings the name `dns.google` over IPv6, which also works
on IPv6-only networks. It also resolves `api.anthropic.com` as a DNS control
check and resolves any domains you add. These checks send ordinary connection attempts and DNS
queries. They carry no personal information beyond what any network
connection reveals, such as your public IP address.

## Claude diagnosis

The app can send details of an unresolved incident directly to Anthropic
for analysis by Claude. It looks for your API key in the process environment
first, then in macOS Keychain.

- **Mac App Store** also requires permission in the app. You can withdraw
  permission in the menu. The change applies to the next incident.
- **Direct downloads and headless monitoring** use a configured key as opt-in.
  There is no separate consent prompt. To turn diagnosis off, remove the
  key from the environment and Keychain, then restart the monitor.

A request may contain the following information.

- The incident classification, such as "dns" or "network".
- Connectivity check results, including the domain names checked.
- A limited excerpt of available system logs in direct builds.
- The outcome of each troubleshooting step. That text is the output of the
  checks the app runs, so it includes your network interface names, this Mac's
  IP addresses (IPv4 and IPv6), the IP addresses of your router and DNS
  servers, and the DNS search domains your network assigns.

The app replaces exact, case-sensitive matches for the sensitive strings
you list in Settings with `[REDACTED]` before sending. The list starts empty.

Healthy checks do not trigger Claude diagnosis. Requests use your own API
key and are subject to Anthropic's privacy policy.

https://www.anthropic.com/legal/privacy

## Slack and email alerts (optional, off unless you configure them)

If you enable and configure a channel, the app attempts to send a short
alert when an incident starts. The alert goes to the Slack workspace or email
recipients you chose. It contains the incident classification, start time,
duration, whether the connection was healthy on recheck, a one-line summary,
the outcome of any repair step, the Claude diagnosis if one was made, and the
file path of the local report when available. The default path includes your macOS account
name. Slack's or your email provider's privacy terms govern that delivery.

## Nearby copies of the app

Peer discovery is on by default in the direct download and off by default in
the Mac App Store edition, where you turn it on in Settings. When it is on, the
app broadcasts this Mac's name, peer ID, listening port and monitor
status on the local network. If the app has results for internet reachability
or DNS resolution, it includes those results so other copies on the same
network can compare them.

The app accepts these announcements only from addresses on the same local
subnet, and it does not authenticate them. To start or stop announcing,
change peer discovery in Settings and restart the app.

On macOS 15 and later, macOS asks for your permission before the app can reach
your local network. If you decline, the app cannot announce itself or hear
other copies, and the peer comparison reports no peers.

## Fleet reporting on direct builds

Fleet reporting is off by default. When you enable it, the headless monitor
sends your machine name, status, incident timing, classification, network
and DNS health, troubleshooting results and recovery information to the
fleet server. The server keeps an event log and current state. By default,
reporters broadcast to the local subnet unless you configure a server
address. Signing authenticates reports. People who can observe the network
traffic can still read the contents. See the [fleet guide](FLEET.md).

## Children

The app is a network utility and is not directed at children.

## Changes

If what the app sends changes, this policy will be updated and the App Store edition will
ask for permission again before sending anything new to Anthropic. The app
already did this once: version 2 of the permission (2026-10-17) names the
network details above, so permission given under version 1 no longer counts.

## Contact

Questions about this policy: mitchphudson@gmail.com.
