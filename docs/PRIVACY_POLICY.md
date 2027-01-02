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

This source describes the app as of 2027-01-02. The separate
App Store policy page may still carry the earlier wording.

## Summary

Net-DNS-Monitor checks your Mac's network and DNS connectivity and helps you
work out what is wrong when it breaks. The app has no advertising, usage
tracking or account. Network performance analysis happens on your Mac.
The app does not send diagnostic reports to the publisher. Direct downloads
can contact the publisher’s website for updates as described below.

Data leaves your Mac only in the cases below. The connectivity checks happen
with the default settings. Nearby announcements start off in both editions. Direct
downloads also require trust for the current connection. The other transfers require you to enable or request them.

## What stays on your Mac

The App Store edition uses its container. The direct edition uses local
settings and data folders under your account by default. These files stay on your Mac.

- Settings you choose.
- Incident reports, a forensic journal and connection history. They can
  contain IP addresses, network interface names, domain names and log text.
- Recent measurements, peer sightings, service-order recovery information
  and whether you dismissed the setup guide. A local incident timeline can
  include measurements leading up to an interruption and any steps taken.
- The Claude permission choice in the App Store edition.

Credentials saved in the app go to macOS Keychain. These can include an
Anthropic API key, Slack webhook URL, SMTP password, fleet machine key,
shared peer key and, on direct Premium builds, a private order key.
Corresponding environment values take precedence over saved credentials.

Removing the app alone can leave data behind. Remove its container or
the configured settings, report and log folders to clear local files.
Remove saved credentials separately in Keychain Access. The forensic journal
rotates at 50 MB and keeps one older copy.

## Connectivity checks

To test your connection, the app contacts the network addresses in its
settings. By default these are Cloudflare (1.1.1.1 and 2606:4700:4700::1111) and
Google (8.8.8.8 and 2001:4860:4860::8888). If none of
those answers a ping, it pings the name `dns.google` over IPv6, which also works
on IPv6-only networks. Fresh installs use `api.anthropic.com`, `www.apple.com` and
`www.microsoft.com` as DNS references and resolve any domains you add. These checks send ordinary connection attempts and DNS
queries. They carry no personal information beyond what any network
connection reveals, such as your public IP address.

## Local connection history and optional services

The connection timeline keeps timestamps, measured status, latency, loss,
available Wi-Fi signal, noise, channel load, roaming and DNS timings,
counts of peers reporting access or no access,
and short event labels. It uses an owner-only local database beside your
history. Hourly cleanup keeps up to 61 days and at most 180,000 rows at
cleanup. An additional event table stores up to 30 days or 400,000 entries
at cleanup. It records capture markers, outcomes, timings and a hash
of each configured service destination. Someone with the database could
match a known address against its hash. The table omits the address itself
and raw logs. Weekly summaries can include local network labels, application outcomes,
reported freeze durations and types of network changes. They
remain on this Mac and expire after 61 days as new reports are saved.
Extra checks during slow diagnosis, a profile test, **Test again** or a one-minute
capture use the same configured destinations. They can increase request frequency.
Historical comparisons and warnings use these local readings. A PDF
includes the summary reviewed in Preview and stays local until you share it.
When available, that preview includes nearby Macs' reported access counts
without peer names or addresses.

The menu shortcut registers one key combination with macOS. It does not
monitor typing. Reported freeze times, durations, changes in network
settings and diagnostic results stay in local history. DNS comparisons
use numbers in saved events and exports. Only the live comparison shows
the configured names. Monitoring profile names and selections are stored
in local settings. Creating a group does not enable any new checks.
Profile test records use a digest of the profile name and membership,
the test outcome and fixed descriptions of skipped checks. Someone with
access to the database could test a guessed configuration against its digest.

You can optionally enter an app name for a freeze. The app stores that
label as text in its private local database for up to 30 days, subject to
history cleanup. It never inspects your running apps to choose a name.
You can edit or clear the label in History. The current weekly comparison
uses these labels locally. Shared previews, PDFs and stored weekly
snapshots omit them.

Clicking an incident notification uses a random identifier to look up
the saved evidence on this Mac. The link carries no address, network name
or file path. Links expire after 30 days and may become unavailable sooner
if the associated evidence is removed.

Settings keeps a private draft beside your configuration on this Mac.
It can contain changed switches, numbers, recovery mode and built-in service
selections with their previous values. It excludes custom addresses, free
text and credentials. Saving or reloading clears the draft. Reviewing a
draft or backup makes no change to active settings.

Direct builds use macOS network information to recognize a connection.
Profiles store locally salted identifiers for the link, gateway, DNS and
signed peer sightings, plus your label, backup choice, recovery preference,
reliability counts and recent measurements. The separate repair ledger keeps
attempt times and step names across restarts. The App Store build skips
this network identification.

Service checks start off. They send DNS queries, TCP connections and, for
HTTPS sites, a TLS handshake and a request for headers to selected hosts.
The presets contact Zoom, Microsoft Teams, Microsoft 365, OpenAI or Anthropic.
They do not sign into those services or send meeting contents. A destination
can see the source address and request time. Private server names can reach
your configured resolver. Direct downloads require a trusted connection.
Remove service selections to stop these checks.

## Optional performance measurements

Performance monitoring starts off. If you enable it, the app uses recent ping
and traffic measurements. Direct builds can read the default route, VPN
status, Wi-Fi signal, noise, channel, cached channel use and access point
changes where macOS allows it. The app requests no Wi-Fi scan. The App
Store edition skips this route and wireless inspection.

To recognize a connection, the direct app derives a local identifier from
the interface, gateway and available network name or cached gateway
hardware address. Performance history stores the derived identifier,
a random local salt, last-seen time and numeric measurements. It omits
the raw network name, gateway address and access point identifier. The
identifier can link visits to a network. Keep this history private.

The app keeps up to 30 readings per metric for up to 12 networks. It drops
networks unseen for over 30 days as it samples and saves new history.
Turning monitoring off leaves stored history in place. Performance alerts
and detected roaming can also appear in your local journal.

**Active probes** require a second opt-in. They make a system DNS lookup for
the first configured domain or the ping hostname, try the configured IPv4
and IPv6 TCP targets, and request Apple's connectivity page over plain HTTP.
An observer on the network can read or change the HTTP response. The app
does not follow sign-in redirects, submit credentials or save the page.

http://captive.apple.com/hotspot-detect.html

## History, export and local explanations

**Preview** shows the proposed summary locally. **Export…** saves a copy
in your configured reports folder and opens it. You choose whether and
where to share it. Review the dates, times, durations, detection labels,
counts and available pre-incident measurements before sending. The export
excludes the raw report, journal and free-form logs.

**Explain readings** works locally without a model by default. If you set
a local model on a direct build and choose this action, the app checks
the installed model through the Ollama service on this Mac at
`127.0.0.1:11434`. For a supported local model, the app sends that service
the counts by detection type, latest type and available comparison
durations. The request excludes raw logs, device names, addresses and
incident timestamps. Only use a local service you trust. Clear
`local_ai_model` and restart to disable model requests.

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

Ordinary healthy checks produce no diagnosis request. If you enable
`deferred_analysis`, a transport failure can leave up to eight redacted
incident requests in memory for up to 24 hours. A request can be retried
once after recovery, subject to the current key and any required consent.
Quitting discards pending retries. The local journal can include the result.

If you explicitly request the router AI check on a supported direct
edition, it sends the router form settings, routing table and forwarding
state to Anthropic. The app masks hardware addresses and applies the same
sensitive string list.

Requests use your own API key and are subject to Anthropic's privacy policy.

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

Peer discovery starts off. Direct builds also require trust for the current
network. The Mac App Store edition uses the choice in Settings. When it is on, the
app broadcasts this Mac's name, peer ID, listening port and monitor
status on the local network. If the app has results for internet reachability
or DNS resolution, it includes those results so other copies on the same
network can compare them.

The app checks nearby subnet addresses when it can read the interface
list. This filter is unavailable if macOS denies that information. By
default the announcements are unsigned. With a shared peer key, each
receiver verifies group membership. Any member can report any name or
status and anyone able to see the packets can read them. Require signed
messages in Settings to prevent unsigned operation if the key is missing.
To start or stop announcing, change peer discovery and restart the app.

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

## Updates for direct downloads

When you choose **Check for updates** or opt into automatic updates,
the app requests release information for your edition from the publisher's
website over HTTPS. Automatic checks start off. The website and its hosting
provider can see ordinary connection information such as your IP address.
Downloading a Premium update also sends your private order key to verify
your purchase. Routine version checks omit the key. The requests exclude
network readings, reports and logs. The App Store manages updates to
its edition. The website's privacy notice covers purchases and hosting.

https://netdnsmonitor.com/privacy/

## Children

The app is a network utility and is not directed at children.

## Changes

If what the app sends changes, this policy will be updated and the App Store edition will
ask for permission again before sending anything new to Anthropic. The app
already did this once: version 2 of the permission (2026-10-17) names the
network details above, so permission given under version 1 no longer counts.

## Contact

Questions about this policy: mitchphudson@gmail.com.
