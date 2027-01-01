# App Review for macOS 1.0 (5) — Guideline 2.4.5

**Historical drafts.** The publisher replied on January 1, 2027 with the
incoming UDP explanation and steps for both versions, then submitted
1.3 (6). See the [submission checklist](APP_STORE_CHECKLIST.md) for the
review status. Do not resend these drafts.

Apple’s November 18, 2026 message asks why the app needs
`com.apple.security.network.server`. **Keep the entitlement for this build.**
A second Mac can initiate contact. The first Mac must listen for announcements
and answer health checks, even when it has never contacted that peer. Discovery
is off by default. A reviewer launching one copy won’t see another Mac.

The September 28 Guideline 2.1 request was about a new developer account.
The November 18 reply included a launch recording. The later message asks
specifically about incoming connections. The earlier Notes mentioned UDP
but omitted the receive and reply behavior and how to see it.

## Before sending

1. Check the latest message and selected build in App Store Connect. These
   drafts cover 1.0 (5). Retain the review attachments and contact details.
2. Under **Edit → App Review Information → Notes**, save section 2 and verify
   the saved text. Use **Reply to App Review** for section 1. Send the reply
   before resubmitting. Apple allows correspondence until resubmission.
3. Wait for App Review to respond. The November message offers a clarification
   path. Resubmitting immediately starts another review and closes the current
   exchange. If Apple asks for a change to the binary, address it and verify
   a new build before resubmitting.

Apple explains when to reply and when to resubmit at
<https://developer.apple.com/help/app-review/after-submitting-for-review/review-status/>
and how to reply at
<https://developer.apple.com/help/app-store-connect/manage-submissions-to-app-review/reply-to-app-review-messages/>

## 1. Reply to App Review

```text
Hello App Review,

Net-DNS-Monitor 1.0 (5) uses com.apple.security.network.server for optional LAN peer discovery. This lets a user compare two Macs to see whether a connectivity problem affects one Mac or both.

Discovery is off until the user enables it. The app then listens on UDP port 45737 by default. Another Mac can initiate contact by announcing its presence or sending a health check. This Mac receives those announcements, updates the dashboard and answers an incoming health check with a direct UDP reply (pong). The listener is needed even when this Mac has sent no request to that peer.

To verify, run the app on two Macs on the same IPv4 subnet with broadcast traffic allowed. On each Mac, choose Open dashboard from the menu bar, then Open settings under Tools. Under LAN peer discovery, change Enabled from no to yes. Leave UDP port at 45737. For a quick test, set Announce every (seconds) to 10. Click Save, quit and reopen both apps, then allow Local Network access if prompted.

In each dashboard, look under OTHER MONITORS ON THIS NETWORK for the other Mac’s name, address and status. One Mac alone can show “none discovered yet”.

Please continue reviewing build 1.0 (5). Thank you.
```

## 2. App Review Information → Notes

```text
Net-DNS-Monitor 1.0 (5) • Mac App Store

INCOMING CONNECTIONS AND GUIDELINE 2.4.5
The app uses com.apple.security.network.server for optional LAN peer discovery. Comparing two Macs helps a user tell whether an outage affects just one device or the network. Discovery is off by default because it shares the Mac’s hostname and connectivity status.

When enabled, the app binds a UDP socket (default port 45737). Another copy can initiate contact without a prior request from this Mac. The app receives broadcast announcements, records peer status and responds to incoming unicast health checks with a UDP pong. It also sends announcements and health checks. Outbound checks and services use com.apple.security.network.client.

HOW TO SEE THE LISTENER IN USE
1. Use two Macs on the same IPv4 subnet with peer traffic and broadcasts allowed. On each Mac, open the menu-bar item, choose Open dashboard, then Open settings under Tools.
2. Under LAN peer discovery, change Enabled (broadcasts hostname + health) from no to yes. Keep UDP port at 45737 on both. For a quick test, set Announce every (seconds) to 10 instead of 300.
3. Click Save, quit and reopen both apps. Allow Local Network access if macOS asks. After an announcement, look for the other Mac’s name, address and status under OTHER MONITORS ON THIS NETWORK in the dashboard. A single Mac can show “none discovered yet”.
4. To restore defaults, set Enabled to no and the interval to 300, save, quit and reopen.

WALKTHROUGH AND CORE FEATURES
The video attached to our November 18 review reply starts at launch on a physical Mac. It shows the dashboard, Ping now, Run full diagnosis, mini window and Settings using a sandboxed demonstration copy built from the same source as the submitted build. The two-Mac test above is separate.

This free menu-bar utility helps Mac users and IT support diagnose internet and DNS problems. No account, sign-in, sample files, subscription, in-app purchases or user-generated content. One Mac is enough for the core checks. Choose Open dashboard, then Ping now or Run full diagnosis. A healthy connection can yield no incident. Reports are stored locally. This sandboxed edition performs no privileged repairs. Its Python runtime and diagnostic code ship in the signed app. The app downloads no executable code.

EXTERNAL SERVICES AND PRIVACY
Default checks use the system resolver, Google and Cloudflare public addresses for reachability, and Cloudflare for direct DNS checks. The control lookup of api.anthropic.com is DNS only. Optional Claude diagnosis requires the user’s own Anthropic API key and explicit in-app consent before sending diagnostics. Permission can be withdrawn from the menu. Optional Slack webhook and SMTP alerts require user configuration. No advertising, analytics or tracking in the app. The Privacy Policy is available from the menu.

REGIONS AND CONTENT
Features are the same wherever the app is distributed. This is a network diagnostic utility. It offers no regulated services or protected third-party media.
```

## 3. Verification and optional additional evidence

The archived release package matched the build receipt. The signed app passed
strict, deep signature verification. Only the main executable carries the
network server entitlement. The Python helper inherits the sandbox.
The archived Notes matched the receipt too.
The relevant source is revision `725bf871c781d3962dde6b3015784afe0e3cffe5`.

- `distribution.default_overrides` starts discovery off. The setting and the
  port are restart-only. `App._peer_tick` starts the listener when enabled.
- `PeerNetwork.start` binds an IPv4 UDP socket. The reader calls `recvfrom`.
  `_handle` records announcements and calls `_reply_pong` for an incoming
  probe. The dashboard shows the peer registry. This works independently
  of the fleet server, which the Store edition omits.
- An external Python interpreter loaded the archived app’s peer modules and
  verified incoming announcements and probe replies over loopback. The
  separate sandbox probe verified UDP bind. Neither test establishes a
  two-Mac exchange in the signed app or the macOS permission prompt.

If Apple asks for a demonstration, record section 2’s two-Mac test on an
isolated test LAN with non-personal device names. Show launch, the saved
settings, relaunch and the peer row. Restore defaults on both Macs afterward.
If no peer appears, check Local Network access, matching ports, broadcast
support and client isolation. A single Mac cannot demonstrate a second peer.

Apple explains UDP send and receive permissions at
<https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.network.server>

### Recording a follow-up if requested

`scripts/appstore/record_demo.py` wraps `screencapture -v` and an `ffmpeg` H.264 encode.
It captures the full screen, and the terminal needs Screen Recording permission
(System Settings → Privacy & Security → Screen Recording).

Quit the app first so the video starts at launch.

```bash
cd /Users/mitch/dev/net-dns-monitor
python3 /Users/mitch/dev/net-dns-monitor/scripts/appstore/record_demo.py start
# Perform the two-Mac test in section 2.
python3 /Users/mitch/dev/net-dns-monitor/scripts/appstore/record_demo.py stop
```

Use a clean desktop. Review the full recording for private information before
attaching it to the existing thread. Keep recordings out of version control.

## 4. Historical checks from October 2026

These checks predate build 5. Recheck any relevant item against the next
candidate before relying on it. The November message identifies only the
incoming network entitlement.

| Risk | Where | Option |
|---|---|---|
| **Not yet run on an IPv6-only NAT64 network (Guideline 2.5.5).** Mitigated: the heartbeat pings `2001:4860:4860::8888`, then 8.8.8.8 and 1.1.1.1, then the name `dns.google` with `ping6`, which uses the NAT64-synthesized address (`/sbin/ping` is IPv4-only and an IPv6 literal may have no route on Apple's test network). The diagnosis DNS query tries `2606:4700:4700::1111` before 1.1.1.1, and the TCP probes use `socket.create_connection` on IPv4 literals, which macOS rewrites for NAT64. Measured only on a dual-stack network. | `netdnsmonitor/app.py` (`ping_heartbeat`), `netdnsmonitor/ping.py`, `netdnsmonitor/dns_query.py` | On a second Mac, hold Option and open System Settings → General → Sharing → Internet Sharing, tick **Create NAT64 Network**, join this Mac to it, and run the build. The heartbeat should stay green and no "network failed" banner should appear. https://developer.apple.com/support/ipv6 |
| Alert banners now post through `UNUserNotificationCenter` (the deprecated `NSUserNotificationCenter` is gone from the alert path). The store build has no `osascript` fallback, so a `denied`, `no-bundle` or `unavailable` status means no banner; the log line says so. Not yet run from the signed app bundle. | `netdnsmonitor/user_notify.py`, `netdnsmonitor/alert.py` | In the built app, trigger **Test network alert**. macOS should ask for notification permission; after Allow, a banner appears and `~/Library/Logs/net-dns-monitor.launchd.log` shows no `[user_notify]` or `[alert] notification not` line. After Don't Allow, no banner appears and the log shows `notification authorization denied`. |
| The privileged-repair and network-order source still ships (`privileges.py` with the sudoers writer and its administrator dialog, `repair_executor.py`, `failover.py`), switched off by `distribution.detect()`. The Notes say so. | `netdnsmonitor/distribution.py` | Split the privilege probes the tick path uses (`privileges.primary_interface`, `granted_commands_now`) out of `privileges.py`, then delete the sudoers writer from the store bundle as `prune_store_bundle` deletes the router. Not done: it touches the tick path and no rejection precedent names it. If a review cites 2.4.5(v) or 2.5.19 for root privileges, this is the module to remove first. |
| The `api.anthropic.com` control lookup runs before AI consent. It is a name lookup through the system resolver; nothing is sent to Anthropic, and the Notes and the privacy policy disclose it. | `netdnsmonitor/config.py` (`control_domain`) | A neutral control domain in the store build would remove the question; `distribution.default_overrides` is where to set it. |
| The hosted privacy policy is older than `docs/PRIVACY_POLICY.md` (checked 2026-10-17): it says peer discovery is on by default and that declining the Local Network prompt stops router checks, and it lacks the IPv6 addresses. The Support page (`index.astro` in the same directory) says macOS asks about the local network at first launch and that allowing it lets the app check whether the router answers; since build 4 the prompt appears only when LAN peer discovery or a local monitor target is configured. The hosted pages are what App Review reads. | `llms-explorer` repository, `site/src/pages/net-dns-monitor/privacy.astro` and `index.astro` | Mirror `docs/PRIVACY_POLICY.md` into the first, correct the Local Network paragraph in the second, and deploy before submitting. |
| The Support and Privacy Policy pages sit inside the llms-explorer site, whose navigation carries a "Support the project / Help fund the work" link. Guideline 3.1.1 and 3.2.1 scrutinize donation links reachable from reviewed pages. | `llms-explorer` repository | Serve the two net-dns-monitor pages without the site navigation, or remove the funding link from that layout. `https://llms-explorer.com/net-dns-monitor/app-review-demo.mp4` returned 404 on 2026-10-17; attach the recording instead. |
| `LSMinimumSystemVersion` is 26.0 again (TASK-423, 2026-10-17). The build now uses a python-build-standalone interpreter (`minos 11.0`) instead of Homebrew's (`minos 27.0`), and `build_appstore.py` refuses a bundle with any binary above 26.0. Measured on an ad-hoc bundle; a launch on a real macOS 26 Mac has not been done, and `altool --validate-app` has not been run on a package built this way. | `scripts/appstore/build_appstore.py`, `docs/APP_STORE_SUBMISSION.md` section 4 and 4.3 | Build 4 from `.venv-store` (section 4), then test-launch on a macOS 26 Mac if one is available. |

Research behind this: rabbithole report (session scratchpad, 2026-10-02) citing
https://developer.apple.com/app-store/review/guidelines/ and
https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy
