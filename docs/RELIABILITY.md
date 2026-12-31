# Reading a connection incident

## First walk through the dashboard

1. Open **Overview** and look at **Last check**. If you want to observe an
   unfamiliar network before allowing repairs, choose `observe` in
   **Settings…** and restart the app. The Free edition is read-only.
2. Select **Check setup** to check your configured targets without triggering
   repairs or alerts. The app reports these results separately from regular
   monitoring. Review permissions in **Diagnostics**. Missing access can
   leave a reading unavailable.
3. Check **Evidence** and **Next step**. In **Network health**, compare this
   Mac's ping, recent LAN peers, the router or another configured LAN target,
   the internet by address, DNS and any configured backup. **No reading**
   means the app lacks evidence. The LAN target list starts empty.
4. Choose your recovery mode and optional measurements in **Settings…**.
   Restart for settings marked as requiring it. **Finish setup** dismisses
   the guide. **Check setup** stays available.
5. After a problem, use **History** to review the sequence and **Diagnostics**
   to inspect detailed measurements, actions and logs.

## Interpret the evidence

| What you see | What to check next |
|---|---|
| Monitoring needs attention | The last result may be stale or the monitor may have failed. Check permissions and targets before changing the network. |
| Ping stopped replying but internet and DNS passed | The target may filter ICMP. Compare a second target before declaring an outage. |
| Internet by address passed and DNS failed | Compare the same lookup on another device using the same resolver. Check VPN and DNS settings. |
| Internet by address failed | Check the active link and router. If peers can reach the internet, start with this Mac. If several peers also fail, investigate the shared path. |
| Checking that recovery holds | Wait for the configured consecutive successes. A successful repair command alone cannot establish recovery. |
| Connected, with reduced performance | Review the measurements against this network’s usual range. A warning alone does not start repairs. |

The default incident checks run every 30 seconds. Two consecutive failures
open an incident and two consecutive successes clear the incident gate.
The five-second ping heartbeat also tracks interruptions. A DNS incident
can stay open while ping succeeds. A blank monitoring result supplies no
failure evidence. **Measured** describes a check result. Cause confidence
summarizes supporting evidence and carries no numerical probability.

### Compare nearby Macs

Desktop peer discovery broadcasts this Mac’s hostname and health. It starts
on for direct downloads and off for the Mac App Store edition. Allow Local
Network access if you want to compare Macs. The map counts peers heard
within the displayed interval. A silent peer could be asleep, disconnected
or blocked by policy. The map summarizes the configured checks without scanning the LAN.

For signed messages, use **Credentials → Set shared peer key…** on each
trusted Mac with the same randomly generated secret of at least 32 characters.
Enable `peer_require_auth` to keep discovery off if the key goes missing.
Restart each app and check for **signed** on the map. Keep clocks within
30 seconds of one another. A signed group can still read and report any
member's name or status, and observers can read the traffic. Unsigned peer
reports carry low confidence. The optional Fleet panel uses a separate
administrator service and separate machine keys. See the [fleet guide](FLEET.md).

## Learn what is usual on this network

Enable `performance_enabled` to sample automatically and show **Test
performance**. Select that button to refresh between polls. Repeated clicks
cannot make the same heartbeat count twice. Both performance monitoring
and additional active probes start off.

The direct app uses the current connection to select a local baseline.
Each metric needs six previous readings before a comparison. Its usual
value is the median of up to 30 recent samples. Learning pauses during
observed connectivity loss. After a network change, allow time for the
loss window to refill. If macOS hides the network identity, the app skips
learning and comparison. The App Store edition skips route and Wi-Fi
inspection, so it can display available measurements without a network
baseline.

- **Round-trip time (RTT)** measures how long a ping takes. **Jitter** here
  averages the absolute changes between successive sampled RTTs, up to six
  changes. **Loss** uses the recent ping window.
- **Down** and **Up** show observed traffic in Mbps. An idle connection may
  show zero even on a fast link. The monitor generates no bulk traffic.
  During heavier traffic it compares RTT with the idle reference. Extra
  delay can suggest bufferbloat. Other traffic or radio changes could also
  explain the increase.
- **Wi-Fi** can show signal, noise, signal-to-noise ratio, channel and
  cached channel use when macOS and the access point supply them. A change
  of access point on the same network can indicate roaming. Cached data
  can lag a channel change. A tunnel route alone cannot identify a VPN.
- **Additional probes** require `performance_active_probes`. They time a
  system DNS lookup, compare TCP responses from configured IPv4 and IPv6
  targets and check Apple's sign-in detection page. A cached DNS answer can
  be fast. Even a refused TCP connection shows a response. Different servers
  may answer the two address families. A redirect or changed page may mean
  a captive portal or filtering. Verify the network before entering credentials.

**Performance watch** flags an unusually large change or a steady rise
across four comparable readings. Two successive fresh warnings for the
same metric trigger a notification. This is an early warning, with no
guarantee of an outage. Increase `performance_sensitivity` to warn sooner
or decrease it for fewer warnings. The default is 1.0 and the range is
0.5–2.0. The four baseline switches control comparison and learning for
RTT, loss, DNS and throughput. They leave the available readings visible.
The [privacy policy](PRIVACY_POLICY.md) describes data retention and
the destinations of optional probes.

## Choose a recovery policy

These modes apply to direct builds that support network repairs.

| Mode | What happens during an incident |
|---|---|
| `observe` | The monitor runs checks and skips repair steps. |
| `assist` | Review **Approve repair…** in Overview. **Run once** covers one proposed step. The app rechecks the diagnosis before applying it. |
| `automatic` | The default permits eligible repair steps and leaves network switching manual. |
| `resilient` | Also allows automatic switching and return when failover is configured, available and its checks pass. |

Existing settings with failover enabled and no explicit recovery mode use
`resilient`. The App Store edition cannot change network service order or
run privileged repairs. No mode automatically toggles a network service.

The default `repair_budget` allows four ladder repair attempts per running
monitor in a rolling hour, including approved, partial and failed attempts.
Zero blocks these attempts. The default `repair_cooldown_seconds` holds
the same step for five minutes. Restarting clears the session limits.
Set `maintenance_window` to a local time interval such as `23:00-06:00`
to pause ladder repairs and automatic return during maintenance. Leave it
blank for normal operation. Explicit manual controls are separate.

If **Roll back…** appears, review the saved network service order before
choosing **Restore**. This reverses a recorded service-order change. DNS
flushes and DHCP renewals cannot be undone this way. Check the outcome and
subsequent readings. Recovery notices are on by default and can be disabled
with `recovery_notifications`.

## Review and share an incident

Select **Day**, **Week** or **Month** for the last 24 hours, 7 days or
30 days. Enter search terms and press Return or **Refresh**. Review the
readings before detection, steps, rechecks, peer observations and recovery
when present. A possible report matched by time is only a lead. Recorded
downtime counts overlapping intervals once inside the selected period.
Gaps in monitoring and expired records prevent an uptime guarantee.

Choose **Preview** to inspect a summary for IT or your provider. The local
timeline may contain private names and logs. The preview includes times,
durations, detection labels, counts and available prior measurements.
It excludes raw reports, logs and standalone manual actions. **Export…**
saves the reviewed text locally and opens it. Changing the filters requires
another preview. Review the text before sharing it yourself.

**Explain readings** compares retained incidents from the last 30 days.
Its built-in summary works without an AI service. On direct builds an
optional local model can suggest explanations from aggregate data.
Treat generated explanations as hypotheses. An incident ending after a
repair cannot prove which action restored service.
