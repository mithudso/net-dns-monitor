# Reading a connection incident

## First walk through the dashboard

1. New installations start in **Observe** with nearby sharing off. Open
   **Overview** and wait for the first complete reading. Free remains
   read-only. If the Mac cannot identify a connection, desktop monitoring
   continues with automatic changes and nearby sharing paused.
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

## Read the overview

**Current status** gives the latest result and when it arrived. Four
readiness scores estimate how comfortable a connection may be for video
calls, gaming, browsing and remote work. Expand **Show estimates** to
see recent latency, changes in latency, loss and available DNS timing.
Scores use up to twelve consecutive checks in the last five minutes. The
most constrained metric limits the score. An identified connection needs
three distinct timed replies. On an unidentified path one fresh reading
can give a low-confidence estimate. Scores cannot measure throughput or
predict an application's performance during a real call.

**Applications** summarizes the most recent scheduled checks. A fresh
Teams or Zoom endpoint failure replaces the **Video calls** score with the
affected name. **Remote work** also reflects the Microsoft 365, OpenAI API
and Claude API presets. The path score remains in **Show estimates**.
Custom endpoints appear separately. A failed endpoint check alone cannot
establish that everyone using the service is affected.

**Test again** compares the previous internet and DNS readings with a
fresh test. It retries failing or unusually slow endpoints. When none
stand out it tests all permitted configured endpoints. The same network
trust and VPN checks apply. The result stays visible for five minutes.
Manual readings appear as diagnostics in history. They cannot initiate
repairs, change an alert streak or confirm recovery. A missing observation
means the result is unknown.

An overall DNS pass can hide one failing work site. Compare the individual
**Name** and **Control** lines for timeouts and unavailable names. A missing
result appears as *not checked*. Retests use configured names only. Select
**Diagnostic retest** in History to see the numbered comparison. The numbers
identify positions in that test, which can change when you edit Settings.
The preview and PDF both use “to” between the earlier and later results.
A successful overall lookup with a failed name appears as partial DNS.
Missing observations remain incomplete or unknown. When a saved test from
an older release contains conflicting results, History uses the surviving
numbered outcomes to correct the summary. A partial result resets the
two-pass count for repair follow-up.

**What's wrong?** displays a likely cause with confidence. **Show reasoning**
lists supporting evidence and limits. **What should I do?** gives a next
step. **What changed?** includes the recent recap, comparisons and a link
to individual incidents. The built-in explanations run locally without a model.

**Check setup** shows the result for each configured DNS name and control.
An aggregate pass can still leave a name failing or unchecked. A result
expires after two polling intervals or one minute, whichever is longer.
Changing the connection or probe settings invalidates the result. Repeat
the check after any required restart.

Under Setup, choose **Installation health** to check the running edition,
version, build and location. Direct builds compare the login and supervisor
configuration with the current executable and look for other matching
app bundles in the user and system Applications folders. A configured
startup job can still be disabled by macOS. The app never removes copies
or edits startup jobs during this check. The sandbox reports its own copy.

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
The five-second ping heartbeat shows amber on repeated misses and requests a
confirmation poll. Only a confirmed connectivity incident turns the status red. A DNS incident
can stay open while ping succeeds. A blank monitoring result supplies no
failure evidence. **Measured** describes a check result. Cause confidence
summarizes supporting evidence and carries no numerical probability.

### Compare nearby Macs

Peer discovery broadcasts this Mac’s hostname and health. It starts off.
For direct builds, trust the current network and enable discovery in Settings.
Changes to its DNS or gateway suspend this permission pending review. Allow Local
Network access if you want to compare Macs. The map counts peers heard
within the displayed interval. A silent peer could be asleep, disconnected
or blocked by policy. When an address check fails, the current diagnosis,
recap and replay distinguish nearby Macs with access, Macs reporting
no access and mixed results. If nearby Macs disagree, compare the paths
and VPNs before assigning a cause. The map summarizes the configured checks without scanning the LAN.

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
0.5–2.0. Separate switches control RTT, loss, DNS, throughput and application
comparisons. They leave the available readings visible.

**Compare application response times** uses regular checks already
recorded on this network. Enable performance monitoring and select at
least one application. The monitor compares the same endpoint and outcome,
so a redirect has its own usual time. It needs 20 comparable earlier timings
and uses up to 120 from the past week, within the latest 1,536 regular
service readings on the network. References refresh with history every
ten minutes. The two most recent readings are held out. At default sensitivity,
two consecutive checks must exceed the median by at least 100 ms, 75%
of that median and three median absolute deviations to show a warning.
The monitor skips these comparisons on unidentified networks.
The [privacy policy](PRIVACY_POLICY.md) describes data retention and
the destinations of optional probes.

## Choose a recovery policy

These modes apply to direct builds that support network repairs.

| Mode | What happens during an incident |
|---|---|
| `observe` | The monitor runs checks and skips repair steps. |
| `assist` | Review **Approve repair…** in Overview. **Run once** covers one proposed step. The app rechecks the diagnosis before applying it. |
| `automatic` | Permits eligible repair steps and leaves switching manual on a trusted profile. |
| `resilient` | Also allows automatic switching and return when failover is configured, available and its checks pass. |

Existing settings with failover enabled and no explicit recovery mode use
`resilient`. The App Store edition cannot change network service order or
run privileged repairs. No mode automatically toggles a network service.

The default `repair_budget` allows four ladder repair attempts on a direct installation in a rolling hour, including approved, partial and failed attempts.
Zero blocks these attempts. The default `repair_cooldown_seconds` holds
the same step for five minutes. Direct builds retain attempt limits across restarts.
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
30 days. Search dates use the Mac's local day across episodes, manual
actions and replays. The period export identifies its UTC timestamps.
Enter search terms and press Return or **Refresh**. **Clear search**
keeps the selected period and resets the reviewed preview. Review the
readings before detection, steps, rechecks, peer observations and recovery
when present. A possible report matched by time is only a lead. Episode spans combine overlaps and omit ping-only events. Spans can include
unobserved time. Use the separate coverage calculation for measured downtime.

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


## During a stall

Choose **I'm having a problem** in the menu or Overview. Choose
**Working again** to record the end, even if the diagnostic minute has
already finished. The global shortcut **Control–Option–Command–F** toggles
the same controls when available. A time you report is a symptom duration.
Only scheduled observations can establish downtime or confirm recovery.
A new mark during an existing capture keeps its original sampling deadline.
Sleep or a change of network leaves the end unconfirmed.

After the ending is saved, Overview shows a short diagnosis for five
minutes. Choose **View this freeze** from the menu or Overview to review
that recording. A new freeze clears the shortcut to the previous one.
Find earlier reports in **History**. The comparison shows available latency,
loss, DNS timing, Wi-Fi signal and scheduled application checks in three
periods. **Before** covers up to five minutes. **During** covers the time
you reported. **After** uses up to the next minute of ordinary readings.
Refresh the report after a minute to see later results. Missing readings
remain unknown. The heartbeat buffer can run out during a long freeze.
A late success cannot fill a gap in the reported interval.

### Identify an affected app

In a freeze replay, use **Affected app** to choose or type a short app
name. Choose **Save app**. Clear the field and save to remove the label.
The app never scans running processes. A label describes what you were
using and cannot establish which service caused the problem.
Search for “Teams freeze” to find matching reports. App labels stay out
of the reviewed text and PDF. The current **Weekly** view recalculates
counts from retained labels, including any corrections.

The marker links five minutes of available history to the next minute of
observations. If the freeze lasts longer, the replay follows scheduled
readings through **Working again**, including any gaps. The extra probes
keep their original one-minute limit. Look for **Related** entries in the
unfiltered picker to inspect overlapping service and network incidents.
It cannot reconstruct checks missed before you clicked. A read-only
worker tries the configured address and DNS checks every five seconds.
It also samples enabled services when permitted. Only one extra connection
check can run at once. Slow or missing results leave gaps. The capture stops
if the Mac sleeps or its known network changes.

A separate timer also records background checks on the normal schedule
when diagnosis, repairs, log collection or analysis delay a regular poll.
Extra observations leave the normal incident decision, repair policy,
service alerts, trend scoring and downtime calculation unchanged.
Regular monitoring continues under your chosen recovery mode.

### Automatic sampling and power use

Both **Capture slowdowns automatically** and **Low-power mode** start off. Automatic capture
starts the same read-only minute after two missed replies in three heartbeats,
three consecutive replies of at least 150 ms, or three consecutive timing
changes of at least 40 ms. A 15-minute cooldown follows a capture start.
You can still mark a stall manually. Low power mode pauses automatic captures,
limits routine performance sampling to once every five minutes on a steady
connection and skips hidden Diagnostics updates. Ordinary probes, heartbeat,
manual tests and incident detection keep their schedules.

### Replay one incident

Choose **Review incidents** or open **History** and scroll to **Incidents
and reports**. Pick a period, optionally select a network, then select a
capture or interruption. Search by app, failure stage, network label, local
date (YYYY-MM-DD) or type such as “freeze” or “retest”. Press Return to
apply all terms together. For example, “Teams TLS” finds the matching
service even when another application failed at the same time. Select a
result to preview and export only its evidence. Clear the search to return
to the period report. Filtering happens before the menu limits.

The app keeps up to 100 completed or stopped
windows for up to 30 days, even after high-volume measurements roll off.
An interruption follows the recorded failure through the next successful
check or break in evidence. The picker lists up to 100 interruptions and
100 captures, retests and symptom markers combined, plus up to 100
application incidents. Click a macOS alert to jump to the exact saved
incident across restarts, even if it has left this list. An expired link
or an alert without a saved incident cannot select another incident. A replay includes
up to 8,192 timeline events.
A network change ends the previous observation with recovery unconfirmed.
Unidentified readings cannot establish a common path, duration or recovery.

When address checks fail, the replay and redacted report show the highest
counts of nearby Macs reporting access and no access at a failed check.
Those peaks may come from different checks. A peer can appear repeatedly.
No reports leave the comparison unknown. A peer with access suggests
checking this Mac's Wi-Fi, routes and VPN. Several failures suggest checking
the shared path. Neither observation establishes a cause.

The timeline includes available changes during the preceding five minutes.
Compare gateway and DNS changes, wake, Wi-Fi roaming, a tunnel route or a
VPN connection with the first failed check. Times indicate when the app
observed a change. A nearby change alone cannot establish its cause.
Radio and VPN readings depend on available performance monitoring data.
A tunnel by itself does not establish that a VPN is connected.

Use **Preview** and inspect the redacted text before **Export…** or **Save PDF…**.
This selection exports just one incident. Choosing another incident, typing
a search or changing a filter clears the previous approval. Select **All
incidents in this period** to prepare a period report again.

## What just happened?

Use the menu or Overview within five minutes of a stall. The recap uses
recent heartbeats, completed address and DNS checks, available Wi-Fi
measurements, peer evidence and selected services. It leaves diagnosis
and repair to the regular monitor. A short problem can fall between checks.
Select a calendar day in History and zoom to an hour or ten minutes.
Click or drag the chart, or move the slider, to inspect the same moment
across latency, loss, DNS, Wi-Fi, application failures, repair attempts
and connection status. **Show on timeline** zooms to a selected incident.
Choose
**Latest** to follow new events. Service failures show the stage and the
first successful response after a failure. A response only tells you that
the endpoint answered at that time. The view loads up to 8,192 recent
events and transitions. Recent observations retain detail. Older periods show representative
readings from 15-minute buckets. Gaps have no interpolated measurements.
Enable the optional menu sparklines for eight latency and loss samples.
Full height represents 200 ms or more and 100% loss respectively.

Fresh DNS configurations add independent Apple and Microsoft references.
A single blocked name can leave other sites usable. The monitor distinguishes
name, timing and incomplete-check failures. A resolver incident requires
at least two distinct failing references and no successful lookup.
Existing explicit domain choices are preserved. Add a second reference if
a single failed name currently produces an inconclusive diagnosis.

## Trusted connections and applications

On a direct build, review the network label and backup choice in Settings,
then choose whether to trust the identified connection in Overview.
Labels can distinguish home, work, hotel and hotspot connections.
Review the trust dialog before enabling peer announcements, service checks
or repairs. Automatic actions depend on the current identity, gateway and
DNS settings. A tunnel can obscure the underlying link. The monitor
declines to assign a trusted profile if the association is ambiguous.
Network identity is a local hint. Leave unfamiliar networks private.
A local profile remembers signed peer sightings, preferred backup,
healthy readings, reliability counts and the selected recovery mode.
In Assist, review the expected impact before approving one step.
History lists actions and rechecks. The comparison uses up to four
readings on each side of a repair within five minutes on the same network.

**History → Networks** shows 30 days of recorded repair attempts by network
and repair type. Two consecutive passing address and DNS checks within five
minutes count as observed recovery. Another attempt, a gap or a change of
network can leave a window incomplete. Several repairs in a single ladder
share one outcome. These totals update with the archive and cannot establish
causation. Skipped steps and expired approvals are excluded.

Choose up to twelve optional service checks. Available presets are
`zoom`, `teams`, `microsoft365`, `chatgpt` and `claude`. A custom check
can use an HTTPS origin such as https://example.com
or a server such as `tcp://nas.local:443`. A `vpn://intranet.example:443`
check requires positive evidence of a connected VPN. Compare public
and VPN results when diagnosing split DNS. The App Store build has no
local VPN inspection. Only configure destinations you intend to contact.
HTTPS checks request headers, omit credentials and never follow redirects.
The view distinguishes reachability, handshake timing and HTTP response.
Connection jitter and failed checks cannot measure audio or video quality
inside an active call. Service failures never initiate a repair.

In **History → Apps**, select a service to view seven days of hourly
mean response times, including timed HTTP redirects and access challenges.
Empty hours have no timed responses. The median, 95th percentile and sample
count describe total responses and completed DNS, TCP, TLS and HTTP stages.
Regular, diagnostic and older measurements are separate. Earlier versions
did not retain individual stage times. A redirect, authentication request,
access denial, paused VPN check and missing observation each have distinct
labels. Optional application alerts start off. Two consecutive
failed regular checks trigger a notice and the next regular success
reports recovery. An intermediate redirect or authentication challenge
breaks the failure streak but leaves the incident open. A later scheduled
success reports that the endpoint responded again with recovery time
uncertain. Gaps, missing readings, a VPN pause, sleep and changes of
network prevent this follow-up. An endpoint response cannot confirm a
meeting or sign-in worked.

Failures confirmed in one sampling round share a single notification.
Recoveries in that round share a separate notification. Click to review
the group, then choose a service to inspect its evidence. **Apps** and
Settings explain when alerts are off, paused or unavailable. The App Store
edition cannot identify a network across checks, so application alerts
are unavailable there. Use **Test again** or individual readings in **Apps**.

The same two failures create an application incident even with alerts
off. **View incident** opens the first active service incident after it
has been saved. **Incidents and reports** lists the others. Each replay
shows the failed stages and concurrent internet checks. Select **Preview**
to review a summary with numbered services before exporting. Only a
subsequent scheduled pass in the same continuous sequence confirms
recovery. Application failures alone add no provider downtime.
Grouping requires an identified connection.

### Monitoring profiles

Open **Settings → Application monitoring → Monitoring profiles**. Use
**Add or edit…** and save a group such as Work with Teams, Microsoft 365,
DNS and VPN. Each of up to eight profiles shows its members separately.
A group can reference a disabled endpoint. Enable that check separately
to collect readings. Profiles leave network trust, probe scheduling and
repair policies unchanged.

In Overview, choose **Test Work** for a profile named Work. The app checks
only the enabled dependencies in that profile, once per selected endpoint.
The result explains skips such as a missing VPN, a disabled endpoint or
probe settings waiting for a restart. The test leaves alerts, scheduled
statistics and recovery decisions unchanged.

Search History by profile name or “profile test” to find a diagnostic
after relaunch. A complete test, an error and a test that skipped every
dependency all retain a verdict. The archive includes the reasons checks
were skipped. Editing or removing a profile can leave the generic
**Profile test** label on older records. The export uses numbered
endpoints and omits the local name.

When the connection passes but a service fails or stays unusually slow,
the menu bar shows an app issue count. Check Overview for the specific
endpoints and any simultaneous passes.

### Settings and restart

Check preset services or enter custom endpoints. **Compact**, **Trend**
and **Dashboard** adjust the menu trend and startup view. **Menu bar only**
leaves both the dashboard and console closed at the next launch. It preserves
the current trend preference. Open either available window from the menu.

Search by name, group or key. **Changed only** includes unsaved edits and
saved values waiting for reload or restart. Reopening Settings after a
relaunch offers a local draft of compatible switches, numbers, recovery
mode and preset-only service lists. Text fields and custom endpoints stay
in the current session. **Preview previous** displays the latest
backup, leaving redaction strings and hidden settings unchanged. A
damaged newest backup blocks the preview. **Save** applies the reviewed
edits. **Reload** discards the draft and reads the saved values. Alert and weekly report
changes take effect on reload. For changes requiring a restart, follow
the installation-specific guidance. A confirmed restart is available
only with a matching supervised installation and saved settings.

## Trend warnings and reports

With performance monitoring enabled, four progressively worse checks
on the same identified link can warn about loss, latency or DNS time.
The displayed fraction counts earlier, distinct warnings followed by
a confirmed interruption within ten minutes. Incomplete follow-up without
an observed interruption is excluded. A small historical sample has
limited predictive value. Warnings make no configuration changes.

Trend warnings use a separate baseline of at least 24 earlier healthy readings
on the same connection within a week. **Networks** shows hits, false
alarms, missed interruptions and incomplete follow-up. It also compares
problems with and without weak signal, noise, high channel use, roaming
or traffic when those readings exist. These associations suggest checks
you can repeat. They cannot prove a cause.

**Weekly** refreshes locally as samples arrive, normally every ten minutes.
It compares the last seven days with the preceding seven, summarizes
recurring problems and lists problem hours in local time. The latest
snapshot of each calendar week replaces the earlier one. Turn off weekly
reports in Settings to stop creating them. There is no automatic delivery.

**Application reliability** ranks services by incidents, then failed checks.
Each incident counts once in the period containing the second linked
scheduled failure, even when the first occurred in the prior period.
A later scheduled pass for a continuing incident is listed separately.
Median recovery measures time from first failure to scheduled pass.
Use **Weekly → Review incident** to open the original evidence for a
confirmed incident in the current two-week comparison. The selector
honors the network filter and pages through 100 entries at a time.
Weekly summaries still cover all networks. Uncertain and missing recoveries stay separate. Compare the number of
checks before comparing failure counts. A missing reading cannot confirm
availability. Reported freezes have their own count and median duration.
Changes observed on the same network within five minutes before an incident
or freeze are counted once even when multiple services failed together.

## Prepare a provider report

Choose a connection above the chart. This filters the chart, Timeline,
Apps and report measurements. Networks and Weekly compare connections.
Older incident files lack a network identity. Choose all networks to
search them. Their text is omitted from a single-network export. When the period
or its comparison includes multiple identities, choose one to enable
a preview. Unidentified checks cannot be assigned to a named connection.
If identification is unavailable, an unscoped report can span connections.

Choose **Preview** and review the text before **Save PDF**. The report
compares the selected day, week or month with the preceding equal period.
Peak hours are 18:00–23:00 in the Mac’s local time. Connection statistics
cover recorded checks for the selected scope, independent of incident search terms. Coverage
requires adjacent measurements on the same path within 1.6 polling
intervals. Sleep, monitoring gaps and unfinished intervals contribute no
measured downtime. A router that responds during an interruption does
not establish an ISP fault. Both text and PDF export stay on this Mac.
