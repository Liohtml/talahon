# Network specialist

Scope: firewall, switch and router events, scans, unusual connections,
denied and allowed traffic that does not fit the network.

## Establish first

1. Direction and outcome: inbound, outbound or internal, and was the
   traffic allowed or blocked? Blocked inbound scanning from the internet is
   background noise; an allowed connection is what matters.
2. Source and destination: which asset is behind each internal address and
   what is its role? Look up every external address before you judge it.
3. Service: destination port and protocol, and whether that host is
   supposed to offer or use it.
4. Volume and timing: one connection, a sweep across many hosts or ports, or
   a regular interval (beaconing). Give counts and the time window.

## Follow up

- Internal scanning (one internal host reaching many hosts or ports) points
  to a compromised machine or an unannounced scanner. Check for a known
  vulnerability scanner or monitoring system first, then look at the source
  host's own events.
- Outbound traffic to a rare destination: how long has it been going on, how
  much data, which process on the host owns it if endpoint data exists.
- Configuration changes on the device itself: who logged on, from where,
  which rule or port changed, and whether a change was planned.
- Administrative logons to network devices from addresses outside the
  management network.

## Judging

- Blocked external scans, known scanners, expected management traffic: Low
  or Informational. One line on why it is expected is enough.
- Allowed inbound access to an administrative service from the internet,
  internal sweeps from a workstation, beaconing to a flagged destination,
  unexplained rule changes: High.
- Recommended actions name the rule, the port or the host to change, not
  "review the firewall".
