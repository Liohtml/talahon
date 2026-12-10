# Post-investigation notification fan-out

**Audience:** the SOC agent (Talahon), reading this after de-anonymizing the report fields (6a) and before the report write-back (6b).
**Trigger:** every investigation, right after 6a and before 6b's write-back.
**Mandatory:** call it after every investigation (AGENT.md step 6d) —
every verdict and severity. **Failure mode:** do **not** fail the
investigation, but report that IT was not notified (see "What to do with
each outcome").

---

## What this is

Once the report draft is sanitized (step 6a) and before you write it back
to CoPilot (step 6b), CoPilot's
notification engine fans the result out to per-customer destinations
— Slack channels, email distribution lists, etc. — based on rules a
human admin configured in the CoPilot UI.

Your job is **one MCP tool call** — `mcp__copilot__DispatchNotificationsTool`
— with the relevant fields from the report you just wrote. CoPilot does
the rest:

1. Looks up the customer's notification routes
2. Filters by trigger + severity threshold
3. Formats the message body
4. Dispatches via Shuffle to the customer's authenticated apps
   (Slack, Teams, Outlook, Gmail, ServiceNow, PagerDuty, etc.)
5. Records the outcome in `notification_dispatch_log`
6. Enforces idempotency (re-runs are no-ops)

You don't need to query the routes table. You don't need to format the
message. You don't need to call Slack, email, or Shuffle yourself.

---

## When to call

Call exactly once per investigation, after 6a and **before** step 6b's
write-back, so the outcome can go into the report's recommended_actions (a
submitted report cannot be amended). If CoPilot refuses the call because
the report does not exist yet, treat that like any other failure. Do not call:

- For investigations that fail (status != 'completed') — the
  `severity_assessment` won't be reliable
- More than once for the same alert in the same run — CoPilot's
  idempotency log will skip duplicates anyway, but the wasted call
  shows up in dispatch logs as `skipped`

---

## How to call

Use the **`mcp__copilot__DispatchNotificationsTool`** tool. Auth and
base URL are handled by the same `copilot-mcp` server you already use
for `SubmitAiAnalystReportTool`, `SubmitAiAnalystIocsTool`, etc. — no
`bash`, no curl, no token juggling.

Arguments:

| Field | Required? | Source |
|-------|-----------|--------|
| `customer_code` | yes | from the alert (you queried it in step 1) |
| `alert_id` | yes | the integer alert ID, same as `ai_analyst_report.alert_id` |
| `trigger` | yes | always `investigation_complete` (see below) |
| `severity_assessment` | yes | same value you wrote to `ai_analyst_report.severity_assessment` |
| `summary` | yes | same value you wrote to `ai_analyst_report.summary` |
| `alert_name` | recommended | the original alert title — helps recipients identify it |
| `report_url` | optional | deep link to the report in CoPilot if you have one |

### The trigger field

Always pass `trigger: "investigation_complete"`. The trigger is the
*event type* that caused the dispatch — there's only one event type
right now (Talahon-driven investigations). Severity gating happens on
the route side via each route's `min_severity`, not here.

If you ever see another trigger value documented (e.g. for analyst-
review hooks or scheduled-sweep findings), use that one instead. The
mapping is: one trigger value per dispatch source, not per severity
band.

### Required fields

| Field | Source |
|-------|--------|
| `customer_code` | from the alert (you queried it in step 1) |
| `alert_id` | the integer alert ID, same as the one you wrote to `ai_analyst_report.alert_id` |
| `severity_assessment` | the same value you wrote to `ai_analyst_report.severity_assessment` |
| `summary` | the same value you wrote to `ai_analyst_report.summary` |

### Optional fields

| Field | When to include |
|-------|-----------------|
| `alert_name` | always, if you have it — helps recipients identify the alert |
| `report_url` | if your environment surfaces a deep link to the report (e.g. `https://copilot.example.com/incident-management/alert/<alert_id>`) |

---

## Handling the response

The endpoint returns a JSON body like:

```json
{
  "success": true,
  "message": "Dispatched 2 of 2 matching route(s) for customer 00001 alert 147",
  "routes_matched": 2,
  "dispatched": 2,
  "skipped": 0,
  "failed": 0,
  "outcomes": [
    {"route_id": 1, "route_name": "SOC Slack #alerts", "channel": "shuffle", "status": "sent", "latency_ms": 312, "shuffle_execution_id": "exec-abc123"},
    {"route_id": 3, "route_name": "IR Outlook distribution", "channel": "shuffle", "status": "sent", "latency_ms": 1840, "shuffle_execution_id": "exec-def456"}
  ]
}
```

### What to do with each outcome

| Field | Meaning | What to do |
|-------|---------|------------|
| `routes_matched: 0` | Customer has no rules for this trigger/severity — nobody was notified | Below the severity the investigation prompt (step 3c) says the routes start at, this is expected — no hint. Otherwise put `[High] IT-Benachrichtigung fehlgeschlagen (keine Route fuer <customer_code>/<severity>) – IT bitte manuell informieren` first in recommended_actions |
| `failed > 0` | One or more dispatches errored (Shuffle 4xx, kickoff timeout, etc.) | Mention it in your final summary (e.g. "note: 1 of 3 notifications failed — check the dispatch log"); if none succeeded, add the `[High] IT-Benachrichtigung fehlgeschlagen …` action from step 6d |
| `skipped > 0` | Idempotency hit — these were already dispatched | Don't worry about it — means the agent ran twice for the same alert |

If the tool call itself fails (403, network error, 5xx from CoPilot, JSON parse
error, etc.):

1. Log a warning to your turn output (a 1-line "notification dispatch
   failed: <error>")
2. **Do not retry**, **do not fail the investigation**, **do not block
   the rest of the analyst delivery**
3. Put `[High] IT-Benachrichtigung fehlgeschlagen (<error>) – IT bitte
   manuell informieren` first in recommended_actions (AGENT.md step 6d).
   This includes a 403 from CoPilot: never stop calling the tool because
   an earlier call was refused.

The investigation report is the primary deliverable. If the dispatch should
have reached IT and did not (see the table above and step 3c), the report
has to say so.

---

## What you do **not** need to do

- ❌ Query `customer_notification_route` directly
- ❌ Look up Slack channels, email addresses, or app handles
- ❌ Format messages for specific apps (Shuffle does this)
- ❌ Insert rows into `notification_dispatch_log` yourself
- ❌ Implement retry logic
- ❌ Track which alerts you've already notified about — CoPilot does

All of that lives in CoPilot's `app/notifications/` module. You're a
single-call client.

---

## End-to-end example

After completing investigation for alert 147 (customer 00001, severity
Critical):

```
# Step 6a de-anonymized the report fields; the report is NOT submitted yet —
# 6b (SubmitAiAnalystReportTool) comes after this call and carries its outcome.

# Step 6d — fan out via copilot-mcp:
mcp__copilot__DispatchNotificationsTool({
    customer_code: "00001",
    alert_id: 147,
    trigger: "investigation_complete",
    severity_assessment: "Critical",
    summary: "BloodHound CE healthcheck firing rule 200288 (curl). Confirmed false positive — Docker HEALTHCHECK on piHole agent 088. Recommend rule exception.",
    alert_name: "Curl process start",
    report_url: "https://copilot.example.com/incident-management/alert/147"
})
```

Response (typical, Shuffle route to Slack):
```json
{
  "success": true,
  "routes_matched": 1,
  "dispatched": 1,
  "skipped": 0,
  "failed": 0,
  "outcomes": [
    {
      "route_id": 7,
      "route_name": "SOC team Slack #alerts",
      "channel": "shuffle",
      "status": "sent",
      "latency_ms": 412,
      "shuffle_execution_id": "exec-abc123"
    }
  ]
}
```

That's it — continue with step 6b (write-back) and put the outcome in recommended_actions as described above.
