# AIO purpose-aware Smart Sub (design and offline preview)

Builds on the existing adaptive latency branch at 36dab5a. The new
optimizer.PreviewPurposeGroups helper is deliberately disconnected from
the daemon and public subscription handler. No live rename or publishing.

## Separate objectives

- Original inbound remarks with an uppercase G marker (G, G1, G2, etc.
  as delimited tokens) are gaming. All others are speed. Confirm actual
  production remark conventions before enabling; avoid substring matching
  that would classify Germany or GB as gaming. Stable identity remains
  node ID + inbound ID + configuration revision, never a display label.
- For speed, compare verified upload/download application goodput, with
  equal relative weight, reliability gates and the existing matched A/B
  evaluator. Absolute geographic RTT is not a speed ranking penalty.
- For gaming, compare actual end-to-end RTT against the same game or
  controlled equivalent destination. Gate on availability, loss and sufficient
  evidence. The initial offline ranking uses P95 RTT, then P50, measured
  jitter and loss as tie breakers; this is a shadow policy, not final tuning.
  A healthy 200 ms US path may rank below a healthy 100 ms German path
  for gaming, without being considered unhealthy. No fixed country RTT.
- Do not treat P95 minus P50 as measured jitter. UDP availability, loaded
  latency and packet loss need independent measurement before production.
- ISP codes are exactly IR (Irancell), MO (TCI), MCL (MCI), SH (Shatel).
  The best verified gaming option for the requested ISP gets a display
  prefix G-IR, G-MO, G-MCL or G-SH. Unknown evidence never earns a label.
  Resolve code using existing geoip canonical classification, not IP alone.
  Never overwrite global inbound names from per-ISP results: one inbound
  can win for multiple ISPs. Keep the original remark and stable ID.

## Smart Sub integration plan

1. Persist purpose-specific, revision-tagged and expiring rankings, separate
   from the existing analyzer HealthScore (which penalizes absolute RTT and
   is not a throughput rank). Do not reinterpret old rankings as speed.
2. Resolve the subscriber's actual ISP where possible. A proxied request may
   have an unrelated source ASN; unknown scope keeps original names and order.
3. Render speed entries first and gaming entries second. For raw URI lists,
   do not add fake section nodes; preserve metadata and credential bytes.
   VMess remark rewrites require safe decode/re-encode and format tests.
4. For supported group-aware clients, introduce separate SPEED and GAMING
   selectors and separate automatic groups only after validating membership
   and references. Keep rules, stable names, selection state and other
   upstream fields compatible. Never allow a speed auto group to test
   gaming entries or vice versa. Offer separate subscription feeds for
   clients that support only one latency-based automatic group.
5. A latency-based auto selector cannot guarantee maximum throughput:
   speed candidates must be prequalified by verified throughput evidence;
   latency selection within the speed pool still chooses by latency.
   For actual throughput-based client selection use verified support for
   that metric or an explicit recommended/manual speed choice.
6. Verify real client compatibility, exact remark naming, duplicate names,
   format round trips, stale/unknown ISP and metrics, no-link-loss,
   reference integrity, subscription refresh behavior and rollback.
   Keep opt-in and preserve original upstream output until all gates pass.

The offline preview does not establish provenance, workload equivalence,
statistical confidence, independent coverage or production safety. It has
no live telemetry wiring, endpoint geolocation, DNS automation or client
configuration changes. Those remain explicit integration milestones.
