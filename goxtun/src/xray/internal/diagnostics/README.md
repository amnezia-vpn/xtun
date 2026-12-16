# UDP diagnostics in profiling builds

The Darwin/cgo memory profiler emits `XTUDP1 <session-id> <JSON>` through the
existing `Verbose` callback. The session ID matches `XTQA1`, whose format is
unchanged. UDP diagnostics run wherever this existing profiler is active; the
Xray JSON `loglevel` does not control this callback. No server or JSON
configuration change is required.

The C API needs a `verbosefCb` callback to receive the records. Its existing
`wrapLog` supplies a no-op Go function for a null C callback, so passing null
does not disable profiling work. A nil internal Go `Callbacks.Verbose` does
disable the profiler; this distinction is unchanged by UDP diagnostics.

## Connection timings

Each completed TCP dial attempt emits a `tcp_dial` event. A `dns_open` event
covers one physical legacy DNS mux open, including retries and bootstrap.
It ends before the asynchronous response header is read. Both events carry
`start_ms` from the same clock as XTQA1, `duration_ms` and `result`
(`ok`, `timeout`, `canceled`, `refused` or `error`).

`dns_open` has a per-instance `open_id` and a `resolver` address or `shared`
for the overflow pool. TCP attempts that inherit this context carry the same
`open_id`. An existing HTTP/2 connection can serve an open without a new TCP
dial. A shared connection may serve other requests too.

## Reading the records

`event: "flow"` contains a stable UDP flow `id`, `src`, `dst`, packet and byte
counters, maximum observed payload sizes, `age_ms`, and `idle_ms`.
`state: "closed"` freezes age/idle at closure and adds `closed_ago_ms` when
nonzero. A closed record means the xtun UDP handler exited; it does not identify
whether the cause was a timeout, cancellation, or error.

`src` is the application's address and port; `dst` is its original destination.
Uplink counters measure data read from gVisor into Xray; downlink counters measure
data successfully written back to gVisor. They do not prove delivery to an
upstream server. Uplink packets consumed by Xray's DropUDP handler are included.
Payload sizes describe what the existing read/write API exposed; a datagram
truncated by a receive buffer cannot be reconstructed by this diagnostic.

For destination port 53, the `dns` object contains:

| Field | Meaning |
| --- | --- |
| `start_ms` | Flow creation time on the same timeline as `tcp_dial` and `dns_open` |
| `admit_ms`, `admit_result` | Time inside Pool.Admit, including any wait for a new worker, and its result |
| `first_query_ms`, `first_query_id` | First parsed query |
| `first_reply_ms`, `first_reply_id` | First parsed reply, even for an unrelated ID |
| `first_match_ms` | First reply matching the first query by ID, name (case-insensitive), type and class, regardless of RCODE |
| `queries`, `replies` | Parsed uplink queries and downlink responses |
| `first_name`, `first_type` | First parsed query in this flow |
| `last_name`, `last_type`, `last_query_id` | Latest parsed query |
| `last_reply_id`, `last_rcode`, `last_truncated` | Latest parsed reply; RCODE is the decimal four-bit header code, e.g. `0` success or `3` NXDOMAIN |
| `unparsed` | Packets outside the supported DNS form, including invalid or truncated packets |
| `other` | Parsed DNS with an unexpected query/response direction |

The parser accepts standard QUERY messages with exactly one question and checks
name encoding and section boundaries. It does not interpret resource bodies or
EDNS extended RCODEs. Port 53 alone is not evidence that a packet is valid DNS.
The three `first_*_ms` offsets start at UDP flow creation. Subtract
`first_query_ms` from `first_match_ms` for the delay from the first observed
query. A repeat never restarts this clock. Missing timing fields mean the
event was not observed in that snapshot. Zero is a valid duration or ID.

DNS names are logged in plaintext with JSON escaping. Only the first and latest
question are retained per flow; the records are not a complete query history.
There is no payload dump, process/app attribution, QUIC classification, or
decryption of DoH/DoT/QUIC. UDP:443 alone does not establish a protocol or domain.

`event: "summary"` reports all tracked UDP in `live`, their maximum current idle
time in `max_idle_ms`, and diagnostic coverage in `detailed_live` / `omitted_live`.
`closed_overwritten_total` and `log_rows_omitted_total` expose lost detail records.
`log_bytes` counts this diagnostic's output before the current summary, including
prefixes and one newline per callback, but not any wrapper added by the host.

## Cost and output limits

The existing worker emits a batch every five seconds and one batch when stopping.
Admission and first DNS observations make a flow eligible for the next batch.
Other live updates require a packet count change and a 30-second gap. Quiet flows
remain represented in summaries; a retained final record is eligible immediately
after closure. No extra goroutine or packet buffer is introduced.

| Limit | Value |
| --- | --- |
| Pending TCP dial and DNS open records | 32 combined, newest dropped on overflow and counted in `timing_drops_total` |
| Simultaneously detailed UDP flows | 256; additional flows retain aggregate tracking |
| Pending closed records | 32; oldest overwritten on overflow |
| Detail records per batch | 16, subject to the byte limit |
| Bytes per record / batch | 4 KiB / 12 KiB, including prefix and newline |
| Bytes per profiling session | 256 KiB; one `event: "limit"` notification, then no further UDP diagnostic output |

Timings and flows share the byte limits. Details rotate across eligible flows.
Flow records deferred by the batch byte limit are retried. The last batch
may omit final records for some flows.
Coverage limits affect diagnostics only, not forwarding or timeouts.

Packet observation retains no payload buffers. The tracker, timing queue and
256 flow detail structures occupy about 235 KiB before allocator rounding on
arm64. Snapshots, JSON formatting, stack growth and the host's log storage add
cost. Actual iOS `phys_footprint` needs a device measurement.
