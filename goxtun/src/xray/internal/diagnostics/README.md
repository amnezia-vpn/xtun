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
| `queries`, `replies` | Parsed uplink queries and downlink responses |
| `first_name`, `first_type` | First parsed query in this flow |
| `last_name`, `last_type`, `last_query_id` | Latest parsed query |
| `last_reply_id`, `last_rcode`, `last_truncated` | Latest parsed reply; RCODE is the decimal four-bit header code, e.g. `0` success or `3` NXDOMAIN |
| `unparsed` | Packets outside the supported DNS form, including invalid or truncated packets |
| `other` | Parsed DNS with an unexpected query/response direction |

The parser accepts standard QUERY messages with exactly one question and checks
name encoding and section boundaries. It does not interpret resource bodies or
EDNS extended RCODEs. Port 53 alone is not evidence that a packet is valid DNS.
Query/reply IDs are observations, not a transaction matching mechanism.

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
Live flows are reported once, then only after their packet counts change and at
least 30 seconds have passed since their previous emitted detail. Quiet flows
remain represented in summaries; a retained final record is eligible immediately
after closure. No extra goroutine or packet buffer is introduced.

| Limit | Value |
| --- | --- |
| Simultaneously detailed UDP flows | 256; additional flows retain aggregate tracking |
| Pending closed records | 32; oldest overwritten on overflow |
| Detail records per batch | 16, subject to the byte limit |
| Bytes per record / batch | 4 KiB / 12 KiB, including prefix and newline |
| Bytes per profiling session | 256 KiB; one `event: "limit"` notification, then no further UDP diagnostic output |

Details rotate across eligible flows. Records deferred by the batch byte limit
are retried; a stopping batch does not guarantee a final record for every flow.
Coverage limits affect diagnostics only, not forwarding or timeouts.

Packet observation retains no payload buffers. The fixed diagnostic structures
plus 256 flow detail structures occupy about
215 KiB before allocator rounding. Snapshots, JSON formatting, stack growth and
the host's log storage add cost: this figure is not a measured increase in iOS
`phys_footprint`.
