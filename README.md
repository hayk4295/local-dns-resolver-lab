# Local DNS Resolver Lab

A small, non-recursive DNS server and matching command-line client. Use it to
tell the difference between a missing hostname and a hostname that has no record
of the requested type. The sample uses reserved names and documentation IPs.

## Run

Requires Python 3.10+ on Linux, macOS, or Windows, with no packages or admin
access. There is nothing to install and no system DNS setting to change.

Start the lab in one terminal:

```sh
python dns_lab.py serve zone.example.json --port 8053
```

In a second terminal:

```sh
python dns_lab.py query monitor.lab.test A --port 8053
python dns_lab.py query monitor.lab.test AAAA --port 8053
python dns_lab.py query router.lab.test AAAA --port 8053
python dns_lab.py query missing.lab.test A --port 8053
python dns_lab.py query example.org A --port 8053
```

| Query | Status | Result |
|---|---|---|
| monitor A | NOERROR | 192.0.2.20, TTL 90 |
| monitor AAAA | NOERROR | 2001:db8::20, TTL 90 |
| router AAAA | NOERROR | No answer, also called NODATA |
| missing A | NXDOMAIN | No such name in this zone |
| example.org A | REFUSED | Outside the lab zone; no network lookup |

Both tools use UDP on `127.0.0.1` only. If port 8053 is busy, use a different
high port in both commands or start the server with `--port 0` and copy the
port from its `READY` line. Stop the server with Ctrl+C. The reference client
uses normal DNS messages but only decodes this lab's simple responses.

## Try this

Add an AAAA entry for `router.lab.test` (use `2001:db8::1`), restart the
server, and repeat the router query. It should change from NOERROR with an empty
answer list to NOERROR with exactly one address. Then query
`ops.lab.test` for A: it has a descendant but not an A record, so it still
differs from an entirely missing name.

## Checks and limits

```sh
python -m unittest -v
```

The integration test starts the actual server and uses the actual CLI over UDP.
Wire tests exercise record types, DNS status codes and bounded message
handling. This is an authoritative lab, not a public resolver: no forwarding,
cache, TCP, EDNS, DNSSEC, compressed questions, wildcard or CNAME processing,
or SOA records / negative caching. Some normal DNS clients add EDNS
automatically; use the included client. The test fixture and returned addresses
should not be used as production configuration.
