<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Hostile-request harness for the intake web server

Stdlib Python (Linux: it uses `epoll`). A defensive test of **our own** server for ST-075 and ST-101 (RM2-09). **Not wired into CI or any service.** It is not `smuggler.py` or `slowhttptest`, which IMPL-RM2 §5 names.

```sh
python3 tools/load/harness.py --unix PATH --host ONION          # ONION: the configured host name
python3 tools/load/harness.py --tcp 127.0.0.1:8080 --host ONION # e.g. through socat
python3 tools/load/harness.py --list
python3 -m unittest discover -s tools/load/tests -t tools/load/tests
```

Options: `--only ID`, `--skip-slow`, `--hold N`, `--max-connections N`, `--max-seconds N`. A full run takes about 7 minutes at the documented limits: the harness never closes first, so each answered case also waits out the server's `LINGER_TIMEOUT` (2 s). Exit: 0 every case run passed, 1 a case failed, 2 refused target or could not check (failed control, limit page, deadline not exercised, bound reached, unreachable). A server that stops answering mid-run fails `control-after`, so that run exits 1.

The packaged socket is `/run/candor/source-web/http.sock` (`deploy/README.md`; IMPL-RM2 §5 says `/run/candor/web.sock`), mode 0660, so the caller needs that group. Run it against a test instance: it uses connection slots and rate-limit budget.

## Guard and bounds

- Targets: a unix socket, or a literal `127.x.y.z` / `[::1]` address. No host names, so nothing is resolved. The guard checks the address, **not what listens there**: a forwarder (socat, `ssh -L`) can lead elsewhere.
- Per run: 512 connections (cap 4096), 600 s (cap 900), 4 MiB sent, 64 MiB received; 256 KiB per response; at most 1024 held at once (`--hold`, default 32).

## What is checked

A case passes only if the server **closes the connection completely**, with at most one complete response and the expected outcome. End of stream is not enough, as a server that only shuts down its write side keeps the connection: after it the harness sends a byte now and then (over TCP nothing else shows the difference), and the case fails unless the connection hangs up within the margin (5 s). Two controls (`GET /en/`, and `POST /en/leave` with a cookie naming no session, which changes no state) must be 200 first, or nothing else runs; `GET /en/` is repeated at the end. A server that half-closes every answer therefore fails the first control, and no hostile case runs (exit 2). Most cases are built on those two requests, so that a server tolerating the hostile part answers 200. Not all can be: the decompression bombs, for one, are refused whether or not compression is accepted. Expected outcomes are the refusals of `crates/candor-intake-web` (500 uniform page, 405), read against 07 §5.1 and §11.

A slow case that is closed well before its documented deadline (more than 5 s early, or in the first half of it) is INCONCLUSIVE: the deadline was not seen at work. `slow-hold` is INCONCLUSIVE too unless every held connection was still open after the other request was answered. `slow-read` has no lower bound.

- ST-075: Transfer-Encoding and Content-Length ambiguity, CRLF and token syntax, request line and version, Host and duplicate fields, pipelining (also behind a slow body), two interleaved connections.
- ST-101: head, request line, header count and body over their limits (07 §11 names 413 for bodies; the server answers 500, SPEC-NOTES decision 6; both pass), `Content-Encoding` (two small bodies that would otherwise be accepted show whether it is ignored or decompressed; the gzip and deflate bombs alone cannot), slow PROXY line, head and body, a client that reads nothing, many unfinished heads at once.

## What is not covered

- Whether the server frees its slot or descriptor. Only what the client sees is checked: a server that shuts down both directions and keeps the socket looks as if it had closed. With a forwarder in between (e.g. `--tcp` through socat), the close checked is the forwarder's, not the server's.
- Anything through tor (ST-075 says tor → C-06): this talks to the web server's socket.
- Multipart uploads: size caps, the minimum upload rate, upload slots (they need a session).
- The 120 s write deadline: a page fits the socket buffer, so `slow-read` only shows that the server closes when nothing is read.
- Memory, CPU and descriptor use. "No exhaustion" here means only that requests are still served.
- Exhaustion at ST-101 scale: above 512 held connections the server answers the busy page by design, and `slow-hold` reports INCONCLUSIVE.
- Response headers and size classes (ST-074, AT-046), rate limits (ST-079), login timing, fuzzing (ST-043, ST-044), ST-100, ST-109, ST-122.

The self-tests run each case against a strict and a lax fake server (controls against one that refuses everything); fakes with one fault each cover compression, early closes, half-closes, the repeated `Sec-Fetch-Site` and `__Host-cpre` checks and, for the non-slow cases, status and response count. Passing against the fakes says nothing about Candor.
