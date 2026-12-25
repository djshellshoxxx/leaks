# Reference External Watcher (static part)

Fetches the anonymous static pages of a Candor onion service through a local Tor SOCKS5 proxy
and compares them with a digest list made from a release tree. References: ST-155, CE F33,
ADR-035(1), ARCH-050. Python 3.10+, standard library only.

**This is a partial watcher. It does not meet ST-155, NET-046 or the 36 §15.4 duties, and it
is not wired into CI or any service. Nothing runs it on a schedule.** It is engineering work
that has had no human review and no external audit.

## Use

Make the digest list from a checkout of the release you expect the instance to run:

```sh
python3 tools/watcher/watcher.py generate --out /tmp/release.json
```

Check one instance through a running Tor (SocksPort on loopback):

```sh
python3 tools/watcher/watcher.py check --release /tmp/release.json --onion ADDRESS.onion --proxy 127.0.0.1:9050
```

The report is JSON on stdout. Exit 0: every route matched. Exit 1: a mismatch. Exit 2: could
not check (a bad argument or list, an internal error, no working proxy, or no reply byte before
the deadline). A mismatch outranks "not checked". Never treat 2 as a pass.

Once one byte of a reply has arrived it is judged, because a browser acts on what it receives.
A reply that is short, not closed, too long or not HTTP/1.1 is a mismatch. A Tor circuit that
breaks or stalls in the middle of a reply therefore gives a false mismatch; read the findings.

Run the tests (they use a fake SOCKS5 server on loopback, no Tor and no network):

```sh
python3 -m unittest discover -s tools/watcher/tests -t tools/watcher/tests
```

## What is compared

Routes: `/`, `/en/`, `/en/safety`, `/en/safety/tips`, `/en/status`, `/en/new`, `/en/login`,
`/robots.txt`. These are the GET routes of 11 §5.5 that need no session.

- Status line, response head length, exact header names, order and values, CSP included.
- `Set-Cookie` is only the pre-session cookie in its released form (pages), or absent
  (`robots.txt`). `X-Pad` holds only padding.
- `robots.txt`: SHA-256 of the whole body.
- Pages: body length, SHA-256 of the one inline stylesheet, and a strict allow-list of markup.
  Scripts, images, frames, event handlers, inline `style`, refresh tags, off-site links,
  comments and anything outside the grammar are reported. So is an element that is not closed
  in order, anything inside `<title>`, anything but `<path>` inside `<svg>`, and a form in a form.
- Forms, inputs, buttons and labels must have the released attributes and values for their page
  (`forms.py`). Header, main, footer and the Leave form must be there, and on `/en/login` the
  passphrase form, field and button, each inside exactly the elements and classes the release
  puts around it. So is the skip link: its class is the one released class that can lay content
  over the page, so it is accepted nowhere else and may hold text only.
- Each kind of finding (protocol, header names, header values, sizes, page) has its own limit
  of 16 per route, so a report can be cut short within a kind.

There are no other assets to fetch: the source UI has no sub-resources (SW-19 is withdrawn).

## Fail-closed rules

- The only address ever connected to is the loopback proxy. The onion name goes to the proxy
  as a SOCKS5 domain name. There is no direct connection and no fallback.
- Only checksum-valid v3 `.onion` names on port 80. Redirects are reported, never followed.
- Head, body and list sizes are bounded, and one deadline covers each whole fetch. Reading
  stops at the size limit.
- Each fetch sends new random SOCKS credentials, which asks Tor for a separate circuit.

## Not covered

- **The server can tell the watcher apart from a source.** The request is only `Host` and
  `Connection: close`, not Tor Browser's headers and ordering (16 §15.1, NET-046). A hostile
  server can serve the watcher a clean page and everyone else a modified one.
- **Signed running manifest, transparency log and attestation:** not verified. The manifest
  and log formats are not built. The digest list is unsigned and comes from whoever ran
  `generate`, so it is only as good as that checkout.
- Operator Statement, Key Directory checkpoints and witnesses.
- Page text, translations, operator-configured content, and the template set as such. A change
  of wording (including a warning or honesty line replaced by other text) is not noticed.
- Removed or moved elements other than those listed above: the protection banner, warnings,
  honesty lines, links, lists, whole sections and the `/en/new` form can vanish unnoticed
  (padding hides the change of length). Their order and nesting are not checked.
- Whether a page is visible. No browser is run. A required element that is where the release
  puts it can still be pushed far off screen by added content (an oversized `<svg>` icon, many
  line breaks), covered by very long text in the skip link, or have its text emptied or
  replaced. These rules rest on the released stylesheet; a new positioned or hiding rule in it
  needs a new look at them.
- `/en/new`: which channels and modes are offered comes from the instance's configuration, so
  any well-formed channel id is accepted.
- Anything behind a form or session: POST responses, logged-in pages, error and busy pages.
  Modifications aimed at particular sessions or delayed ones are invisible to any watcher.
- Locales other than the production list in the tree.
- Scheduling (random intervals, at least 4 a day, two vantage points), watcher signing keys
  (K39), publication of results, and alerting OVERSIGHT.
- The ST-155 lab injections and 7-day soak have not been run, and the watcher has not been run
  against a real Tor daemon or onion service.

## Files

| File | Job |
|---|---|
| `watcher.py` | command line and report |
| `socks5.py` | the only network path |
| `onionhttp.py` | strict bounded HTTP/1.1 (parses hostile input) |
| `markup.py` | strict page grammar (parses hostile input) |
| `structure.py` | element nesting and positions (judges hostile input) |
| `forms.py` | released forms, required elements and their positions per page |
| `compare.py` | one response against one listed route |
| `releaselist.py` | digest list format and validation |
| `tree_release.py` | digest list from the Rust sources |

`tree_release.py` reads the sources as text and stops if a construct it relies on changes
shape. It repeats the stylesheet minifier of `candor-source-ui`; if that changes, the watcher
reports a mismatch until this copy follows. `markup.py` and `forms.py` hold the allowed markup
of the watched screens; a template change there needs the same update, and no test ties the two
together yet.
