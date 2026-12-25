<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# The information site (C-37)

`c37/` is a static template for the public page that tells people how to report safely. It has
no scripts, forms, cookies or third-party resources. It is **not publishable as it is**, and it
cannot be completed today.

## Why it cannot be completed yet

Placeholders starting `TODO-NOT-BUILT-` need tools that do not exist. Do not fill them by hand.

| Placeholder | Needs |
|---|---|
| `TODO-NOT-BUILT-WHO-READS-REPORTS`, `-DATE-GRANULARITY` | A generator that reads signed configuration (`specs/05`, GC-01) |
| `TODO-NOT-BUILT-PROTECTION-PAGE` | Plain-language page generated from `specs/03` section 5 (ANON-013) |
| `TODO-NOT-BUILT-LEGAL-COMPULSION-INVENTORY` | Per-release inventory (PRIV-002) |
| `TODO-NOT-BUILT-QR-IMAGE` | A QR generator |
| `TODO-NOT-BUILT-AT-TEST-RESULTS` | Assistive-technology test runs (`specs/26`) |

The signed address statement (`specs/16` section 11.1) also has no signing tool. Text about the
Candor Source App and its download link is left out because the app is not built.

## Placeholders you supply

`TODO-OPERATOR-*`: organisation label, onion address, verification words, info-site address,
standby address, status text, external reporting channels (have counsel check them) and the
accessibility statement. The template is English only and has had no translation, legal,
readability or accessibility review.

Also add `/.well-known/security.txt`, starting from
`tools/release/templates/security.txt.operator.template`.

## Hosting rules (`specs/17` section 4.11, `specs/16` section 11.3)

- On no Candor host and in no Candor zone. No CDN, third-party proxy or WAF.
- Access logs off. No analytics. This follows META-024 (`specs/03`) and `specs/16` section
  11.3. `specs/17` section 4.11 still allows up to 24 hours of aggregate logs; the two
  disagree, so use the stricter rule.
- HTTPS with HSTS preload (`specs/16` section 11.3). Send the same Content-Security-Policy as an HTTP header, plus
  `frame-ancestors 'none'`, and an `Onion-Location` header.
- For high-risk organisations (`specs/21` section 6.3, D1 or D2) and independent channels, host
  it outside the organisation's own web stack.
- Do not offer any download of the Source App or an installer there.
- Record the hosting at go-live and re-attest it every quarter.

## Publish the address safely

Publish offline first (posters, cards, payslip inserts). On intranets use plain text, never a
link, with "Don't open this at work. Copy it into Tor Browser at home." The full list is
`specs/18` section 8.2.

## Check the files

Command: check the unedited template.

```sh
python3 qa/c37_check.py docs/operator/c37 --template
```

Command: check a filled-in copy before publishing.

```sh
python3 qa/c37_check.py /path/to/your/site && python3 tools/release/securitytxt_lint.py /path/to/your/site/.well-known/security.txt --operator
```

The check is deliberately strict and refuses anything outside a small subset:

- HTML: the elements and attributes the template uses, lowercase, double-quoted values, plain
  comments, and only the entities `&amp;` `&lt;` `&gt;` `&quot;` `&#39;`. At most one
  `<meta charset>`, `utf-8`. The first warning may hold only `p`, `strong` and `em`, at most four
  of them and none empty, and its text must be exactly the template's: nothing added, removed or
  reworded, and no no-break or other wide spaces.
- The only stylesheet is `style.css`. Invisible and direction-changing characters are refused.
- CSS: `font-family`, `line-height`, `max-width`, `padding` and `border` with small values. No
  quotes, `url()` or `@` rules.
- Files: text files, PNG images and the statement's signature.
- Template: no onion or e-mail address anywhere.
- Before publishing: every page has the same `Onion-Location`, and every onion address in any
  text file (pages with their comments and alt text, `style.css`, `security.txt` and any other
  `.txt`, `.json` or `.css` file) is listed as active or standby in `onion-address.json`. The
  statement and its signature are not searched. There is no exception for the project VDP
  contact in `security.txt`: give an `https` or `mailto` URI for it, not an onion one. Write each
  address in one piece; a `<br>` in the middle of it is reported.

The check reads files only. It does not render the page, so look at the first screen yourself
at 320 by 568 pixels: the work-device warning must be there, and the allowed `padding`, `border`
and `line-height` values can still push part of it off. It does not judge what the rest of the
page or an image says, so read that for anything that contradicts the warning. It does not
decode JSON or URL escapes, or read addresses inside images. It does not test your server's
headers or logs, or the statement's signature.
