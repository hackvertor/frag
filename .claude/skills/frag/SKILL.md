---
name: frag
description: Extract tokens (CSRF tokens, reset links, API keys) from a web page through CSS injection alone, using the frag command line. Use when testing CSS injection or HTML injection where JavaScript is blocked, when asked to demonstrate CSS exfiltration of a value in an attribute, or when asked to run frag.
---

# Running frag

frag writes a CSS payload. When a page renders it, matching rules request images
from a local collector, which rebuilds the token from those requests.

Only inject into pages the user owns or is authorised to test. If that isn't
clear from the conversation, ask before injecting. Running it against a local
test page is always fine.

Use `frag` if it is on the PATH, otherwise `node <frag repo>/bin/frag.js`.
`frag --help` lists every option.

## 1. Start a collector

Run this as a background task and leave it running:

    frag serve --port 3417 --bind 127.0.0.1

Then `export FRAG_SERVER=http://127.0.0.1:3417` in every shell that runs another
frag command. A port of your own matters: a collector holds one configuration,
and one already running on 3000 may be the user's.

If the target page is rendered on another network, `127.0.0.1` in the CSS won't
reach you. Ask the user whether to open a Cloudflare quick tunnel, and wait for a
yes. Tell them that it gives their machine a temporary public address, and that
requests to it from the internet, the target's included, are forwarded to frag
on their machine until you stop it. Only the requests payloads make are
accepted. Then add `--tunnel` to `frag serve`: it needs `cloudflared` installed,
and payloads use its address without further options. The address changes every
time, so keep the collector running until the token is in. If `frag serve` prints
`"tunnelReachable": false`, requests to the tunnel weren't arriving yet: tell the
user, and restart it for a new tunnel if nothing arrives.

If the user has an address of their own that reaches this machine, pass it as
`--collector` when writing payloads instead, and drop `--bind`. That exposes
frag's unauthenticated API as well, so tell the user.

## 2. Pick a mode

| You know | Use |
|---|---|
| The element, the text around the token, and its exact length | `frag payload`, then `frag token` |
| Only that a token is probably there | `frag blind one-shot`, then `frag blind tokens` |
| Nothing, or one-shot reported `ambiguous_field` | `frag blind recon`, `fields`, `extract`, `tokens` |

If you can see the page source, use targeted mode and read the selector, length
and charset from it. It gives the most reliable answer.

    frag payload --selector 'a[href*="token="]' --start 'token=' --end '&op=' --length 40 --out p.html
    frag token --wait 60

- `--length` must be exact. If you don't know it, use blind mode.
- Omit `--start` or `--end` when the token begins or ends the attribute value.
- `--charset` defaults to hex. Any letter after f, or any capital, means `alnum`;
  `+ / =` means `base64`; `- _` means `base64url`.
- For charsets other than hex, add `--exact` if the token is over ~30 characters
  and a ~4 MB payload (instead of ~1.6 MB) will fit. It is far less ambiguous.
- One-shot only looks for hidden inputs unless you add `--targets`.

## 3. Deliver the payload

Payload files are up to tens of MB. Never print or read one; build pages with
`cat`. The file is HTML (`<style>` elements), so insert it unchanged.

If the payload is too big for the injection point, use `--window 3` for hex
(~0.3 MB instead of ~1.4 MB, but more ambiguous). `--drop-scheme` saves a few
percent when the target page and the collector use the same scheme. Never use it
with the `file://` recipe below: nothing would be extracted.

Load every payload in a fresh page. For a local test page:

    { echo '<!doctype html>'; cat p.html target.html; } > test.html
    timeout 90 google-chrome --headless=new --user-data-dir="$(mktemp -d)" \
      --virtual-time-budget=20000 --dump-dom "file://$PWD/test.html" > /dev/null

If the user has to inject it, give them the file path and wait for them. Writing
another payload in the same mode discards the first one's configuration.

## 4. Read the result

Check the exit code first, then the JSON:

| Exit | Meaning | Next step |
|---|---|---|
| 0 | Recovered | Check `ambiguous` |
| 1 | Error | Read `error`; usually the collector isn't running |
| 2 | Bad usage | Fix the option named in `error` |
| 3 | No result yet | Usually the payload never rendered: see below |
| 4 | Requests arrived, no token | The options don't match the page: see below |

`"ambiguous": true` means every entry in `candidates` fits equally well. Report
them all, not just `token`. To narrow them down, use 4-char windows for hex (the
default) and `--exact` for other charsets, in targeted mode or `blind extract`.
`"caseUnresolved": true` means the letter case is unknown.

**Exit 3:** the CSS was stripped or truncated, a CSP blocks `style` or `img-src`,
the selector matches nothing, or the browser can't reach the collector address.

**Exit 4, targeted:** `start` or `end` is null if that text didn't match.
Otherwise recheck `--length` and `--charset`.

**Exit 4, blind:** look at each result's `status`. `none` means the field wasn't
found, `unsupported` or `failed` means its value isn't a plain token, and
`ambiguous_field` means several names matched, so switch to recon.

## 5. Finish

Stop the collector you started, and only that one. Delete payload files you
created. Say which mode and options worked, and whether the answer was unique.
