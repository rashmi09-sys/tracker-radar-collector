# FormLeakCollector: pre-submission form disclosure detection

Status: research prototype in a personal fork. Not submitted upstream; not affiliated with or endorsed by DuckDuckGo. Built with extensive AI assistance (Claude); the author designed the experiments and reviewed the results.
Base: `duckduckgo/tracker-radar-collector` at `fa45ed0` (2026-11-19).

## Problem

Scripts on a page can read what a person types into an email or phone field and send it, often hashed, before the form is submitted. Senol et al. measured this on the top 100k sites ("Leaky Forms", USENIX Security 2022) with a fork of an older version of this crawler. Today's upstream crawler cannot observe it: `RequestCollector` does not keep request bodies, and `APICallCollector` does not watch `HTMLInputElement.value`.

## Prior work, and what this does not claim

Leaky Forms already built: Fathom-based email field detection (better than the selector heuristics here), keystroke filling of email and password fields, link-clicking to reach login and signup pages, Consent-O-Matic consent handling, input-value sniff detection, and an offline Python leak detector covering more transformations than this matcher (sha3, sha512, salted hashes, rot13, zlib, lzstring, custom maps, up to three nested layers) plus blocklist checks against Disconnect, WhoTracks.me, DuckDuckGo TDS and uBlock Origin. None of that is re-claimed here.

## What this adds

1. **Runs inside the current upstream collector lifecycle** (`init` → `addTarget` → `postLoad` → `getData`), registered through `main.js` like every other collector, with output in the standard per-site JSON under `data.formLeak`. No offline post-processing step.
2. **Phone numbers** (as typed, digits, E.164, and their sha256/sha1/md5) as well as email.
3. **Receiver relationship classification** against the top-level page where the typing happened: same-origin, same-site (eTLD+1 via the public suffix list, `tldts`), or cross-site; plus `knownTracker` only against a list the caller supplies (`null` when no list is given, never `false` by default).
4. **Privacy-minimised output**: no identifiers, no hashes, no request bodies, no query strings; a URL path that itself carries the identifier is replaced by `/[redacted]`.
5. **Independent ground-truth fixtures**: a controlled site on `*.localhost` whose receivers learn each run's identity from the plaintext cases and verify every other case with Node's `crypto`, not with the collector's matcher.
6. **Explicit failure states**: unavailable request bodies, binary WebSocket frames, record and body-budget limits, unfocusable fields and unauthorised hosts are reported, not silently ignored.

## Safety and authorisation

- **Off by default.** Selecting the collector (or running all collectors) does nothing unless `collectorFlags.formLeak.enabled === true` (`--form-leak-synthetic` on the CLI). Without it the collector attaches no listeners, sends no CDP commands and returns `{status: "disabled"}`.
- **Host allowlist.** Typing happens only in frames whose host matches `allowedHosts` (default: `localhost`, `*.localhost`, `127.0.0.1`, `[::1]`, `*.test`). Other frames are counted in `framesSkippedUnauthorised`.
- **Never submits.** No Enter key, no clicks, no `submit()`. Fields are focused and blurred from an isolated world; characters are typed with trusted `Input.dispatchKeyEvent`. A capture-phase `submit` listener in the isolated world records if the *page* submits on its own; findings after that are labelled `after-submit-event`.
- **Synthetic identities.** One per collector instance: `trc.formleak+<12 hex>@example.com` (RFC 2606) and `(NPA) 555-01xx` (reserved fictional range). Concurrent crawls cannot share identities or findings; there is no module-level state.
- **Bounded.** ≤5,000 request records, ≤256 KiB per body, ≤32 MiB of bodies in total, 2 s per lazy `Network.getRequestPostData`, ≤10 fields per frame, settle time capped at 10 s. Bodies are released as soon as they are scanned.

## Where it fits

| Lifecycle step | FormLeakCollector |
| --- | --- |
| `collectorExtraTimeMs` | class field (15 s upper bound): the crawler reads it **before** `init()` to size the total timeout, as with `CookiePopupsCollector` |
| `init` | reads flags, creates the synthetic identity |
| `addTarget` (page, iframe, workers) | `Network.enable`; records `requestWillBeSent` (URL, custom headers, inline body or lazily fetched body), WebSocket text frames |
| `postLoad` | per frame: isolated world → find visible email/tel fields → type → blur; then waits `settleMs` and reads the page's own submit time |
| `getData` | builds the variant index, scans every record, classifies receivers, returns findings; clears all bodies |

Files: `collectors/FormLeakCollector.js`, `collectors/FormLeak/{matcher,receivers,synthetic}.js`; one export in `main.js`; one typedef line each in `collectors/BaseCollector.js` and `helpers/collectorsList.js`; three opt-in options in `cli/crawl-cli.js`. The matcher is a JavaScript port of the Form Guard matcher (Apache-2.0, https://github.com/rashmi09-sys/form-guard).

## Output

```json
"formLeak": {
  "status": "completed",
  "fieldsFilled": {"email": 2, "phone": 1},
  "framesSkippedUnauthorised": 0,
  "submitEventObserved": false,
  "requestsObserved": 15, "requestsDropped": 0, "requestBodiesUnavailable": 0,
  "findings": [
    {"identifier": "email", "receiver": "http://shop.localhost:8765/r/L3", "queryRemoved": true,
     "relation": "same-origin", "receiverSite": "shop.localhost", "knownTracker": false,
     "transport": "http", "method": "GET", "resourceType": "Image", "frameType": "page",
     "phase": "after-fill", "transforms": ["sha256-hex(norm)"], "locations": ["url"],
     "decodedLayers": ["none"], "evidence": "identifier-transmitted"}
  ],
  "unsupported": [], "errors": []
}
```

`evidence: "identifier-transmitted"` records an observed transmission. It says nothing about purpose: a same-origin availability check and a tracker look the same here. Purpose needs Tracker Radar's entity and categorisation data downstream.

## Results (this fork, 2 December 2026, Linux x64, Node 24.20.0, Chromium 158.0.8127.88 with its sandbox enabled, non-root user)

| Suite | Upstream baseline `fa45ed0` | This branch |
| --- | --- | --- |
| eslint + prettier | 0 errors, 1 warning (pre-existing) | 0 errors, the same 1 warning |
| `tsc` (JSDoc type check) | 8 errors (pre-existing) | the same 8, none new |
| `*.test.js` run one by one | 11 pass, 5 fail | 14 pass, 5 fail |
| mocha (`*.mocha.js`) | 52 passing | 52 passing |

The 5 failures are the same upstream integration tests in both columns (`apiAttribution`, `apiCollection`, `crawlerConductor`, `detectable`, `requestCollection`): they load `https://privacy-test-pages.site`, which this sandbox's network proxy refuses (HTTP 403). They are environment failures, not code failures, and would need re-running where that site is reachable. New tests: `tests/collectors/formLeakMatcher.test.js`, `tests/collectors/FormLeakCollector.test.js` (fake CDP, upstream style), `tests/integration/formLeak.test.js` (real Chromium through `crawler()`).

Integration test (`docs/form-leak/integration-report.json`):

- Two concurrent crawls of the fixture, 10 disclosure cases each (cross-site plaintext, same-site sha256 beacon, same-origin sha256 image, listed-tracker pixel, base64, sha1 XHR, WebSocket, cross-site iframe, phone plaintext, phone sha256(E.164)): **20/20 detected, 0 false positives, 0 false negatives** (precision 1.0, recall 1.0) against the receiver-side oracle. Two negative controls (a value-free validation ping and a value-free event beacon) produced no findings. The form was never submitted (oracle saw no submit beacon and no form POST). The two crawls used different identities, and neither crawl's traffic contained the other's.
- Unauthorised host: nothing typed, nothing received. Opt-in flag absent: `{status: "disabled"}`, nothing received.
- Main document never responds: `crawler()` rejects with "timed out" (upstream behaviour). Stalled subresource: crawl returns `timeout: true`; the collector still completes and reports.
- Duration on a page with a form and no disclosures, 3 runs each: 5.05–5.15 s with the opt-in, 1.59–1.60 s without. The extra ~3.5 s is the default 3 s settle plus typing; it is a tunable wait, not processing.
- Matcher cost (Node 24, 2,000 synthetic requests with random base64 payloads up to ~2 KB): 1.4 ms to build the index, 0.09 ms mean per request scan, 0 false matches; a maximal 256 KiB body scans in 21 ms. Chromium memory was not measured.

These numbers come from fixtures built for this test. They show the mechanism works and fails safely. They are not a measurement of real websites.

## CLI demonstration (upstream CLI, unchanged except for the three options)

```
node tests/integration/fixtures/serveFormLeakFixture.js 8765 CLI demo-oracle.json &
npm run crawl -- -u "http://shop.localhost:8765/leak?run=CLI" -o ./out -d formLeak -f \
  --form-leak-synthetic --form-leak-allowed-hosts "*.localhost" --form-leak-trackers trackers.txt
kill %1        # writes the receiver-side ground truth
```

Saved output: `docs/form-leak/demo-output.json`; ground truth: `docs/form-leak/demo-oracle.json` (10/10 verified cases, 10/10 found). The demo used `--chromium-version 158.0.8127.88` against a locally provided Chromium because the sandbox cannot download one.

Note: if `requests` is selected in the same crawl, `RequestCollector` stores full request URLs as it always does, and these will contain the synthetic identifier wherever a page put it in a URL. The identifiers are synthetic, but select `formLeak` alone if that output will be shared.

## Known limitations

- Field discovery is a selector heuristic (type, autocomplete, name/id/placeholder/aria-label). Leaky Forms' Fathom model finds more fields. Fields inside closed shadow roots are not found.
- No navigation to login or signup pages; only fields on the loaded page.
- Transformations are a published finite set; keyed or salted hashes, encryption, splitting across requests, and rot13 are not detected (by design, reported as unsupported in the matcher tests).
- Cookies set by script (`document.cookie`) and request cookies are not scanned; `requestWillBeSentExtraInfo` headers are not used.
- WebSocket binary frames are reported as unsupported, not decoded.
- Service-worker-initiated requests are captured only if their target attaches (the upstream integration tests note the same race).
- Classification is relative to the top-level page at typing time. "Known tracker" depends entirely on the supplied list.
- No consumer exists yet: `tracker-radar-detector` does not read `data.formLeak`. That integration has not been built or tested.

## Possible next steps (not done)

1. Run against the upstream privacy test pages (and add a form-leak page there) instead of only local fixtures.
2. Feed `data.formLeak` into `tracker-radar-detector` as a per-domain signal (e.g. "receives typed identifiers before submission on N sites"), keeping purpose inference separate from observation.
3. Port Leaky Forms' Fathom detector and broader transformation set behind the same output format.
