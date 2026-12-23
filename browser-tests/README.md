# FlatScan browser smoke test

Requires Go 1.25+, Node.js 20+, npm, and Playwright Chromium. From the repository root:

```sh
cd browser-tests
npm ci
npx playwright install chromium
npm test
```

On Linux, use `npx playwright install --with-deps chromium` if browser system libraries are missing. The runner builds FlatScan and starts a fresh server on `127.0.0.1:5199`; leave that port free. Run `npm test -- --headed` to watch the flow.

The `browser-smoke` GitHub Actions job runs this test on Ubuntu and retains Playwright traces on failure. The Node dependencies are test-only; FlatScan builds without them.

The test uploads benign garden notes, scans with Rule packs OFF, checks that no comparison is available, then rescans the same bytes with Rule packs ON and checks the comparison summary. It also sends one comparison request to a nonexistent job ID on the real local server, exercising the missing/expired UI state and checking that stale comparison details disappear. It does not wait for the server's retention timer.

`indicators.spec.cjs` scans an inert script and checks the indicator explorer: classification, decode origin, filters, and a selection that survives filtering.
