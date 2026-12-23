const { defineConfig } = require('@playwright/test');

const port = 5199;
const baseURL = `http://127.0.0.1:${port}`;

module.exports = defineConfig({
  testDir: '.',
  use: { baseURL, browserName: 'chromium', trace: 'retain-on-failure' },
  webServer: {
    command: `go -C "source go" build -o ../browser-tests/.flatscan . && exec ./browser-tests/.flatscan --web --web-port ${port}`,
    cwd: '..',
    url: baseURL,
    reuseExistingServer: false,
    timeout: 120_000,
    gracefulShutdown: { signal: 'SIGTERM', timeout: 5_000 },
  },
});
