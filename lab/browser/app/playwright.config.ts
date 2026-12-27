import { defineConfig } from "@playwright/test";

const phase = process.env.KSIP_BROWSER_PHASE ?? "basic";
const suites: Record<string, string> = {
  basic: "basic.spec.ts",
  denial: "denial.spec.ts",
  baseline: "baseline.spec.ts",
  "forward-enabled": "forward.spec.ts",
  features: "features.spec.ts",
  access: "access.spec.ts"
};
if (!(phase in suites)) throw new Error("Unsupported browser test phase");

export default defineConfig({
  testDir: "./tests",
  testMatch: suites[phase],
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["./tests/reporter.ts"]],
  use: {
    baseURL: "http://localhost:3000",
    trace: "off",
    screenshot: "off",
    video: "off",
    launchOptions: {
      args: [
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
        "--use-file-for-fake-audio-capture=/tmp/ksip-tone.wav",
        "--autoplay-policy=no-user-gesture-required",
        ...(phase === "access" ? [] : ["--host-resolver-rules=MAP ksip.lab.invalid 172.29.91.10"])
      ]
    }
  },
  webServer: {
    command: "npm run dev",
    url: "http://localhost:3000",
    timeout: 30_000,
    reuseExistingServer: false
  }
});
