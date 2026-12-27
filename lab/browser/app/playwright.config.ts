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
const origin = phase === "access" ? (process.env.KSIP_BROWSER_ORIGIN ?? "http://127.0.0.1:18766") : "http://localhost:3000";
const parsedOrigin = new URL(origin);
const localOrigin = phase === "access" ? "http://127.0.0.1:18766" : "http://localhost:3000";
if (parsedOrigin.origin !== origin || (parsedOrigin.protocol !== "https:" && origin !== localOrigin)) throw new Error("Invalid browser origin");

export default defineConfig({
  testDir: "./tests",
  testMatch: suites[phase],
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["./tests/reporter.ts"]],
  use: {
    baseURL: origin,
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
    command: phase === "access" ? "./node_modules/.bin/vite preview --host 127.0.0.1 --port 18766 --strictPort" : "npm run dev",
    url: phase === "access" ? "http://127.0.0.1:18766" : "http://localhost:3000",
    timeout: 30_000,
    reuseExistingServer: false
  }
});
