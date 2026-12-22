import { chromium } from "@playwright/test";
import { spawn } from "node:child_process";

const server = spawn("npm", ["run", "dev"], { stdio: "inherit" });
let browser;
try {
  const end = Date.now() + 15_000;
  while (true) {
    try { if ((await fetch("http://localhost:3000")).ok) break; } catch { /* startup */ }
    if (Date.now() >= end) throw new Error("app server did not start");
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  browser = await chromium.launch({ args: [
    "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
    "--use-file-for-fake-audio-capture=/tmp/ksip-tone.wav"
  ] });
  const context = await browser.newContext();
  await context.grantPermissions(["microphone"], { origin: "http://localhost:3000" });
  const page = await context.newPage();
  page.on("pageerror", (error) => console.error("APP_ERROR", error.message));
  page.on("requestfailed", (request) => console.error("REQUEST_FAILED", request.url().split("?")[0], request.failure()?.errorText));
  page.on("response", (response) => { if (response.status() >= 400) console.error("HTTP_ERROR", response.status(), response.url().split("?")[0]); });
  await page.goto("http://localhost:3000");
  await page.getByRole("heading", { name: "Browser phone" }).waitFor({ state: "visible", timeout: 15_000 });
  const peak = await page.evaluate(async () => {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const context = new AudioContext();
    const analyser = context.createAnalyser();
    context.createMediaStreamSource(stream).connect(analyser);
    const samples = new Float32Array(analyser.fftSize);
    let max = 0;
    for (let i = 0; i < 20; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      analyser.getFloatTimeDomainData(samples);
      max = Math.max(max, Math.sqrt(samples.reduce((sum, x) => sum + x * x, 0) / samples.length));
    }
    stream.getTracks().forEach((track) => track.stop());
    await context.close();
    return max;
  });
  if (peak < 0.005) throw new Error("synthetic microphone had no measurable audio");
  await context.close();
  console.log("PASS Chromium rendered phone and captured synthetic microphone audio");
} finally {
  await browser?.close();
  server.kill("SIGTERM");
}
