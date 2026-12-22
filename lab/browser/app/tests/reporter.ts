import type { FullResult, Reporter, TestCase, TestResult } from "@playwright/test/reporter";
import { mkdirSync, writeFileSync } from "node:fs";

// Never serialize Playwright call logs, browser console output, SIP packets or
// assertion values: a failed action may contain a synthetic credential.
class SanitizedReporter implements Reporter {
  private cases: { name: string; status: string; durationMs: number }[] = [];
  onTestEnd(test: TestCase, result: TestResult) {
    this.cases.push({ name: test.title, status: result.status, durationMs: result.duration });
    process.stdout.write(`${result.status.toUpperCase()} ${test.title}\n`);
  }
  onEnd(result: FullResult) {
    mkdirSync("/artifacts", { recursive: true });
    const phase = process.env.KSIP_BROWSER_PHASE ?? "basic";
    writeFileSync(`/artifacts/browser-${phase}-results.json`, JSON.stringify({ status: result.status, cases: this.cases }, null, 2) + "\n");
  }
}
export default SanitizedReporter;
