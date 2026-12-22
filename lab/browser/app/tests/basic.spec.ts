import { test, expect, type Browser, type BrowserContext, type Page, type WebSocket } from "@playwright/test";
import { readFileSync, writeFileSync } from "node:fs";

type Signal = { actor: string; direction: "sent" | "received"; type: string; cseq: string; at: number };

function recordSocket(actor: string, socket: WebSocket, events: Signal[]) {
  function record(direction: Signal["direction"], payload: string | Buffer) {
    const packet = typeof payload === "string" ? payload : payload.toString("utf8");
    const line = packet.split("\r\n", 1)[0] ?? "";
    const request = /^(REGISTER|INVITE|ACK|BYE|CANCEL|REFER|NOTIFY)\s/.exec(line);
    const response = /^SIP\/2\.0\s(\d{3})\s/.exec(line);
    const cseq = /^CSeq:\s*\d+\s+([A-Z]+)\s*$/im.exec(packet)?.[1] ?? "";
    if (request || response) events.push({ actor, direction, type: request?.[1] ?? response![1], cseq, at: Date.now() });
    // Never store or print payloads: they can contain authentication headers.
  }
  socket.on("framesent", (frame) => record("sent", frame.payload));
  socket.on("framereceived", (frame) => record("received", frame.payload));
}

async function phone(browser: Browser, actor: "alice" | "bob", server: string, events: Signal[]) {
  const context = await browser.newContext();
  try {
    await context.grantPermissions(["microphone"], { origin: "http://localhost:3000" });
    const page = await context.newPage();
    page.on("websocket", (socket) => recordSocket(actor, socket, events));
    await page.goto("/");
    await page.getByLabel("User", { exact: true }).fill(actor === "alice" ? "1001" : "1002");
    await page.getByLabel("Password").fill(readFileSync(`/run/browser-secrets/${actor}`, "utf8").trim());
    await page.getByLabel("WebSocket").fill(server);
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(page.getByTestId("registration")).toHaveText("registered");
    return { context, page };
  } catch (error) {
    await context.close();
    throw error;
  }
}

async function remoteLevel(page: Page) {
  return Number(await page.getByTestId("remote-level").textContent());
}

async function closePhone(phone: { context: BrowserContext; page: Page }) {
  try { await phone.page.getByRole("button", { name: "Disconnect" }).click({ timeout: 3000 }); } catch { /* close context below */ }
  await phone.context.close();
}

for (const [transport, server] of [
  ["ws", "ws://172.29.91.10:8080/ws"],
  ["wss", "wss://ksip.lab.invalid:8443/ws"]
] as const) {
  test(`two-party ${transport} registration audio mute and teardown`, async ({ browser }) => {
    const events: Signal[] = [];
    let alice: Awaited<ReturnType<typeof phone>> | undefined;
    let bob: Awaited<ReturnType<typeof phone>> | undefined;
    let stage = "register-alice";
    try {
      alice = await phone(browser, "alice", server, events);
      stage = "register-bob";
      bob = await phone(browser, "bob", server, events);
      stage = "invite-and-answer";
      await alice.page.getByLabel("Destination").fill("1002");
      await alice.page.getByRole("button", { name: "Call", exact: true }).click();
      await expect(bob.page.getByTestId("message")).toHaveText("Incoming call");
      await bob.page.getByRole("button", { name: "Answer", exact: true }).click();
      await expect(alice.page.getByTestId("call-1")).toContainText("Established");
      await expect(bob.page.getByTestId("call-1")).toContainText("Established");
      stage = "bidirectional-audio";
      await expect.poll(() => remoteLevel(alice!.page), { timeout: 15_000 }).toBeGreaterThan(0.005);
      await expect.poll(() => remoteLevel(bob!.page), { timeout: 15_000 }).toBeGreaterThan(0.005);
      stage = "mute";
      await alice.page.getByRole("button", { name: "Mute", exact: true }).click();
      await expect(alice.page.getByRole("button", { name: "Unmute", exact: true })).toBeVisible();
      await expect.poll(() => remoteLevel(bob!.page), { timeout: 10_000 }).toBeLessThan(0.001);
      await expect.poll(() => remoteLevel(alice!.page), { timeout: 10_000 }).toBeGreaterThan(0.005);
      stage = "unmute";
      await alice.page.getByRole("button", { name: "Unmute", exact: true }).click();
      await expect.poll(() => remoteLevel(bob!.page), { timeout: 10_000 }).toBeGreaterThan(0.005);
      stage = "teardown";
      await alice.page.getByRole("button", { name: "Hang up", exact: true }).click();
      await expect(alice.page.getByTestId("call-1")).toHaveCount(0);
      await expect(bob.page.getByTestId("call-1")).toHaveCount(0);
      stage = "signaling-order";
      const sent = (type: string) => events.findIndex((e) => e.actor === "alice" && e.direction === "sent" && e.type === type);
      const answer = events.findIndex((e) => e.actor === "alice" && e.direction === "received" && e.type === "200" && e.cseq === "INVITE");
      expect(sent("INVITE")).toBeGreaterThanOrEqual(0);
      expect(answer).toBeGreaterThan(sent("INVITE"));
      expect(sent("ACK")).toBeGreaterThan(answer);
      expect(sent("BYE")).toBeGreaterThan(sent("ACK"));
      stage = "complete";
    } finally {
      if (alice) await closePhone(alice);
      if (bob) await closePhone(bob);
      writeFileSync(`/artifacts/browser-${transport}-signals.json`, JSON.stringify(events, null, 2) + "\n");
      writeFileSync(`/artifacts/browser-${transport}-stage.json`, JSON.stringify({ stage }) + "\n");
    }
  });
}
