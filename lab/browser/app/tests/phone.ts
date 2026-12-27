import { expect, type Browser, type BrowserContext, type Page, type WebSocket } from "@playwright/test";
import { readFileSync, writeFileSync } from "node:fs";

export type Actor = "alice" | "bob" | "carol";
export type Signal = { actor: Actor; direction: "sent" | "received"; type: string; cseq: string; at: number; replaces?: boolean; accessHeaders?: boolean; sipfrag?: string; frame?: "text" | "binary"; requiredHeaders?: boolean; lengthMatches?: boolean; fromHostStartsDigit?: boolean; contactHostStartsDigit?: boolean; fromHostContainerLike?: boolean; contactHostContainerLike?: boolean };
export type AccessProfile = { server: string; domain: string; environment: string; identities: Record<Actor, { user: string; dial: string; password: string; token: string }> };
export function accessProfile(): AccessProfile {
  const profile = JSON.parse(readFileSync("/run/access-profile/profile.json", "utf8")) as AccessProfile;
  if (!/^wss:\/\//.test(profile.server) || !/^[a-zA-Z0-9.-]{1,253}$/.test(profile.domain) || !profile.environment || /[\r\n]/.test(profile.environment)) throw new Error("Invalid access profile");
  for (const actor of ["alice", "bob", "carol"] as const) {
    const item = profile.identities?.[actor];
    if (!item || !/^[a-zA-Z0-9_.-]{1,64}$/.test(item.user) || !/^\d{1,32}$/.test(item.dial) || !item.password || !item.token || /[\r\n]/.test(item.token)) throw new Error("Invalid access identity");
  }
  if (new Set(Object.values(profile.identities).map((identity) => identity.user)).size !== 3 || new Set(Object.values(profile.identities).map((identity) => identity.dial)).size !== 3) throw new Error("Distinct identities and dial extensions required");
  return profile;
}
export type Phone = { context: BrowserContext; page: Page };

function recordSocket(actor: Actor, socket: WebSocket, events: Signal[]) {
  function record(direction: Signal["direction"], payload: string | Buffer) {
    const packet = typeof payload === "string" ? payload : payload.toString("utf8");
    const line = packet.split("\r\n", 1)[0] ?? "";
    const request = /^(REGISTER|INVITE|ACK|BYE|CANCEL|REFER|NOTIFY)\s/.exec(line);
    const response = /^SIP\/2\.0\s(\d{3})\s/.exec(line);
    const cseq = /^CSeq:\s*\d+\s+([A-Z]+)\s*$/im.exec(packet)?.[1] ?? "";
    if (request || response) {
      const entry: Signal = { actor, direction, type: request?.[1] ?? response![1], cseq, at: Date.now() };
      if (request?.[1] === "INVITE" && direction === "received") {
        entry.frame = typeof payload === "string" ? "text" : "binary";
        const split = packet.indexOf("\r\n\r\n");
        const header = split < 0 ? packet : packet.slice(0, split);
        entry.requiredHeaders = [/^(?:Via|v):/im, /^(?:From|f):/im, /^(?:To|t):/im, /^(?:Call-ID|i):/im, /^CSeq:/im, /^(?:Contact|m):/im].every((pattern) => pattern.test(header));
        const lengths = [...header.matchAll(/^(?:Content-Length|l):\s*(\d+)\s*$/gim)];
        entry.lengthMatches = split >= 0 && lengths.length === 1 && Number(lengths[0][1]) === Buffer.byteLength(packet.slice(split + 4));
        const classifyHost = (field: RegExp): [boolean, boolean] | undefined => {
          const value = field.exec(header)?.[1];
          const host = value && /sips?:[^@\s<>]+@([^;:>?\s]+)/i.exec(value)?.[1];
          return host ? [/^[0-9]/.test(host), /^[a-f0-9]{12}$/i.test(host)] : undefined;
        };
        const fromHost = classifyHost(/^(?:From|f):\s*(.*)$/im);
        const contactHost = classifyHost(/^(?:Contact|m):\s*(.*)$/im);
        if (fromHost) [entry.fromHostStartsDigit, entry.fromHostContainerLike] = fromHost;
        if (contactHost) [entry.contactHostStartsDigit, entry.contactHostContainerLike] = contactHost;
      }
      if (direction === "sent" && (request?.[1] === "REGISTER" || request?.[1] === "INVITE")) entry.accessHeaders = /^X-authorization-jwt:\s*[^\r\n]+/im.test(packet) && /^X-environment:\s*[^\r\n]+/im.test(packet);
      if (request?.[1] === "REFER") entry.replaces = /^Refer-To:.*(?:\?|%3f)Replaces=/im.test(packet);
      if (request?.[1] === "NOTIFY") entry.sipfrag = /\r\n\r\nSIP\/2\.0\s+(\d{3})/i.exec(packet)?.[1];
      events.push(entry);
    }
    // Never retain SIP payloads: they may contain authentication or SDP.
  }
  socket.on("framesent", (frame) => record("sent", frame.payload));
  socket.on("framereceived", (frame) => record("received", frame.payload));
}

export async function phone(browser: Browser, actor: Actor, server: string, events: Signal[], profile?: AccessProfile): Promise<Phone> {
  const context = await browser.newContext();
  try {
    const origin = profile ? (process.env.KSIP_BROWSER_ORIGIN ?? "http://127.0.0.1:18766") : "http://localhost:3000";
    if (profile && origin !== "http://127.0.0.1:18766") {
      // Fulfil the synthetic application from the local lab server while preserving
      // the selected page origin for Chromium's WebSocket Origin header.
      await context.route(`${origin}/**`, async (route) => {
        if (route.request().method() !== "GET") { await route.abort(); return; }
        const source = new URL(route.request().url());
        const local = new URL("http://127.0.0.1:18766");
        local.pathname = source.pathname;
        local.search = source.search;
        const response = await fetch(local);
        await route.fulfill({ status: response.status, headers: { "content-type": response.headers.get("content-type") ?? "application/octet-stream" }, body: Buffer.from(await response.arrayBuffer()) });
      });
    }
    await context.grantPermissions(["microphone"], { origin });
    const page = await context.newPage();
    const diagnostics = new Set(["SIP_ERROR", "SIP_WARNING", "SIP_PARSE", "SIP_UNSUPPORTED_CONTENT", "SIP_MISSING_HEADER", "SIP_LENGTH", "SIP_VIA_MISMATCH", "SIP_TRANSPORT"]);
    await page.exposeFunction("ksipRecordDiagnostic", (code: unknown) => {
      if (typeof code === "string" && diagnostics.has(code)) events.push({ actor, direction: "received", type: code, cseq: "", at: Date.now() });
    });
    await page.addInitScript(() => window.addEventListener("ksip-diagnostic", (event) => {
      const code = (event as CustomEvent<unknown>).detail;
      void (window as unknown as { ksipRecordDiagnostic: (value: unknown) => Promise<void> }).ksipRecordDiagnostic(code);
    }));
    page.on("pageerror", () => events.push({ actor, direction: "received", type: "PAGE_ERROR", cseq: "", at: Date.now() }));
    page.on("websocket", (socket) => recordSocket(actor, socket, events));
    await page.goto("/");
    await page.getByLabel("User", { exact: true }).fill(profile?.identities[actor].user ?? { alice: "1001", bob: "1002", carol: "1003" }[actor]);
    await page.getByLabel("Password").fill(profile?.identities[actor].password ?? readFileSync(`/run/browser-secrets/${actor}`, "utf8").trim());
    if (profile) {
      await page.getByLabel("Domain").fill(profile.domain);
      await page.getByLabel("JWT").fill(profile.identities[actor].token);
      await page.getByLabel("Environment").fill(profile.environment);
    }
    await page.getByLabel("WebSocket").fill(server);
    await page.getByRole("button", { name: "Connect", exact: true }).click();
    await expect(page.getByTestId("registration")).toHaveText("registered");
    return { context, page };
  } catch (error) {
    await context.close();
    throw error;
  }
}

export async function remoteLevel(page: Page) {
  return Number(await page.getByTestId("remote-level").textContent());
}

export async function closePhone(phone: Phone) {
  try {
    await phone.page.getByRole("button", { name: "Disconnect" }).click({ timeout: 3000 });
    await expect(phone.page.getByTestId("registration")).toHaveText("disconnected", { timeout: 5000 });
  } catch { /* always release the browser context */ }
  await phone.context.close();
}

export function saveSignals(name: string, events: Signal[], stage: string) {
  writeFileSync(`/artifacts/browser-${name}-signals.json`, JSON.stringify(events, null, 2) + "\n");
  writeFileSync(`/artifacts/browser-${name}-stage.json`, JSON.stringify({ stage }) + "\n");
}

export async function call(caller: Phone, destination: string) {
  await caller.page.getByLabel("Destination").fill(destination);
  await caller.page.getByRole("button", { name: "Call", exact: true }).click();
}

export async function answer(callee: Phone) {
  await expect(callee.page.getByTestId("message")).toHaveText("Incoming call");
  await callee.page.getByRole("button", { name: "Answer", exact: true }).click();
}

export async function audible(phone: Phone) {
  await expect.poll(() => remoteLevel(phone.page), { timeout: 15_000 }).toBeGreaterThan(0.005);
}

export async function sustainedSilence(phone: Phone) {
  const deadline = Date.now() + 10_000;
  let consecutive = 0;
  while (Date.now() < deadline) {
    consecutive = await remoteLevel(phone.page) < 0.001 ? consecutive + 1 : 0;
    if (consecutive >= 5) return;
    await phone.page.waitForTimeout(120);
  }
  throw new Error("Remote audio did not remain silent after mute");
}
