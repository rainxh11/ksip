import { test, expect } from "@playwright/test";
import { call, closePhone, phone, saveSignals, type Phone, type Signal } from "./phone";

test("WSS unauthorized target is denied by the edge", async ({ browser }) => {
  const events: Signal[] = [];
  let alice: Phone | undefined;
  let stage = "register";
  try {
    alice = await phone(browser, "alice", "wss://ksip.lab.invalid:8443/ws", events);
    stage = "unauthorized-invite";
    await call(alice, "9999");
    await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "sent" && e.type === "INVITE")).toBe(true);
    await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "received" && e.type === "403" && e.cseq === "INVITE")).toBe(true);
    await expect(alice.page.getByTestId("call-1")).toHaveCount(0);
    expect(events.some((e) => e.actor === "alice" && e.direction === "received" && e.type === "200" && e.cseq === "INVITE")).toBe(false);
    stage = "complete";
  } finally {
    if (alice) await closePhone(alice);
    saveSignals("denial", events, stage);
  }
});
