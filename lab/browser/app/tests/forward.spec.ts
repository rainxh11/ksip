import { test, expect } from "@playwright/test";
import { answer, audible, call, closePhone, phone, saveSignals, type Phone, type Signal } from "./phone";

test("2001 reaches Carol when forwarding is enabled", async ({ browser }) => {
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", "wss://ksip.lab.invalid:8443/ws", events); opened.push(alice);
    const bob = await phone(browser, "bob", "wss://ksip.lab.invalid:8443/ws", events); opened.push(bob);
    const carol = await phone(browser, "carol", "wss://ksip.lab.invalid:8443/ws", events); opened.push(carol);
    stage = "dial";
    await call(alice, "2001");
    await answer(carol);
    expect(events.some((e) => e.actor === "bob" && e.direction === "received" && e.type === "INVITE")).toBe(false);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(carol.page.getByTestId("call-1")).toContainText("Established");
    stage = "audio";
    await audible(alice); await audible(carol);
    stage = "teardown";
    await alice.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(carol.page.getByTestId("call-1")).toHaveCount(0);
    expect(events.some((e) => e.actor === "bob" && e.direction === "received" && e.type === "INVITE")).toBe(false);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("forward-enabled", events, stage);
  }
});
