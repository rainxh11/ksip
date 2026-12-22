import { test, expect } from "@playwright/test";
import { answer, audible, call, closePhone, phone, saveSignals, type Phone, type Signal } from "./phone";

const server = "wss://ksip.lab.invalid:8443/ws";

test("Asterisk answers 2000 before creating Bob's second leg", async ({ browser }) => {
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events); opened.push(alice);
    const bob = await phone(browser, "bob", server, events); opened.push(bob);
    stage = "first-leg";
    await call(alice, "2000");
    await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "received" && e.type === "200" && e.cseq === "INVITE")).toBe(true);
    const answeredAt = events.find((e) => e.actor === "alice" && e.direction === "received" && e.type === "200" && e.cseq === "INVITE")!.at;
    stage = "second-leg";
    await answer(bob);
    const bobInvite = events.find((e) => e.actor === "bob" && e.direction === "received" && e.type === "INVITE");
    expect(bobInvite).toBeDefined();
    expect(bobInvite!.at).toBeGreaterThan(answeredAt);
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    stage = "audio";
    await audible(alice); await audible(bob);
    stage = "teardown";
    await alice.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(alice.page.getByTestId("call-1")).toHaveCount(0);
    await expect(bob.page.getByTestId("call-1")).toHaveCount(0);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("second-leg", events, stage);
  }
});

test("2001 reaches Bob before forwarding is enabled", async ({ browser }) => {
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events); opened.push(alice);
    const bob = await phone(browser, "bob", server, events); opened.push(bob);
    const carol = await phone(browser, "carol", server, events); opened.push(carol);
    stage = "dial";
    await call(alice, "2001");
    await answer(bob);
    expect(events.some((e) => e.actor === "carol" && e.direction === "received" && e.type === "INVITE")).toBe(false);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    stage = "audio";
    await audible(alice); await audible(bob);
    stage = "teardown";
    await alice.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(bob.page.getByTestId("call-1")).toHaveCount(0);
    expect(events.some((e) => e.actor === "carol" && e.direction === "received" && e.type === "INVITE")).toBe(false);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("forward-baseline", events, stage);
  }
});
