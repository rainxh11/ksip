import { test, expect } from "@playwright/test";
import { answer, audible, call, closePhone, phone, saveSignals, sustainedSilence, type Phone, type Signal } from "./phone";

const server = "wss://ksip.lab.invalid:8443/ws";

async function verifyBidirectionalPair(first: Phone, second: Phone) {
  await audible(first); await audible(second);
  await first.page.getByRole("button", { name: "Mute", exact: true }).click();
  await sustainedSilence(second);
  await first.page.getByRole("button", { name: "Unmute", exact: true }).click();
  await audible(second);
  await second.page.getByRole("button", { name: "Mute", exact: true }).click();
  await sustainedSilence(first);
  await second.page.getByRole("button", { name: "Unmute", exact: true }).click();
  await audible(first);
}

async function transferAccepted(events: Signal[], replaces: boolean) {
  await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "sent" && e.type === "REFER" && e.replaces === replaces)).toBe(true);
  await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "received" && ["200", "202"].includes(e.type) && e.cseq === "REFER")).toBe(true);
  await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "received" && e.type === "NOTIFY" && e.sipfrag === "200")).toBe(true);
  const refer = events.findIndex((e) => e.actor === "alice" && e.direction === "sent" && e.type === "REFER" && e.replaces === replaces);
  const accepted = events.findIndex((e, i) => i > refer && e.actor === "alice" && e.direction === "received" && ["200", "202"].includes(e.type) && e.cseq === "REFER");
  const completed = events.findIndex((e, i) => i > refer && e.actor === "alice" && e.direction === "received" && e.type === "NOTIFY" && e.sipfrag === "200");
  expect(refer).toBeGreaterThanOrEqual(0);
  expect(accepted).toBeGreaterThan(refer);
  expect(completed).toBeGreaterThan(refer);
}

test("Bob DND rejects the incoming call", async ({ browser }) => {
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events); opened.push(alice);
    const bob = await phone(browser, "bob", server, events); opened.push(bob);
    await bob.page.getByLabel("Do not disturb").check();
    stage = "dial";
    await call(alice, "1002");
    await expect.poll(() => events.some((e) => e.actor === "bob" && e.direction === "received" && e.type === "INVITE")).toBe(true);
    await expect.poll(() => events.some((e) => e.actor === "bob" && e.direction === "sent" && e.type === "486" && e.cseq === "INVITE")).toBe(true);
    await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "received" && e.type === "486" && e.cseq === "INVITE")).toBe(true);
    const bobFailure = events.findIndex((e) => e.actor === "bob" && e.direction === "sent" && e.type === "486" && e.cseq === "INVITE");
    const aliceFailure = events.findIndex((e) => e.actor === "alice" && e.direction === "received" && e.type === "486" && e.cseq === "INVITE");
    await expect.poll(() => events.some((e, i) => i > bobFailure && e.actor === "bob" && e.direction === "received" && e.type === "ACK")).toBe(true);
    await expect.poll(() => events.some((e, i) => i > aliceFailure && e.actor === "alice" && e.direction === "sent" && e.type === "ACK")).toBe(true);
    await expect(bob.page.getByTestId("message")).toHaveText("Incoming call rejected: do not disturb");
    await expect(bob.page.getByTestId("call-1")).toHaveCount(0);
    expect(events.some((e) => e.actor === "alice" && e.direction === "received" && e.type === "200" && e.cseq === "INVITE")).toBe(false);
    await expect(alice.page.getByTestId("registration")).toHaveText("registered");
    await expect(bob.page.getByTestId("registration")).toHaveText("registered");
    stage = "recovery-call";
    await bob.page.getByLabel("Do not disturb").uncheck();
    await call(alice, "1002");
    await answer(bob);
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    await audible(bob);
    await bob.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(bob.page.getByTestId("call-1")).toHaveCount(0);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("dnd", events, stage);
  }
});

test("unattended REFER transfers Bob to Carol with two-way audio", async ({ browser }) => {
  test.setTimeout(120_000);
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events); opened.push(alice);
    const bob = await phone(browser, "bob", server, events); opened.push(bob);
    const carol = await phone(browser, "carol", server, events); opened.push(carol);
    stage = "initial-call";
    await call(alice, "1002"); await answer(bob);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    await audible(alice); await audible(bob);
    stage = "refer";
    await alice.page.getByLabel("Destination").fill("1003");
    await alice.page.getByRole("button", { name: "Transfer", exact: true }).click();
    await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "sent" && e.type === "REFER" && e.replaces === false)).toBe(true);
    stage = "carol-answer";
    await answer(carol);
    await expect(carol.page.getByTestId("call-1")).toContainText("Established");
    stage = "refer-completion";
    await transferAccepted(events, false);
    stage = "transferred-audio";
    await verifyBidirectionalPair(bob, carol);
    stage = "teardown";
    await bob.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(carol.page.getByTestId("call-1")).toHaveCount(0);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("unattended-transfer", events, stage);
  }
});

test("attended REFER Replaces transfers the consultation with two-way audio", async ({ browser }) => {
  test.setTimeout(120_000);
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events); opened.push(alice);
    const bob = await phone(browser, "bob", server, events); opened.push(bob);
    const carol = await phone(browser, "carol", server, events); opened.push(carol);
    stage = "initial-call";
    await call(alice, "1002"); await answer(bob);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    await audible(alice); await audible(bob);
    stage = "hold";
    await alice.page.getByRole("button", { name: "Hold", exact: true }).click();
    await expect(alice.page.getByTestId("message")).toHaveText("Call held");
    stage = "consultation";
    await call(alice, "1003"); await answer(carol);
    await expect(alice.page.getByTestId("call-2")).toContainText("Established");
    await expect(carol.page.getByTestId("call-1")).toContainText("Established");
    await audible(alice); await audible(carol);
    stage = "refer-replaces";
    await alice.page.getByTestId("call-1").click();
    await alice.page.getByRole("button", { name: "Attended transfer", exact: true }).click();
    await transferAccepted(events, true);
    const consultation = events.findIndex((e) => e.actor === "carol" && e.direction === "received" && e.type === "INVITE");
    const refer = events.findIndex((e) => e.actor === "alice" && e.direction === "sent" && e.type === "REFER" && e.replaces === true);
    expect(consultation).toBeGreaterThanOrEqual(0);
    expect(refer).toBeGreaterThan(consultation);
    stage = "transferred-audio";
    await verifyBidirectionalPair(bob, carol);
    stage = "teardown";
    await bob.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(carol.page.getByTestId("call-1")).toHaveCount(0);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("attended-transfer", events, stage);
  }
});
