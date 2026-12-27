import { test, expect } from "@playwright/test";
import { accessProfile, answer, audible, call, closePhone, phone, saveSignals, sustainedSilence, type Phone, type Signal } from "./phone";

const profile = accessProfile();
const server = profile.server;

function verifyRegistrationAndInvite(events: Signal[]) {
  for (const actor of ["alice", "bob", "carol"] as const) {
    expect(events.some((e) => e.actor === actor && e.direction === "sent" && e.type === "REGISTER" && e.accessHeaders)).toBe(true);
    expect(events.some((e) => e.actor === actor && e.direction === "received" && e.type === "200" && e.cseq === "REGISTER")).toBe(true);
  }
  const invite = events.findIndex((e) => e.actor === "alice" && e.direction === "sent" && e.type === "INVITE" && e.accessHeaders);
  const ok = events.findIndex((e, i) => i > invite && e.actor === "alice" && e.direction === "received" && e.type === "200" && e.cseq === "INVITE");
  const ack = events.findIndex((e, i) => i > ok && e.actor === "alice" && e.direction === "sent" && e.type === "ACK");
  expect(invite).toBeGreaterThanOrEqual(0);
  expect(ok).toBeGreaterThan(invite);
  expect(ack).toBeGreaterThan(ok);
}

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

test("access registration, two-party call, mute and teardown", async ({ browser }) => {
  test.setTimeout(120_000);
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events, profile); opened.push(alice);
    const bob = await phone(browser, "bob", server, events, profile); opened.push(bob);
    const carol = await phone(browser, "carol", server, events, profile); opened.push(carol);
    stage = "call";
    await call(alice, profile.identities.bob.dial); await answer(bob);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    verifyRegistrationAndInvite(events);
    stage = "media-and-mute";
    await verifyBidirectionalPair(alice, bob);
    stage = "teardown";
    await alice.page.getByRole("button", { name: "Hang up", exact: true }).click();
    await expect(bob.page.getByTestId("call-1")).toHaveCount(0);
    await expect.poll(() => events.some((e) => e.actor === "alice" && e.direction === "sent" && e.type === "BYE")).toBe(true);
    stage = "complete";
  } finally {
    for (const entry of opened) await closePhone(entry);
    saveSignals("access-call", events, stage);
  }
});

test("unattended REFER transfers Bob to Carol with two-way audio", async ({ browser }) => {
  test.setTimeout(120_000);
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events, profile); opened.push(alice);
    const bob = await phone(browser, "bob", server, events, profile); opened.push(bob);
    const carol = await phone(browser, "carol", server, events, profile); opened.push(carol);
    stage = "initial-call";
    await call(alice, profile.identities.bob.dial); await answer(bob);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    await audible(alice); await audible(bob);
    verifyRegistrationAndInvite(events);
    stage = "refer";
    await alice.page.getByLabel("Destination").fill(profile.identities.carol.dial);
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
    saveSignals("access-unattended-transfer", events, stage);
  }
});

test("attended REFER Replaces transfers the consultation with two-way audio", async ({ browser }) => {
  test.setTimeout(120_000);
  const events: Signal[] = [];
  const opened: Phone[] = [];
  let stage = "register";
  try {
    const alice = await phone(browser, "alice", server, events, profile); opened.push(alice);
    const bob = await phone(browser, "bob", server, events, profile); opened.push(bob);
    const carol = await phone(browser, "carol", server, events, profile); opened.push(carol);
    stage = "initial-call";
    await call(alice, profile.identities.bob.dial); await answer(bob);
    await expect(alice.page.getByTestId("call-1")).toContainText("Established");
    await expect(bob.page.getByTestId("call-1")).toContainText("Established");
    await audible(alice); await audible(bob);
    verifyRegistrationAndInvite(events);
    stage = "hold";
    await alice.page.getByRole("button", { name: "Hold", exact: true }).click();
    await expect(alice.page.getByTestId("message")).toHaveText("Call held");
    stage = "consultation";
    await call(alice, profile.identities.carol.dial); await answer(carol);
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
    saveSignals("access-attended-transfer", events, stage);
  }
});
