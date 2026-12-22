import { test, expect } from "@playwright/test";
import { closePhone, phone, remoteLevel, saveSignals, sustainedSilence, type Signal } from "./phone";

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
      await sustainedSilence(bob);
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
      const ack = events.findIndex((e, i) => i > answer && e.actor === "alice" && e.direction === "sent" && e.type === "ACK");
      const bye = events.findIndex((e, i) => i > ack && e.actor === "alice" && e.direction === "sent" && e.type === "BYE");
      expect(sent("INVITE")).toBeGreaterThanOrEqual(0);
      expect(answer).toBeGreaterThan(sent("INVITE"));
      expect(ack).toBeGreaterThan(answer);
      expect(bye).toBeGreaterThan(ack);
      stage = "complete";
    } finally {
      if (alice) await closePhone(alice);
      if (bob) await closePhone(bob);
      saveSignals(transport, events, stage);
    }
  });
}
