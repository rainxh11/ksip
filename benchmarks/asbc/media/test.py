"""Real PCMU relay checks. Run in the private Compose project only."""
from pathlib import Path
import time

import probe

probe.health()
print("PASS OPTIONS and RTPengine NG ping")
probe.run_sipp("answer")
print("PASS SIPp answer, ACK, BYE and relay cleanup")
probe.media_echo()
assert probe.MEDIA["completed"] and probe.MEDIA["update_attempted"]
print("PASS INVITE replay, PCMU echo before and after rejected re-INVITE and UPDATE, BYE and relay cleanup")

# Select the downstream disposition with the caller ID. Keep the authorized
# destination and the actual guest policies identical in all three calls.
ended = {}
for name, user, caller in (("reject", "101", "701"), ("cancel", "102", "702")):
    scenario = Path(f"/tmp/{name}.xml")
    original = Path(f"/fixtures/{name}.xml").read_text()
    scenario.write_text(original.replace(f"sip:{user}@", "sip:100@").replace(
        "From: <sip:caller@", f"From: <sip:{caller}@"))
    probe.run_sipp(name, scenario=str(scenario), defer_removal=True)
    ended[name] = time.monotonic()
    print(f"PASS {name} signaling and retained relay")

while ended:
    for name, start in list(ended.items()):
        age = time.monotonic() - start
        result = probe.ng("query", **{"call-id": probe.CALLS[name]})
        if result.get("result") == "ok":
            assert age < 40, f"{name} relay did not expire"
            continue
        assert result.get("result") == "error" and "unknown call-id" in result.get("error-reason", "").lower()
        assert 30 <= age <= 41, f"{name} relay disappeared at {age:.1f} s"
        print(f"PASS {name} relay absent after {age:.1f} s")
        del ended[name]
    time.sleep(.25)
