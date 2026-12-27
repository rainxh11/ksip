"""Shared SIPp offer qualification for the live search and offline report."""


def central_rate(rows):
    # Exclude the startup sample and the two final samples including drain.
    window = rows[1:-2]
    if len(window) < 2:
        return None
    first, last = window[0], window[-1]
    elapsed = float(last["CurrentTime"].split()[-1]) - float(first["CurrentTime"].split()[-1])
    if elapsed <= 0:
        return None
    completed = int(last["SuccessfulCall(C)"]) - int(first["SuccessfulCall(C)"])
    return round(completed / elapsed, 2)


def qualifies(result, caller, sink, steady):
    scheduled = result["calls"]
    offer = result["rate"]
    if scheduled >= 65 * offer and (steady is None or steady < 0.95 * offer):
        return False
    return (
        sink is not None
        and result["exit"] == result["failed"] == result["unresolved"] == 0
        and result["ok"] == result["sink"] == result["rtt_count"] == scheduled
        and int(caller["OutgoingCall(C)"]) == scheduled
        and int(caller["SuccessfulCall(C)"]) == int(sink["SuccessfulCall(C)"]) == scheduled
        and int(caller["FailedCall(C)"]) == int(sink["FailedCall(C)"]) == 0
    )
