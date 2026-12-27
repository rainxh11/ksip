"""Reuse native live and late branch scenarios with one immutable SDK build."""
import late_fork_wire
import live_fork_wire
import reload_wire


def run():
    for module, modes in (
        (late_fork_wire, ("winner-a", "winner-b", "two-successes", "after-success",
                          "after-cancel", "branch-limit")),
        (live_fork_wire, ("winner-a", "winner-b", "crossed", "cancel", "branch-limit",
                          "q-limit", "method-limit")),
    ):
        for mode in modes:
            gateway = reload_wire.gate.Gateway
            with gateway.lock:
                gateway.requests.clear()
                gateway.error = None
            reload_wire.main(module.scenario(mode), ("active.wasm",), fixed_component=True,
                             via_privacy=True)


if __name__ == "__main__":
    run()
