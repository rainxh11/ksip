"""Deterministic cross-protocol port collisions in the isolated parking lab."""
import unittest
from unittest.mock import patch

import reload_wire


class ListenerPorts(unittest.TestCase):
    def test_cross_protocol_and_service_collisions_are_retried(self):
        candidates = [
            40001, 40001,  # UDP and WebSocket
            40002, 40003,  # UDP and introspection
            40004, 40003,  # UDP and push
            40005, reload_wire.base.PBX_PORT,
            40005, 40006,
        ]
        with patch.object(reload_wire.base, "free_port", side_effect=candidates):
            self.assertEqual(reload_wire.listener_ports(40002, 40004), (40005, 40006))

    def test_repeated_collision_is_bounded(self):
        with patch.object(reload_wire.base, "free_port", return_value=40001) as reserve:
            with self.assertRaises(RuntimeError):
                reload_wire.listener_ports(40002, 40004)
            self.assertEqual(reserve.call_count, 32)


if __name__ == "__main__":
    unittest.main()
