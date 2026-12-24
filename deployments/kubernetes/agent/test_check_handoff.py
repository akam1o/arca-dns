import unittest
from datetime import datetime, timezone

from check_handoff import check


NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)
PREFIX = "192.0.2.53/32"


def node(name, held=False):
    policy = f"{name}:{'hold' if held else 'serve'}:{'a' * 32}"
    return {
        "id": name, "site": "east", "state": "recent", "received_at": NOW.isoformat(),
        "requested_policy": policy, "maintenance_confirmed": held,
        "report": {
            "applied_policy": policy, "last_sync": NOW.isoformat(),
            "last_health_check": NOW.isoformat(), "is_stale": False,
            "offline_restored": False, "dns_healthy": True, "data_valid": True,
            "data_deadline": "2026-12-24T00:01:00Z", "failed_zones": 0,
            "zone_count": 1, "assignment_revision": "current", "soa_serials": {"lab.test.": 5},
            "bgp_control_status": "active", "bgp_announced": not held,
            "bgp_prefixes": {PREFIX: not held},
        },
    }


class HandoffTest(unittest.TestCase):
    def verify(self, nodes, phase="overlap"):
        check(nodes, "a", "b", phase, "east", "current", {"lab.test.": 5}, [PREFIX], NOW)

    def test_sequence(self):
        self.verify([node("a"), node("b", True)], "prepare")
        self.verify([node("a"), node("b")])
        self.verify([node("a", True), node("b")], "drained")
        with self.assertRaises(ValueError):
            self.verify([node("a"), node("b", True)])
        with self.assertRaises(ValueError):
            self.verify([node("a"), node("b")], "drained")

    def test_rejects_bad_observations(self):
        for key, value in {
            "assignment_revision": "old", "soa_serials": {"lab.test.": 4},
            "zone_count": 2, "applied_policy": "old", "offline_restored": True,
            "dns_healthy": False, "failed_zones": 1, "is_stale": True,
            "last_health_check": "2026-12-23T23:59:30Z", "data_deadline": NOW.isoformat(),
            "data_valid": None, "bgp_control_status": "unknown", "bgp_prefixes": {},
            "bgp_announced": False,
        }.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                target = node("b")
                target["report"][key] = value
                self.verify([node("a"), target])

    def test_requires_two_recent_nodes_in_same_site(self):
        for bad in ([], [node("a")], [node("a"), node("b"), node("b")],
                    [node("a"), dict(node("b"), site="west")],
                    [dict(node("a"), state="stale"), node("b")]):
            with self.assertRaises(ValueError):
                self.verify(bad)
