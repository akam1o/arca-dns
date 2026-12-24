import unittest

from roles.arca_dns.filter_plugins.arca_bfd import arca_with_bfd, arca_frr_with_bfd
from roles.arca_dns.library.arca_routing_peer import verify_bird, verify_frr


class RoutingTest(unittest.TestCase):
    def test_frr(self):
        config = arca_frr_with_bfd("! ARCA_BFD_PROFILE\n ! ARCA_BFD_PEER 198.18.1.1", 200, 3)
        self.assertIn("neighbor 198.18.1.1 bfd profile arca-dns", config)
        addr, prefix = "198.18.1.2", "192.0.2.53/32"
        path = {"valid": True, "peer": {"peerId": addr}}
        data = {
            "show bfd peers json": [{"peer": addr, "vrf": "default", "status": "up"}],
            "show bgp ipv4 unicast summary json": {"peers": {addr: {"state": "Established"}}},
            f"show bgp ipv4 unicast {prefix} json": {"prefix": prefix, "paths": [path]},
        }

        def check():
            verify_frr(lambda _, cmd: data[cmd], addr, [prefix], True)

        check()
        for bad in ({"valid": False}, {"stale": True}, {"peer": {"peerId": "198.18.2.2"}}):
            with self.assertRaises(ValueError):
                path.update(valid=True, stale=False)
                path.update(bad)
                check()

    def test_opt_in(self):
        config = "# ARCA_BFD_PROTOCOL\nprotocol bgp east {\n  # ARCA_BFD_PEER\n}\n"
        result = arca_with_bfd(config, "eth0.12", 500, 4)
        self.assertIn('interface "eth0.12" { interval 500 ms; multiplier 4;', result)
        self.assertIn("protocol bgp east {\n  bfd on;", result)
        for args in [(config * 2, "eth0", 500, 4), ("", "eth0", 500, 4),
                     (config, "*", 500, 4), (config, "eth0", 0, 4),
                     (config, "eth0", 500, True), (config, "eth0", 500, 256)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                arca_with_bfd(*args)

    def setUp(self):
        self.data = {
            "show protocols all east": (
                "east BGP --- up 12:00:00 Established\n"
                "  BGP state: Established\n    Neighbor address: 198.18.1.2\n"),
            "show bfd sessions": "198.18.1.2 arca1 Up 12:00:00 0.200 0.600\n",
            "show route 192.0.2.53/32 protocol east": (
                "Table master4:\n192.0.2.53/32 unicast [east 12:00:00] (100)\n"),
        }

    def check(self, bfd=True):
        verify_bird(self.data.__getitem__, "east", "198.18.1.2", ["192.0.2.53/32"], bfd)

    def test_accept_backup(self):
        self.check()
        del self.data["show bfd sessions"]
        self.check(False)

    def test_wrong_peer_or_route(self):
        for old, new in [("198.18.1.2", "198.18.1.20"), ("Established", "Idle"),
                         ("Up", "Down"), ("[east ", "[east2 "), ("unicast", "unreachable"),
                         ("192.0.2.53/32", "192.0.2.0/24")]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.setUp()
                self.data = {k: v.replace(old, new) for k, v in self.data.items()}
                self.check()
