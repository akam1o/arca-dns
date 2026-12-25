import unittest

from roles.arca_dns.filter_plugins.arca_bfd import arca_frr_with_bfd
from roles.arca_dns.library.arca_routing_peer import verify_frr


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

if __name__ == "__main__":
    unittest.main()
