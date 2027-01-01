import unittest
import protocol as proto
from router import compute_bellman_ford, compute_dijkstra


class TestMiniInternetProtocol(unittest.TestCase):
    def test_hmac_sign_and_tamper_detection(self):
        secret = "test-secret"
        msg = proto.make_hello("R1", 1)
        signed = proto.sign_msg(msg, secret, enabled=True)
        self.assertTrue(proto.verify_hmac(signed, secret, enabled=True))
        signed["sequence"] = 999
        self.assertFalse(proto.verify_hmac(signed, secret, enabled=True))

    def test_malformed_and_oversized_decoding(self):
        msg, err = proto.safe_decode_msg(b"not-valid-json{{{")
        self.assertIsNone(msg)
        self.assertEqual(err, proto.ERR_MALFORMED)

        msg, err = proto.safe_decode_msg(b"X" * 9000, max_bytes=8192)
        self.assertIsNone(msg)
        self.assertEqual(err, proto.ERR_OVERSIZED)

    def test_checksum_validation(self):
        pkt = proto.make_data("10.10.1.1", "10.10.8.5", "hello", "p1", ttl=16)
        self.assertTrue(proto.verify_checksum(pkt))
        pkt["payload"] = "tampered"
        self.assertFalse(proto.verify_checksum(pkt))

    def test_cidr_longest_prefix_match(self):
        table = {
            "10.10.8.0/24": {"next_hop": "R8", "cost": 9},
            "10.10.8.128/25": {"next_hop": "R6", "cost": 7},
        }
        prefix1, entry1 = proto.longest_prefix_match("10.10.8.5", table)
        self.assertEqual(prefix1, "10.10.8.0/24")
        self.assertEqual(entry1["next_hop"], "R8")

        prefix2, entry2 = proto.longest_prefix_match("10.10.8.130", table)
        self.assertEqual(prefix2, "10.10.8.128/25")
        self.assertEqual(entry2["next_hop"], "R6")

    def test_dijkstra_on_group1_topology(self):
        cfg = proto.load_config("config_local.json")
        lsdb = {}
        for rid, rcfg in cfg["routers"].items():
            nbrs = {}
            for lk in cfg["links"]:
                if lk["u"] == rid:
                    nbrs[lk["v"]] = lk["cost"]
                elif lk["v"] == rid:
                    nbrs[lk["u"]] = lk["cost"]
            lsdb[rid] = {"sequence": 1, "neighbors": nbrs, "prefixes": rcfg["prefixes"]}

        r1_table = compute_dijkstra("R1", lsdb, infinity=16)
        self.assertEqual(r1_table["10.10.1.0/24"]["cost"], 0)
        self.assertEqual(r1_table["10.10.3.0/24"]["cost"], 3)
        self.assertEqual(r1_table["10.10.3.0/24"]["next_hop"], "R2")
        self.assertEqual(r1_table["10.10.8.128/25"]["cost"], 7)
        self.assertEqual(r1_table["10.10.8.0/24"]["cost"], 9)

    def test_bellman_ford_routing(self):
        own = ["10.10.1.0/24"]
        active = {"R2": 2, "R3": 5}
        nbr_vecs = {
            "R2": {"10.10.2.0/24": 0, "10.10.3.0/24": 1, "10.10.8.0/24": 7},
            "R3": {"10.10.3.0/24": 0, "10.10.8.0/24": 7},
        }
        table = compute_bellman_ford(own, active, nbr_vecs, infinity=16)
        self.assertEqual(table["10.10.3.0/24"], {"next_hop": "R2", "cost": 3})
        self.assertEqual(table["10.10.8.0/24"], {"next_hop": "R2", "cost": 9})


if __name__ == "__main__":
    unittest.main()