import unittest

from fwconsole import rules, wg
from fwconsole.wg import Interface, Peer

K1 = "A" * 43 + "="
K2 = "B" * 43 + "="
BASE = "table inet t {\n\tchain input {\n" + rules.INDENT + rules.BEGIN + "\n" + rules.INDENT + rules.END + "\n\t}\n}\n"


class ConfTests(unittest.TestCase):
    def test_roundtrip(self):
        peers = [Peer("workstation", K1, "10.99.0.3/32", "192.168.1.84:51820", 25), Peer("phone", K2, "10.99.0.9")]
        text = wg.render_conf(Interface("10.99.0.2/24", 51820, ["MTU = 1380"]), peers)
        self.assertEqual(text.count(wg.PLACEHOLDER), 1)
        i, ps = wg.parse_conf(text)
        self.assertEqual(i.address, "10.99.0.2/24")
        self.assertEqual(i.extra, ["MTU = 1380"])
        self.assertEqual([p.name for p in ps], ["workstation", "phone"])
        self.assertEqual(ps[1].allowed, "10.99.0.9/32")
        self.assertEqual(wg.render_conf(i, ps), text)

    def test_rejects_unmanageable_confs(self):
        for line in ("PresharedKey = x", "PostUp = iptables -A x", "garbage"):
            with self.assertRaises(ValueError):
                wg.parse_conf("[Interface]\nAddress = 10.0.0.1/24\n[Peer]\nPublicKey = " + K1 + "\n" + line)

    def test_peer_validation(self):
        bad = [Peer("a b", K1, "10.0.0.1/32"), Peer("a", "short", "10.0.0.1/32"), Peer("a", K1, ""),
               Peer("a", K1, "0.0.0.0/0"), Peer("a", K1, "10.0.0.1/32", "no-port"),
               Peer("a", K1, "10.0.0.1/32", "h:99999"), Peer("a", K1, "10.0.0.1/32", "x;y:1"),
               Peer("a", K1, "10.0.0.1/32", "", 9999), Peer("a", K1, "not-ip")]
        for p in bad:
            with self.assertRaises(ValueError, msg=str(p)):
                wg.validate_peer(p)

    def test_extra_lines_filtered(self):
        p = wg.validate_peer(Peer("a", K1, "10.0.0.1/32", extra=["PostUp = rm -rf /", "PresharedKey = x"]))
        self.assertEqual(p.extra, [])

    def test_no_injection_through_name(self):
        with self.assertRaises(ValueError):
            wg.validate_peer(Peer("x\n[Peer]", K1, "10.0.0.1/32"))


class StatusTests(unittest.TestCase):
    DUMP = ("installed\nx\tPUB\t51820\toff\n"
            "PEER1\t(none)\t192.168.1.17:51820\t10.99.0.1/32\t1000\t10\t20\t25\n"
            "PEER2\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff")

    def test_parse(self):
        st = wg.parse_status("active\nenabled\n", self.DUMP, "wg0 UNKNOWN 10.99.0.2/24\n")
        self.assertTrue(st.up and st.installed)
        self.assertEqual((st.pubkey, st.port, st.address, st.service), ("PUB", 51820, "10.99.0.2/24", "active"))
        self.assertEqual(len(st.peers), 2)
        self.assertEqual(st.fresh_peers(now=1100), 1)
        self.assertEqual(st.peers[1].endpoint, "")

    def test_missing_and_down(self):
        self.assertFalse(wg.parse_status("", "missing", "").installed)
        st = wg.parse_status("inactive\ndisabled", "installed\nUnable to access interface: No such device",
                             "Device \"wg0\" does not exist.")
        self.assertTrue(st.installed and not st.up)
        self.assertEqual(st.address, "")

    def test_human_age(self):
        self.assertEqual(wg.human_age(0), "never")
        self.assertEqual(wg.human_age(900, now=930), "30s ago")


class FirewallTests(unittest.TestCase):
    def test_ensure_rules_idempotent(self):
        new, n = wg.ensure_fw_rules(BASE, 51820, "192.168.1.0/24")
        self.assertEqual(n, 2)
        self.assertIn('udp dport 51820', new)
        self.assertIn('iifname "wg0" counter accept', new)
        again, n2 = wg.ensure_fw_rules(new, 51820, "192.168.1.0/24")
        self.assertEqual((n2, again), (0, new))
