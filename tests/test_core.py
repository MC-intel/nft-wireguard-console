import unittest

from fwconsole import parse, rules
from fwconsole.rules import Rule

BASE = "table inet t {\n\tchain input {\n\t\tiifname \"lo\" counter accept\n" + \
    rules.INDENT + rules.BEGIN + "\n" + rules.INDENT + rules.END + "\n\t}\n}\n"


class RuleTests(unittest.TestCase):
    def test_render_and_roundtrip(self):
        rs = [Rule(iface="wlan0", proto="tcp", port="80,443", src="192.168.1.0/24", comment="web"),
              Rule(proto="udp", port="5000-5010", action="drop", enabled=False)]
        text = rules.replace_block(BASE, rs)
        self.assertIn('iifname "wlan0" ip saddr 192.168.1.0/24 tcp dport { 80, 443 } counter accept comment "web"', text)
        self.assertEqual(rules.parse_block(text), [rules.validate(r) for r in rs])
        self.assertNotIn("5000-5010 counter", text)  # disabled rule emits no nft line
        # re-render is stable
        self.assertEqual(rules.replace_block(text, rules.parse_block(text)), text)

    def test_ipv6_and_icmp(self):
        self.assertIn("ip6 saddr fd00::/8", rules.to_nft(Rule(proto="icmp", src="fd00::/8")))
        self.assertIn("meta l4proto { icmp, ipv6-icmp }", rules.to_nft(Rule(proto="icmp", src="10.0.0.1")))

    def test_host_address_normalised(self):
        self.assertIn("saddr 10.0.0.5/32", rules.to_nft(Rule(proto="tcp", port="22", src="10.0.0.5")))

    def test_rejects_bad_input(self):
        bad = [Rule(port="0"), Rule(port="70000"), Rule(port="22;drop"), Rule(proto="icmp", port="1"),
               Rule(iface='eth0" accept #'), Rule(src="not-an-ip"), Rule(proto="x"), Rule(action="flush"),
               Rule(proto="any"), Rule(port="9-3")]
        for r in bad:
            with self.assertRaises(ValueError, msg=str(r)):
                rules.to_nft(r)

    def test_comment_cannot_inject(self):
        r = rules.validate(Rule(port="22", comment='x" accept\n} ; flush ruleset #'))
        self.assertNotIn('"', r.comment)
        self.assertNotIn("\n", r.comment)
        self.assertNotIn("}", rules.to_nft(r).replace("{ ", ""))

    def test_missing_markers(self):
        with self.assertRaises(ValueError):
            rules.replace_block("table inet t {}", [])
        self.assertEqual(rules.parse_block("nothing"), [])


NFT = """table inet pi_fw {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state invalid counter packets 3 bytes 180 drop # handle 4
		iifname "wlan0" ip saddr @lan4 tcp dport 22 ct state new limit rate 15/minute burst 5 packets counter packets 12 bytes 700 accept # handle 9
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		iifname "tailscale0" counter packets 0 bytes 0 accept # handle 20
	}
}"""


class ParseTests(unittest.TestCase):
    def test_nft(self):
        ch = parse.parse_nft(NFT)
        self.assertEqual([c.name for c in ch], ["input", "forward"])
        self.assertEqual(ch[0].policy, "drop")
        r = ch[0].rules[1]
        self.assertEqual((r.packets, r.bytes, r.handle), (12, 700, 9))
        self.assertNotIn("counter packets", r.text)
        self.assertTrue(r.text.endswith("counter accept") or r.text.endswith("accept"))

    def test_ss(self):
        out = ('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
               'tcp LISTEN 0 4096 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))\n'
               'udp UNCONN 0 0 100.1.2.3%tailscale0:4000 0.0.0.0:*\n')
        ls = parse.parse_ss(out)
        self.assertEqual(len(ls), 3)
        self.assertEqual(ls[0].proc, "sshd" if ls[0].port == 22 else "")

    def test_drops(self):
        line = ("2026-11-13T10:11:12-06:00 pi kernel: pi_fw drop: IN=wlan0 OUT= MAC=aa SRC=192.168.1.9 "
                "DST=192.168.1.30 LEN=60 PROTO=TCP SPT=5555 DPT=8080 WINDOW=1")
        d = parse.parse_drops(line + "\n" + line + "\nnoise")
        self.assertEqual(len(d), 2)
        self.assertEqual((d[0].src, d[0].dport, d[0].iface, d[0].time), ("192.168.1.9", "8080", "wlan0", "10:11:12"))
        self.assertEqual(parse.top_sources(d)[0], ("192.168.1.9", 2, "TCP/8080"))

    def test_human_bytes(self):
        self.assertEqual(parse.human_bytes(512), "512 B")
        self.assertEqual(parse.human_bytes(2048), "2.0 KB")


if __name__ == "__main__":
    unittest.main()
