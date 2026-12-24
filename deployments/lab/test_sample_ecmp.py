import subprocess
import unittest
from unittest.mock import patch

import sample_ecmp


ANSWER = """;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 123
;; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 1, ADDITIONAL: 2
; NSID: 73 69 74 65 32 ("site2")
www.lab.test.  300  IN  A  192.0.2.80
"""


class SampleTest(unittest.TestCase):
    @patch("sample_ecmp.subprocess.run")
    def test_answer(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, stdout=ANSWER)
        for family in ("v4", "v6"):
            for mode in ("udp", "tcp"):
                self.assertEqual(sample_ecmp.probe(mode, family)[1:], (family, mode, "site2"))
                self.assertIn("+tcp" if mode == "tcp" else "+notcp", run.call_args.args[0])
                self.assertIn("@" + ("2001:db8::53" if family == "v6" else "192.0.2.53"),
                              run.call_args.args[0])
        for invalid in ("aa", "site2", "192.0.2.80", "NOERROR", "ANSWER: 1"):
            run.return_value.stdout = ANSWER.replace(invalid, "invalid")
            self.assertEqual(sample_ecmp.probe("udp")[3], "failed")
        run.side_effect = subprocess.TimeoutExpired("dig", 2)
        self.assertEqual(sample_ecmp.probe("tcp")[3], "failed")

    @patch("sample_ecmp.subprocess.check_output")
    def test_paths(self, output):
        output.return_value = ""
        self.assertEqual(sample_ecmp.paths(), "none")
        self.assertEqual(sample_ecmp.paths("v6"), "none")
        output.return_value = "192.0.2.53 via 198.18.1.2 dev arca1 proto bird"
        self.assertEqual(sample_ecmp.paths(), "1")
        output.return_value = ("nexthop via 198.18.2.2 dev arca2 weight 1\n"
                               "nexthop via 198.18.1.2 dev arca1 weight 1")
        self.assertEqual(sample_ecmp.paths(), "1+2")
        output.return_value = "2001:db8::53 via fd18:2::2 dev arca2 proto bird"
        self.assertEqual(sample_ecmp.paths("v6"), "2")
        output.return_value = ("nexthop via fd18:2::2 dev arca2 weight 1\n"
                               "nexthop via fd18:1::2 dev arca1 weight 1")
        self.assertEqual(sample_ecmp.paths("v6"), "1+2")
