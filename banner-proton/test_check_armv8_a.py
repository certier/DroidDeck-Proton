#!/usr/bin/env python3
import unittest

from check_armv8_a import forbidden_mnemonic, parse_disassembly


class Armv8BaselineAuditTests(unittest.TestCase):
    def test_rejects_lse_and_rcpc_families(self):
        forbidden = [
            "cas", "casa", "casal", "casab", "casp", "caspal",
            "swp", "swpal", "ldadd", "ldaddal", "ldaddalb",
            "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin",
            "ldumax", "ldumin", "stadd", "staddl", "stclr",
            "steor", "stset", "stsmax", "stsmin", "stumax", "stumin",
            "ldapr", "ldaprb", "ldaprsh", "ldapur", "ldapursh",
        ]
        for mnemonic in forbidden:
            with self.subTest(mnemonic=mnemonic):
                self.assertTrue(forbidden_mnemonic(mnemonic))

    def test_allow_lse_emulation_but_still_reject_rcpc(self):
        for mnemonic in ["cas", "casal", "swpal", "ldaddal", "staddl"]:
            with self.subTest(mnemonic=mnemonic):
                self.assertFalse(forbidden_mnemonic(mnemonic, allow_lse=True))
        for mnemonic in ["ldapr", "ldapur", "ldaprb"]:
            with self.subTest(mnemonic=mnemonic):
                self.assertTrue(forbidden_mnemonic(mnemonic, allow_lse=True))

    def test_allows_armv8_0_llsc_and_acquire_release(self):
        allowed = ["ldxr", "ldaxr", "stxr", "stlxr", "ldar", "stlr", "add", "csel"]
        for mnemonic in allowed:
            with self.subTest(mnemonic=mnemonic):
                self.assertFalse(forbidden_mnemonic(mnemonic))

    def test_parses_objdump_instruction_lines(self):
        disassembly = """\
00000000: c8 a0 7c 20 casal x0, x0, [x1]
00000004: 88 20 7c 20 ldaddalb w0, w0, [x1]
00000008: 88 7c 5f 88 ldxr w0, [x4]
0000000c: c8 bf c0 38 ldapr x8, [x6]
"""
        self.assertEqual(
            parse_disassembly(disassembly),
            [(1, "casal"), (2, "ldaddalb"), (4, "ldapr")],
        )
        self.assertEqual(
            parse_disassembly(disassembly, allow_lse=True),
            [(4, "ldapr")],
        )


if __name__ == "__main__":
    unittest.main()
