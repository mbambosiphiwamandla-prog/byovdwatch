import unittest

from byovdwatch.indicators import (
    KNOWN_SHA256,
    SECURITY_PROCESSES,
    is_known_killer,
    is_system_driver_path,
    is_writable_path,
    looks_like_security_service,
    security_vendor,
    sha256_from_hashes,
)


class SecurityProcessTests(unittest.TestCase):
    def test_lookup_is_case_insensitive(self):
        self.assertEqual(security_vendor("MSMPENG.EXE"), "Microsoft Defender")

    def test_unknown_process(self):
        self.assertEqual(security_vendor("notepad.exe"), "")

    def test_list_covers_at_least_thirty_vendors(self):
        self.assertGreaterEqual(len(set(SECURITY_PROCESSES.values())), 30)


class SecurityServiceTests(unittest.TestCase):
    def test_exact_match(self):
        self.assertEqual(looks_like_security_service("WinDefend"), "Microsoft Defender")

    def test_token_fallback_for_versioned_service(self):
        self.assertIn("avp", looks_like_security_service("AVP23.4"))

    def test_ordinary_service(self):
        self.assertEqual(looks_like_security_service("Spooler"), "")


class PathTests(unittest.TestCase):
    def test_temp_is_writable(self):
        self.assertTrue(is_writable_path(r"C:\Windows\Temp\e\KSLDriver.sys"))

    def test_appdata_is_writable(self):
        self.assertTrue(is_writable_path(r"C:\Users\phiwa\AppData\Local\Temp\x.sys"))

    def test_system32_drivers_is_not_writable(self):
        self.assertFalse(is_writable_path(r"C:\Windows\System32\drivers\ntfs.sys"))

    def test_forward_slashes_are_normalised(self):
        self.assertTrue(is_writable_path("C:/Windows/Temp/x.sys"))

    def test_system_driver_dirs(self):
        self.assertTrue(is_system_driver_path(r"C:\Windows\System32\drivers\ntfs.sys"))
        self.assertTrue(is_system_driver_path(
            r"C:\Windows\System32\DriverStore\FileRepository\vpnco.inf_amd64\vpnco.sys"))
        self.assertFalse(is_system_driver_path(r"C:\Windows\Temp\e\KSLDriver.sys"))


class HashTests(unittest.TestCase):
    def test_extracts_sha256(self):
        field = "SHA256=D5764D24E78914AB2A9DB6B24E323342D0B37998F43ADD1A9E49B00992B0D645,MD5=ABC"
        self.assertEqual(
            sha256_from_hashes(field),
            "d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645",
        )

    def test_known_indicator_is_present(self):
        self.assertIn(
            "d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645",
            KNOWN_SHA256,
        )

    def test_empty_field(self):
        self.assertEqual(sha256_from_hashes(""), "")

    def test_known_killer_names(self):
        self.assertTrue(is_known_killer("SystemKiller.exe"))
        self.assertTrue(is_known_killer("sk1.exe"))
        self.assertFalse(is_known_killer("notepad.exe"))


if __name__ == "__main__":
    unittest.main()
