import unittest

from byovdwatch.rules import EVALUATORS, RULES, RULES_BY_ID, Engine, rule_001, rule_002, rule_003, rule_004, \
    rule_005, rule_006, rule_007, rule_008, rule_009, rule_010, rule_011, rule_012
from byovdwatch.simulate import (
    KSLDRIVER_SHA,
    SECURITY_PROCESS_PATHS,
    TOKEN_POLICY_KEY,
    driver_load,
    file_create,
    process_create,
    process_terminated,
    registry_set,
    service_install,
    t,
)

TEMP_DRIVER = r"C:\Windows\Temp\e\KSLDriver.sys"
PATHS = list(SECURITY_PROCESS_PATHS.values())


class Rule001StagingTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-001"]

    def test_fires_on_sys_file_in_temp(self):
        events = [file_create(t(0), TEMP_DRIVER, image=r"C:\Windows\Temp\e\systemkiller.exe")]
        findings = rule_001(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_quiet_in_driver_store(self):
        events = [file_create(t(0), r"C:\Windows\System32\DriverStore\FileRepository\x\a.sys")]
        self.assertEqual(rule_001(self.rule, events), [])

    def test_quiet_for_non_driver_files(self):
        events = [file_create(t(0), r"C:\Windows\Temp\notes.txt")]
        self.assertEqual(rule_001(self.rule, events), [])


class Rule002ServiceTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-002"]

    def test_fires_on_kernel_service_outside_store(self):
        events = [service_install(t(0), "SystemKiller", TEMP_DRIVER)]
        findings = rule_002(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")
        self.assertTrue(any("SystemKiller" in detail for detail in findings[0].evidence))

    def test_quiet_on_driver_store_install(self):
        events = [service_install(t(0), "ContosoVpn",
                                  r"C:\Windows\System32\DriverStore\FileRepository\vpnco.inf_amd64\vpnco.sys")]
        self.assertEqual(rule_002(self.rule, events), [])

    def test_quiet_on_user_mode_service(self):
        events = [service_install(t(0), "WdNisSvc", r"C:\Program Files\Windows Defender\NisSrv.exe",
                                  service_type="user mode service")]
        self.assertEqual(rule_002(self.rule, events), [])

    def test_known_killer_name_scores_critical(self):
        events = [service_install(t(0), "SystemKiller", r"C:\drivers\anything.sys")]
        self.assertGreaterEqual(rule_002(self.rule, events)[0].score, 85)


class Rule003DriverLoadTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-003"]

    def test_fires_on_temp_load(self):
        events = [driver_load(t(0), TEMP_DRIVER)]
        findings = rule_003(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertGreaterEqual(findings[0].score, 70)

    def test_valid_signature_raises_score(self):
        signed = rule_003(self.rule, [driver_load(t(0), TEMP_DRIVER, status="Valid")])[0]
        unsigned = rule_003(self.rule, [driver_load(t(0), TEMP_DRIVER, status="Unavailable")])[0]
        self.assertGreater(signed.score, unsigned.score)

    def test_quiet_on_system32_drivers(self):
        events = [driver_load(t(0), r"C:\Windows\System32\drivers\ntfs.sys")]
        self.assertEqual(rule_003(self.rule, events), [])


class Rule004SignatureTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-004"]

    def test_fires_on_invalid_signature(self):
        events = [driver_load(t(0), r"C:\Windows\System32\drivers\x.sys", status="Unavailable")]
        self.assertEqual(len(rule_004(self.rule, events)), 1)

    def test_quiet_when_signature_status_missing(self):
        events = [driver_load(t(0), r"C:\Windows\System32\drivers\x.sys", status="")]
        self.assertEqual(rule_004(self.rule, events), [])

    def test_quiet_on_valid_signature(self):
        events = [driver_load(t(0), TEMP_DRIVER, status="Valid")]
        self.assertEqual(rule_004(self.rule, events), [])


class Rule005HashTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-005"]

    def test_fires_on_published_hash(self):
        events = [driver_load(t(0), TEMP_DRIVER, sha=KSLDRIVER_SHA)]
        findings = rule_005(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")

    def test_repeated_hits_become_one_finding(self):
        events = [
            file_create(t(0), TEMP_DRIVER, sha=KSLDRIVER_SHA),
            driver_load(t(5), TEMP_DRIVER, sha=KSLDRIVER_SHA),
        ]
        findings = rule_005(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].count, 2)
        self.assertEqual(findings[0].duration_seconds, 5)

    def test_quiet_on_unknown_hash(self):
        events = [driver_load(t(0), TEMP_DRIVER, sha="a" * 64)]
        self.assertEqual(rule_005(self.rule, events), [])


class Rule006TerminationTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-006"]

    def test_fires_on_security_process(self):
        events = [process_terminated(t(0), PATHS[0])]
        findings = rule_006(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertIn("Microsoft Defender", findings[0].evidence[0])

    def test_quiet_on_ordinary_process(self):
        events = [process_terminated(t(0), r"C:\Windows\System32\notepad.exe")]
        self.assertEqual(rule_006(self.rule, events), [])


class Rule007BurstTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-007"]

    def test_fires_on_three_products_in_a_minute(self):
        events = [process_terminated(t(i * 5), PATHS[i]) for i in range(3)]
        findings = rule_007(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_more_products_escalate_to_critical(self):
        events = [process_terminated(t(i * 5), PATHS[i]) for i in range(4)]
        self.assertEqual(rule_007(self.rule, events)[0].severity, "critical")

    def test_quiet_on_two_products(self):
        events = [process_terminated(t(0), PATHS[0]), process_terminated(t(5), PATHS[1])]
        self.assertEqual(rule_007(self.rule, events), [])

    def test_quiet_when_kills_are_spread_out(self):
        events = [process_terminated(t(i * 600), PATHS[i]) for i in range(3)]
        self.assertEqual(rule_007(self.rule, events), [])


class Rule008LoopTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-008"]

    def test_fires_on_five_second_loop(self):
        events = [process_terminated(t(i * 5), PATHS[i]) for i in range(6)]
        findings = rule_008(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertIn("median gap 5.0s", findings[0].evidence[0])

    def test_quiet_when_gaps_are_long(self):
        events = [process_terminated(t(i * 3600), PATHS[i]) for i in range(6)]
        self.assertEqual(rule_008(self.rule, events), [])

    def test_needs_six_terminations(self):
        events = [process_terminated(t(i * 5), PATHS[i]) for i in range(5)]
        self.assertEqual(rule_008(self.rule, events), [])


class Rule009ServiceDisableTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-009"]

    def test_fires_on_sc_config_disable(self):
        events = [process_create(t(0), r"C:\Windows\System32\sc.exe",
                                 command="sc.exe config WinDefend start= disabled")]
        self.assertEqual(len(rule_009(self.rule, events)), 1)

    def test_fires_on_net_stop(self):
        events = [process_create(t(0), r"C:\Windows\System32\net.exe", command="net stop Sense")]
        self.assertEqual(len(rule_009(self.rule, events)), 1)

    def test_fires_on_registry_start_value(self):
        events = [registry_set(t(0), r"HKLM\System\CurrentControlSet\Services\WinDefend\Start", "4")]
        self.assertEqual(len(rule_009(self.rule, events)), 1)

    def test_quiet_on_sc_query(self):
        events = [process_create(t(0), r"C:\Windows\System32\sc.exe", command="sc.exe query windefend")]
        self.assertEqual(rule_009(self.rule, events), [])

    def test_quiet_for_non_security_service(self):
        events = [process_create(t(0), r"C:\Windows\System32\sc.exe",
                                 command="sc.exe config Spooler start= disabled")]
        self.assertEqual(rule_009(self.rule, events), [])


class Rule010ExclusionTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-010"]

    def test_fires_on_add_mppreference(self):
        events = [process_create(t(0), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                 command="powershell -c Add-MpPreference -ExclusionPath C:\\")]
        self.assertEqual(len(rule_010(self.rule, events)), 1)

    def test_quiet_on_get_mppreference(self):
        events = [process_create(t(0), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                 command="powershell -c Get-MpPreference")]
        self.assertEqual(rule_010(self.rule, events), [])

    def test_fires_on_registry_exclusion(self):
        events = [registry_set(t(0),
                               r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\\", "0")]
        self.assertEqual(len(rule_010(self.rule, events)), 1)


class Rule011TokenPolicyTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-011"]

    def test_fires_when_set_to_one(self):
        events = [registry_set(t(0), TOKEN_POLICY_KEY, "1")]
        self.assertEqual(len(rule_011(self.rule, events)), 1)

    def test_quiet_when_set_to_zero(self):
        events = [registry_set(t(0), TOKEN_POLICY_KEY, "0")]
        self.assertEqual(rule_011(self.rule, events), [])

    def test_quiet_on_unrelated_key(self):
        events = [registry_set(t(0), r"HKLM\SOFTWARE\Contoso\Setting", "1")]
        self.assertEqual(rule_011(self.rule, events), [])


class Rule012ChainTests(unittest.TestCase):
    rule = RULES_BY_ID["BYOVD-012"]

    def test_fires_on_load_then_burst(self):
        events = [driver_load(t(0), TEMP_DRIVER, sha=KSLDRIVER_SHA)]
        events += [process_terminated(t(10 + i * 5), PATHS[i]) for i in range(3)]
        findings = rule_012(self.rule, events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")

    def test_quiet_when_kills_came_before_the_load(self):
        events = [process_terminated(t(i * 5), PATHS[i]) for i in range(3)]
        events.append(driver_load(t(600), TEMP_DRIVER, sha=KSLDRIVER_SHA))
        self.assertEqual(rule_012(self.rule, events), [])

    def test_quiet_for_clean_driver_load(self):
        events = [driver_load(t(0), r"C:\Windows\System32\drivers\ntfs.sys")]
        events += [process_terminated(t(10 + i * 5), PATHS[i]) for i in range(3)]
        self.assertEqual(rule_012(self.rule, events), [])


class EngineTests(unittest.TestCase):
    def test_every_rule_has_an_evaluator(self):
        self.assertEqual({rule.id for rule in RULES}, set(EVALUATORS))

    def test_findings_carry_the_host(self):
        events = [process_terminated(t(0), PATHS[0])]
        analysis = Engine().analyse(events)
        self.assertEqual(analysis.findings[0].host, "WS-JHB-014")

    def test_hosts_are_grouped(self):
        events = [process_terminated(t(0), PATHS[0]), process_terminated(t(0), PATHS[1], host="SRV-2")]
        analysis = Engine().analyse(events)
        self.assertEqual(analysis.hosts, ["SRV-2", "WS-JHB-014"])
        self.assertEqual(len(analysis.findings_for("SRV-2")), 1)

    def test_findings_sorted_by_score(self):
        events = [process_terminated(t(0), PATHS[0])]
        events += [process_terminated(t(60 + i * 5), PATHS[i]) for i in range(4)]
        scores = [item.score for item in Engine().analyse(events).findings]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_empty_input(self):
        analysis = Engine().analyse([])
        self.assertEqual(analysis.findings, [])
        self.assertEqual(analysis.score, 0)


if __name__ == "__main__":
    unittest.main()
