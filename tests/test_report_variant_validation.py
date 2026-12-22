import importlib.util
import os
import unittest


REPORT_SCRIPT = os.path.join(
    os.path.dirname(__file__), '..', 'scripts', 'generate-test-report.py')
SPEC = importlib.util.spec_from_file_location('generate_test_report',
                                               REPORT_SCRIPT)
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


def catalog_results_with_solana_lut_skipped(fw_version):
    results = {}
    for _, _, min_fw, _, _, tests in REPORT.SECTIONS:
        if not REPORT.ver_ge(fw_version, min_fw):
            continue
        for _, module, method, _, _, _ in tests:
            results['%s::%s' % (module, method)] = 'pass'
    for key in list(results):
        if key.startswith('test_msg_solana_lut_attestation::'):
            results[key] = 'skip'
    return results


class TestReportVariantValidation(unittest.TestCase):

    def test_full_7143_accepts_unimplemented_solana_lut_skip(self):
        result = REPORT.validate_junit(
            '7.14.3', catalog_results_with_solana_lut_skipped('7.14.3'),
            'full')
        self.assertEqual((True, []), result)

    def test_full_715_requires_solana_lut_coverage(self):
        ok, failures = REPORT.validate_junit(
            '7.15.0', catalog_results_with_solana_lut_skipped('7.15.0'),
            'full')
        self.assertFalse(ok)
        self.assertEqual(4, len(failures))
        self.assertTrue(all(item[3] == 'skipped-but-required'
                            for item in failures))

    def test_full_716_requires_solana_lut_coverage(self):
        ok, failures = REPORT.validate_junit(
            '7.16.0', catalog_results_with_solana_lut_skipped('7.16.0'),
            'full')
        self.assertFalse(ok)
        self.assertEqual(4, len(failures))
        self.assertTrue(all(item[3] == 'skipped-but-required'
                            for item in failures))

    def test_bitcoin_only_accepts_absent_solana_lut_handlers(self):
        result = REPORT.validate_junit(
            '7.16.0', catalog_results_with_solana_lut_skipped('7.16.0'),
            'bitcoin-only')
        self.assertEqual((True, []), result)

    def test_staged_capabilities_accept_only_their_mapped_controls(self):
        results = catalog_results_with_solana_lut_skipped('7.15.0')
        for method in (
                'PinKdfRewrapsToActiveVersionAfterCorrectPin',
                'PinUnlocksAfterRebootUnderV17',
                'PinKdfV2FlagIsVersionedInV19'):
            del results['Storage::' + method]
        self.assertEqual(
            (True, []),
            REPORT.validate_junit('7.15.0', results, 'full', {
                'solana-lut-attestation', 'storage-v19-kdf'}))

    def test_staged_erc7730_runtime_skips_only_with_its_capability(self):
        results = catalog_results_with_solana_lut_skipped('7.15.0')
        runtime = [key for key in results
                   if key.startswith('test_msg_ethereum_erc7730_runtime::')]
        self.assertTrue(runtime)
        for key in runtime:
            results[key] = 'skip'
        self.assertEqual((True, []), REPORT.validate_junit(
            '7.15.0', results, 'full',
            {'solana-lut-attestation', 'erc7730-runtime-review'}))
        ok, failures = REPORT.validate_junit(
            '7.15.0', results, 'full', {'solana-lut-attestation'})
        self.assertFalse(ok)
        self.assertEqual({'skipped-but-required'},
                         {status for _, _, _, status in failures})

    def test_solana_two_step_walkthroughs(self):
        expected = {'test_msg_solana_two_step::' + method for method in
                    ('test_legacy_transfer', 'test_v0_transfer',
                     'test_certified_relay_deposit')}
        for version, wanted in [('7.16.0', set()), ('7.17.0', expected)]:
            chosen = REPORT.screenshot_test_list(version).splitlines()
            self.assertEqual(wanted, {key for key in chosen
                                      if key.startswith('test_msg_solana_two_step::')})

    def test_two_step_solana_tracks_release_product_and_capability(self):
        results = catalog_results_with_solana_lut_skipped('7.17.0')
        controls = [key for key in results if key.startswith('test_msg_solana_two_step::')]
        self.assertEqual(8, len(controls))
        for key in controls:
            results[key] = 'skip'
        missing = {'solana-lut-attestation'}
        _, failures = REPORT.validate_junit('7.17.0', results, 'full', missing)
        self.assertEqual({(key, 'skipped-but-required') for key in controls},
                         {(module + '::' + method, status)
                          for _, module, method, status in failures})
        self.assertEqual((True, []), REPORT.validate_junit(
            '7.17.0', results, 'full', missing | {'solana-two-step-signing'}))
        self.assertEqual((True, []), REPORT.validate_junit(
            '7.17.0', results, 'bitcoin-only', missing))
        for key in controls:
            del results[key]
        self.assertEqual((True, []), REPORT.validate_junit(
            '7.16.0', results, 'full', missing))

    def test_monero_rows_are_required_only_with_the_advertised_signer(self):
        results = catalog_results_with_solana_lut_skipped('7.17.0')
        controls = [key for key in results if key.startswith('test_msg_monero_')]
        self.assertEqual(5, len(controls))
        for key in controls:
            results[key] = 'skip'
        missing = {'solana-lut-attestation'}
        _, failures = REPORT.validate_junit('7.17.0', results, 'full', missing)
        self.assertEqual({module + '::' + method for _, module, method, _ in failures},
                         set(controls))
        self.assertEqual((True, []), REPORT.validate_junit(
            '7.17.0', results, 'full', missing | {'monero-signing'}))
        self.assertEqual((True, []), REPORT.validate_junit(
            '7.17.0', results, 'bitcoin-only', missing))

    def test_717_safe_and_tron_controls_match_the_product(self):
        results = catalog_results_with_solana_lut_skipped('7.17.0')
        missing = {'solana-lut-attestation'}
        safe = {key for key in results if key.startswith('test_msg_ethereum_erc7730_safe::')}
        tron = {'::'.join(row) for row in REPORT.MUST_RUN_TESTS
                if row[0] == 'test_msg_tron_signtx'}
        self.assertEqual(len(safe), 3)
        self.assertEqual(len(tron), 4)
        for key in safe | tron:
            results[key] = 'skip'
        def refused(variant, absent):
            _, failures = REPORT.validate_junit('7.17.0', results, variant, absent)
            return {module + '::' + method for _, module, method, _ in failures}
        self.assertEqual(refused('full', missing), safe | tron)
        self.assertEqual(refused('full', missing | {'safe-typed-calls'}), tron)
        self.assertEqual(refused('bitcoin-only', missing), set())

    def test_complete_release_still_requires_staged_controls(self):
        results = catalog_results_with_solana_lut_skipped('7.15.0')
        for method in (
                'PinKdfRewrapsToActiveVersionAfterCorrectPin',
                'PinUnlocksAfterRebootUnderV17',
                'PinKdfV2FlagIsVersionedInV19'):
            del results['Storage::' + method]
        ok, failures = REPORT.validate_junit('7.15.0', results, 'full')
        self.assertFalse(ok)
        failed = {(module, method, status)
                  for _, module, method, status in failures}
        self.assertIn(
            ('Storage', 'PinKdfV2FlagIsVersionedInV19', 'missing'), failed)
        self.assertIn(
            ('test_msg_solana_lut_attestation',
             'test_attestation_does_not_replay_onto_another_transaction',
             'skipped-but-required'), failed)

    def test_stack08_runtime_controls_are_required_on_full_only(self):
        results = catalog_results_with_solana_lut_skipped('7.15.0')
        lut = {'solana-lut-attestation'}
        controls = [
            (module, method) for section, _, _, _, _, tests in REPORT.SECTIONS
            if section == 'EX' for identifier, module, method, _, _, _ in tests
            if identifier in ('EX40', 'EX41', 'EX42', 'EX43', 'EX44')]
        self.assertEqual(5, len(controls))
        self.assertEqual((True, []),
                         REPORT.validate_junit('7.15.0', results, 'full', lut))
        for module, method in controls:
            for status in ('missing', 'skip', 'fail'):
                with self.subTest(method=method, status=status):
                    changed = dict(results)
                    key = module + '::' + method
                    if status == 'missing':
                        del changed[key]
                    else:
                        changed[key] = status
                    ok, failures = REPORT.validate_junit(
                        '7.15.0', changed, 'full', lut)
                    self.assertFalse(ok)
                    self.assertTrue(any(item[1:3] == (module, method)
                                        for item in failures))
            changed = dict(results)
            changed[module + '::' + method] = 'skip'
            self.assertEqual((True, []), REPORT.validate_junit(
                '7.15.0', changed, 'bitcoin-only', lut))

    def test_authenticator_contracts_cannot_skip_on_either_variant(self):
        results = catalog_results_with_solana_lut_skipped('7.15.0')
        for key in results:
            results[key] = 'pass'
        owned = [key for key in results if key.startswith(
            'test_msg_authenticator_boundaries::test_block09_')]
        self.assertEqual(4, len(owned))
        for variant in ('full', 'bitcoin-only'):
            self.assertEqual((True, []), REPORT.validate_junit(
                '7.15.0', results, variant))
            for key in owned:
                for status in ('skip', 'fail', 'missing'):
                    with self.subTest(variant=variant, key=key, status=status):
                        changed = dict(results)
                        if status == 'missing':
                            del changed[key]
                        else:
                            changed[key] = status
                        ok, failures = REPORT.validate_junit(
                            '7.15.0', changed, variant)
                        self.assertFalse(ok)
                        self.assertEqual(1, len(failures))


class TestDeviceCoverage(unittest.TestCase):
    VERSION = '7.17.0'

    def setUp(self):
        # The parser records a census for the PDF. Keep it local to each test.
        from unittest import mock
        for name, value in (('JUNIT_MISSING_CAPABILITIES', set()),
                            ('JUNIT_CENSUS', dict.fromkeys(REPORT.JUNIT_CENSUS, 0))):
            patch = mock.patch.object(REPORT, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def _results(self):
        return {key: 'pass' for key in catalog_results_with_solana_lut_skipped(self.VERSION)}

    def test_device_catalog_matches_both_717_products(self):
        import ast
        from pathlib import Path
        expected = set()
        for module in REPORT._DEVICE_PRODUCTS:
            source = Path(__file__).with_name(module + '.py')
            methods = [f.name for c in ast.parse(source.read_text()).body
                       if isinstance(c, ast.ClassDef) for f in c.body
                       if isinstance(f, ast.FunctionDef) and f.name.startswith('test_')]
            self.assertTrue(methods, module)
            expected.update((module, name) for name in methods)
        catalog = [(m, k) for section in REPORT._active_sections(self.VERSION)
                   for _, m, k, _, _, _ in section[-1] if m in REPORT._DEVICE_PRODUCTS]
        self.assertCountEqual(expected, catalog)
        self.assertEqual({'test_msg_ton_signtx', 'test_msg_near_swap',
                          'test_msg_getaddress_digidollar',
                          'test_msg_signtx_digidollar'}, {
            m for m, product in REPORT._DEVICE_PRODUCTS.items() if product == 'full'})
        self.assertEqual({'test_msg_bitcoin_only_variant'}, {
            m for m, product in REPORT._DEVICE_PRODUCTS.items() if product == 'bitcoin-only'})

    def test_required_modules_cannot_disappear_or_skip(self):
        for variant in ('full', 'bitcoin-only'):
            results = self._results()
            for module, product in REPORT._DEVICE_PRODUCTS.items():
                keys = {k for k in results if k.startswith(module + '::')}
                for status in ('skip', 'missing'):
                    with self.subTest(variant=variant, module=module, status=status):
                        changed = dict(results)
                        for key in keys:
                            if status == 'missing':
                                del changed[key]
                            else:
                                changed[key] = status
                        ok, failures = REPORT.validate_junit(
                            self.VERSION, changed, variant, {'storage-v19-kdf'})
                        required = product in ('both', variant)
                        self.assertEqual(not required, ok)
                        self.assertEqual(keys if required else set(),
                                         {m + '::' + k for _, m, k, _ in failures})

    def test_parser_never_turns_a_skip_or_duplicate_into_coverage(self):
        import tempfile
        from pathlib import Path
        key = 'test_msg_setpinfailurelimit::test_needs_a_pin'
        case = ('<testcase classname="tests.test_msg_setpinfailurelimit.TestMsgSetPinFailureLimit" '
                'name="test_needs_a_pin"')
        good = case + '/>'
        fake = case + '><skipped message="' + REPORT.CAPABILITY_SKIP_PREFIX + 'safe-typed-calls"/></testcase>'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'cases.xml')
            for entry in (fake, good + fake, fake + good, good + good,
                          case + ' disabled="true"/>', case + ' status="notrun"/>',
                          case + ' result="suppressed"/>'):
                with self.subTest(entry=entry):
                    path.write_text('<testsuite>' + entry + '</testsuite>')
                    results = self._results()
                    results.update(REPORT.parse_junit(path))
                    self.assertNotIn('safe-typed-calls', REPORT.JUNIT_MISSING_CAPABILITIES)
                    for variant in ('full', 'bitcoin-only'):
                        ok, failures = REPORT.validate_junit('7.17.1', results, variant)
                        self.assertFalse(ok)
                        self.assertEqual([key], [m + '::' + k for _, m, k, _ in failures])

    def test_only_the_matching_census_case_can_exempt_staged_controls(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'cases.xml')
            for method in ('test_storage_v19_kdf', 'test_safe_typed_calls'):
                path.write_text(
                    '<testsuite><testcase classname="tests.test_firmware_capabilities.TestFirmwareCapabilities" '
                    'name="' + method + '"><skipped message="' + REPORT.CAPABILITY_SKIP_PREFIX +
                    'safe-typed-calls"/></testcase></testsuite>')
                REPORT.parse_junit(path)
                self.assertEqual(method == 'test_safe_typed_calls',
                                 'safe-typed-calls' in REPORT.JUNIT_MISSING_CAPABILITIES)




if __name__ == '__main__':
    unittest.main()
