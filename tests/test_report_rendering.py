"""Regression checks for clipped report text and ambiguous product covers."""
import importlib.util
import pathlib
import re
import tempfile
import unittest
import zlib
from unittest import mock

SCRIPT = pathlib.Path(__file__).parents[1] / 'scripts/generate-test-report.py'
SPEC = importlib.util.spec_from_file_location('report_rendering', SCRIPT)
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


class TestReportRendering(unittest.TestCase):
    def test_wide_unbroken_heading_wraps_without_losing_its_tail(self):
        pdf = REPORT.PDF()
        builder = REPORT.PB(pdf)
        heading = 'W' * 128 + 'TAIL'
        builder.text(20, heading)
        lines = [item[2] for item in builder.lines]
        self.assertGreater(len(lines), 1)
        self.assertEqual(heading, ''.join(lines))
        # Helvetica W is 944/1000 em: only 28 fit in 532pt at 20pt.
        self.assertTrue(all(len(line) <= 28 for line in lines))
        builder.finish()
        self.assertIn('TAIL', pdf.pages[-1][0])

    def test_wrapped_test_labels_preserve_their_outcome_and_identity(self):
        label = 'Z99 ' + 'W' * 180 + 'TAIL'
        for status, color in [('pass', REPORT.GREEN), ('fail', REPORT.RED),
                              ('skip', REPORT.GRAY), ('', REPORT.GRAY)]:
            with self.subTest(status=status):
                builder = REPORT.PB(REPORT.PDF())
                builder.check(9, label, status)
                text = [item for item in builder.lines if item[3] != 'ding']
                self.assertGreater(len(text), 1)
                rendered = re.sub(r'\s+', '', ''.join(item[2] for item in text))
                self.assertEqual(label.replace(' ', ''),
                                 rendered[2:] if rendered.startswith('--') else rendered)
                self.assertTrue(all(item[4] == color for item in text))
                symbols = [item for item in builder.lines if item[3] == 'ding']
                self.assertEqual(int(status in ('pass', 'fail')), len(symbols))

    def test_rendered_cover_identifies_each_product(self):
        section = ('B', 'Bitcoin', '0.0.0', 'Bitcoin protocol control.', [],
                   [('B1', 'test_control', 'test_sign', 'Signature control',
                     'Requires the expected signature.', [])])
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(REPORT, 'SECTIONS', [section]), \
                mock.patch.dict(REPORT.JUNIT_CENSUS, ran=0, native=0,
                                skipped=0):
            for variant, expected in [('full', 'Product: Full firmware'),
                                      ('bitcoin-only', 'Product: Bitcoin-only')]:
                target = pathlib.Path(directory) / (variant + '.pdf')
                REPORT.render(str(target), '7.15.0',
                              {'test_control::test_sign': 'pass'},
                              variant=variant)
                streams = re.findall(rb'stream\n(.*?)\nendstream',
                                     target.read_bytes(), re.S)
                content = b'\n'.join(zlib.decompress(s) for s in streams)
                self.assertIn(expected.encode('ascii'), content)

    def test_frame_order_uses_numeric_button_indices_and_rejects_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            folder = pathlib.Path(d) / 'msg_x' / 'test_demo'
            folder.mkdir(parents=True)
            for name in ['btn10.png', 'btn2.png', 'btn1.png', 'unrelated.png', 'btn3.log']:
                (folder / name).touch()
            self.assertEqual([f.name for f in REPORT._frames(d, 'test_msg_x', 'test_demo')],
                             ['btn1.png', 'btn2.png', 'btn10.png'])
            (folder / 'btn01.png').touch()
            with self.assertRaises(ValueError):
                REPORT._frames(d, 'test_msg_x', 'test_demo')

    def test_long_review_repeats_context_and_keeps_every_frame(self):
        row = ('T1', 'test_msg_x', 'test_demo', 'Sign transaction', 'Check fee', [])
        paths = [pathlib.Path('btn%d.png' % i) for i in range(25)]
        book = REPORT._Book('7.17.0', 'Full')
        book.page(5, 'Transfers')
        with mock.patch.object(book.pdf, 'register_image', side_effect=lambda p: p):
            book.case(row, 'pass', paths, row[4], False, 'Full')
            book.finish()
        self.assertGreater(len(book.pdf.pages), 1)
        self.assertEqual([ref for page in book.pdf.pages for ref in page[3]], list(map(str, paths)))
        for stream, *_ in book.pdf.pages:
            self.assertIn('Check fee', stream)

    def test_separate_credit_requires_one_matching_pass(self):
        mod = 'test_msg_solana_schema_v4'
        skipped = [(mod, name, 'skip', '') for name in 'abcd']
        rerun = [(mod, name, 'pass', '') for name in 'abb']
        rerun.extend([(mod, 'c', 'error', ''), ('other', 'd', 'pass', '')])
        self.assertEqual(REPORT._review_gaps(skipped, rerun), [('Solana', 4, 1, 3)])
        self.assertEqual(REPORT._counts(skipped), (4, 0, 4, 0))


"""Standalone tests for write_explorer, using only the standard library."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.sax.saxutils import escape

write_explorer = REPORT.write_explorer


class ExplorerTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.full = self.root / 'junit-merged.xml'
        self.btc = self.root / 'junit-merged-bitcoin-only.xml'

    @staticmethod
    def junit(path, cases):
        path.write_text('<testsuites><testsuite name="pytest">' + cases +
                        '</testsuite></testsuites>', encoding='utf-8')

    def render(self, *args, **kwargs):
        out = self.root / 'evidence.html'
        write_explorer(out, self.full, *args, **kwargs)
        self.html = out.read_text(encoding='utf-8')
        data = self.html.split('id="records">', 1)[1].split('</script>', 1)[0]
        return json.loads(data)

    def test_runs_keep_all_records_and_original_outcomes(self):
        case = '<testcase classname="tests.test_path.Test" name="same" time="1.1">{}</testcase>'
        self.junit(self.full, case.format('<skipped message="no key"/>') * 2)
        self.junit(self.btc, case.format('<failure message="failed"/>') + case.format('<error>trace</error>'))
        recheck, safe = self.root / 'isolated.xml', self.root / 'safe.xml'
        self.junit(recheck, case.format(''))
        self.junit(safe, case.format('<skipped/>'))
        rows = self.render(recheck, safe)
        self.assertEqual([r[:4] for r in rows], [
            ['Merged', 'Full', 'Skipped', 'test_path'],
            ['Merged', 'Full', 'Skipped', 'test_path'],
            ['Merged', 'Bitcoin-only', 'Failed', 'test_path'],
            ['Merged', 'Bitcoin-only', 'Error', 'test_path'],
            ['Isolated reviews', 'Full', 'Passed', 'test_path'],
            ['Safe recheck', 'Full', 'Skipped', 'test_path']])
        self.assertEqual([r[6] for r in rows], ['no key', 'no key', 'failed', 'trace', '', ''])
        self.assertIn('<td>2</td><td>0</td><td>2</td>', self.html)

    def test_source_text_cannot_close_the_data_element(self):
        value = '</script><script>example()</script> & " 🗂'
        self.junit(self.full, '<testcase name="a"><failure>' + escape(value) + '</failure></testcase>')
        rows = self.render(build_label=value)
        self.assertEqual(rows[0][6], value)
        self.assertNotIn(value, self.html)
        self.assertIn('&lt;/script&gt;', self.html)
        self.assertEqual(self.html.count('</script>'), 2)
        self.assertNotIn('innerHTML', self.html)
        self.assertIn("default-src 'none'", self.html)

    def test_nested_suites_and_missing_sources(self):
        self.junit(self.full, '<testsuite xmlns="urn:junit" name="Native">'
                   '<testcase name="off" status="notrun"/></testsuite><testcase name="ok"/>')
        rows = self.render(isolated_junit=self.root / 'missing.xml')
        self.assertEqual([r[2:4] for r in rows], [['Skipped', 'Native'], ['Passed', 'pytest']])
        self.assertIn('No XML supplied', self.html)
        self.assertNotIn('missing.xml', self.html)
        self.assertIn('aria-live="polite"', self.html)

    def test_bitcoin_job_using_default_filename(self):
        self.junit(self.full, '<testcase name="job"/>')
        self.junit(self.btc, '<testcase name="other"/>')
        rows = self.render(variant='bitcoin-only')
        self.assertEqual([(r[1], r[5]) for r in rows], [('Bitcoin-only', 'job')])

    def test_only_a_gtest_disabled_prefix_marks_a_case_disabled(self):
        # The same cases as the firmware report wrapper's case_status().
        cases = [('tests.test_x.TestX', 'test_ok[DISABLED_FOO]', 'Passed'),
                 ('tests.test_DISABLED_x', 'test_ok', 'Passed'),
                 ('Suite', 'DISABLED_Case', 'Skipped'),
                 ('DISABLED_Suite', 'Case', 'Skipped'),
                 ('Values/DISABLED_Suite', 'Case/0', 'Skipped')]
        self.junit(self.full, ''.join('<testcase classname="%s" name="%s"/>' % c[:2] for c in cases))
        self.assertEqual([r[2] for r in self.render()], [c[2] for c in cases])
        for classname, name, outcome in cases:
            case = REPORT.ET.Element('testcase', classname=classname, name=name)
            self.assertEqual(REPORT._junit_status(case),
                             {'Passed': 'pass', 'Skipped': 'skip'}[outcome], (classname, name))

    def test_missing_primary_source(self):
        with self.assertRaises(FileNotFoundError):
            self.render()


if __name__ == '__main__':
    unittest.main()
