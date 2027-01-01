#!/usr/bin/env python3
"""
generate-test-report.py - KeepKey Firmware Test Report (PDF)

Auto-detects firmware version, runs or reads test results, generates
a human-readable report with context for every test. stdlib only.

Usage:
  python3 scripts/generate-test-report.py --output=test-report.pdf
  python3 scripts/generate-test-report.py --fw-version=7.10.0 --junit=junit.xml --output=test-report.pdf
"""
import struct, zlib, os, sys, argparse
import collections
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path

# Make keepkeylib importable regardless of invocation cwd (pytest inserts it
# automatically; this script is often run standalone as
# `python3 ../scripts/generate-test-report.py` from tests/, or directly from
# the repo root during local iteration).
for _cand in (os.getcwd(), os.path.join(os.getcwd(), '..'),
             os.path.dirname(os.path.dirname(os.path.abspath(__file__)))):
    if os.path.isdir(os.path.join(_cand, 'keepkeylib')) and _cand not in sys.path:
        sys.path.insert(0, _cand)
del _cand

try:
    from keepkeylib.clearsign_catalog import CLEARSIGN_FLOWS
except ImportError:
    CLEARSIGN_FLOWS = None  # report still renders; V section just won't expand from the catalog

# ---------------------------------------------------------------
# PDF writer + page builder (stdlib only)
# ---------------------------------------------------------------
def _read_png_pixels(path):
    """Read a 256x64 grayscale PNG and return raw pixel bytes (256*64 bytes, 0 or 255)."""
    with open(path, 'rb') as f:
        data = f.read()
    # Minimal PNG parser -- skip signature, find IDAT, decompress
    if data[:8] != b'\x89PNG\r\n\x1a\n':
        raise ValueError('Invalid PNG signature: %s' % path)
    pos = 8
    idat_chunks = []
    width = height = 0
    while pos < len(data):
        length = struct.unpack('>I', data[pos:pos+4])[0]
        chunk_type = data[pos+4:pos+8]
        chunk_data = data[pos+8:pos+8+length]
        if chunk_type == b'IHDR':
            width = struct.unpack('>I', chunk_data[0:4])[0]
            height = struct.unpack('>I', chunk_data[4:8])[0]
            if (width, height) != (256, 64) or chunk_data[8:] != bytes([8, 0, 0, 0, 0]):
                raise ValueError('Expected a 256x64 grayscale OLED capture: %s' % path)
        elif chunk_type == b'IDAT':
            idat_chunks.append(chunk_data)
        pos += 12 + length
    raw = zlib.decompress(b''.join(idat_chunks))
    # Remove filter bytes (1 byte per row)
    pixels = bytearray()
    stride = width + 1  # filter byte + pixel data
    if not width or len(raw) != stride * height or any(raw[::stride]):
        raise ValueError('Invalid or filtered OLED rows: %s' % path)
    for y in range(height):
        row_start = y * stride + 1  # skip filter byte
        pixels.extend(raw[row_start:row_start + width])
    return bytes(pixels), width, height

class PDF:
    def __init__(self):
        self.pages = []  # (ops_str, w, h, [(img_name, img_obj_placeholder)])
        self.images = {}  # name -> (pixels, width, height)
        self._img_counter = 0
        self.bookmarks = []

    def register_image(self, path):
        """Register a PNG image, returns image name for use in pages."""
        if path in self.images:
            return self.images[path][0]
        name = f'Im{self._img_counter}'
        self._img_counter += 1
        pixels, w, h = _read_png_pixels(path)
        self.images[path] = (name, pixels, w, h)
        return name

    def add_page(self, lines, w=612, h=792):
        ops = []
        img_refs = []  # image names used on this page
        for item in lines:
            if item[0] == 'BOX':
                _, x, y, width, height, color = item
                ops.append('q %s %s %s rg %s %s %s %s re f Q' %
                           (*color, x, y, width, height))
                continue
            if item[0] == 'IMG':
                # ('IMG', x, y, display_w, display_h, img_name)
                _, x, y, dw, dh, img_name = item
                ops.append(f'q {dw} 0 0 {dh} {x} {y} cm /{img_name} Do Q')
                img_refs.append(img_name)
                continue
            y, sz, txt = item[0], item[1], item[2]
            x = item[5] if len(item) > 5 else 40
            style = item[3] if len(item) > 3 else False
            color = item[4] if len(item) > 4 else None
            txt = _ascii(txt).replace('\\','\\\\').replace('(','\\(').replace(')','\\)')
            if color:
                ops.append(f'{color[0]} {color[1]} {color[2]} rg')
            if style == 'ding':
                ops.append(f'BT /F3 {sz} Tf {x} {y} Td ({txt}) Tj ET')
            else:
                f = '/F4' if style == 'display' else '/F2' if style else '/F1'
                ops.append(f'BT {f} {sz} Tf {x} {y} Td ({txt}) Tj ET')
            if color:
                ops.append('0 0 0 rg')
        self.pages.append(('\n'.join(ops), w, h, img_refs))

    def write(self, path):
        objs = [
            b'1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
            b'',  # pages placeholder
            b'3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
            b'4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n',
            b'5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /ZapfDingbats >>\nendobj\n',
        ]
        objs.append(b'6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>\nendobj\n')
        nxt = 7

        # Add image XObjects
        img_obj_ids = {}  # img_name -> obj_id
        for img_path, (name, pixels, iw, ih) in self.images.items():
            compressed = zlib.compress(pixels)
            obj = f'{nxt} 0 obj\n<< /Type /XObject /Subtype /Image /Width {iw} /Height {ih} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {len(compressed)} >>\nstream\n'.encode() + compressed + b'\nendstream\nendobj\n'
            objs.append(obj)
            img_obj_ids[name] = nxt
            nxt += 1

        pids = []
        for page_no, (stream, w, h, img_refs) in enumerate(self.pages, 1):
            stream += f'\nBT /F2 8 Tf 517 25 Td ({page_no}   /   {len(self.pages)}) Tj ET'

            c = zlib.compress(stream.encode('latin-1', 'replace'))
            objs.append(f'{nxt} 0 obj\n<< /Length {len(c)} /Filter /FlateDecode >>\nstream\n'.encode() + c + b'\nendstream\nendobj\n')
            stream_id = nxt; nxt += 1

            # Build XObject dict for this page
            xobj_dict = ''
            if img_refs:
                xobj_entries = ' '.join(f'/{nm} {img_obj_ids[nm]} 0 R' for nm in img_refs if nm in img_obj_ids)
                if xobj_entries:
                    xobj_dict = f' /XObject << {xobj_entries} >>'

            objs.append(f'{nxt} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w} {h}] /Contents {stream_id} 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >>{xobj_dict} >> >>\nendobj\n'.encode())
            pids.append(nxt); nxt += 1

        objs[1] = f'2 0 obj\n<< /Type /Pages /Kids [{" ".join(f"{p} 0 R" for p in pids)}] /Count {len(pids)} >>\nendobj\n'.encode()
        if self.bookmarks:
            # A flat outline keeps sections accessible in viewers without a TOC search.
            objs[0] = (f'1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Outlines {nxt} 0 R '
                       '/PageMode /UseOutlines >>\nendobj\n').encode()
            last = nxt + len(self.bookmarks)
            objs.append((f'{nxt} 0 obj\n<< /Type /Outlines /First {nxt+1} 0 R '
                         f'/Last {last} 0 R /Count {len(self.bookmarks)} >>\nendobj\n').encode())
            for idx, (title, page) in enumerate(self.bookmarks, nxt + 1):
                before = f'/Prev {idx-1} 0 R ' if idx > nxt + 1 else ''
                after = f'/Next {idx+1} 0 R ' if idx < last else ''
                name = 'FEFF' + title.encode('utf-16-be').hex()
                objs.append((f'{idx} 0 obj\n<< /Title <{name}> /Parent {nxt} 0 R '
                             f'{before}{after}/Dest [{pids[page]} 0 R /Fit] >>\nendobj\n').encode())
        with open(path, 'wb') as f:
            f.write(b'%PDF-1.4\n')
            offs = []
            for o in objs: offs.append(f.tell()); f.write(o)
            xr = f.tell()
            f.write(b'xref\n')
            f.write(f'0 {len(objs)+1}\n'.encode())
            f.write(b'0000000000 65535 f \n')
            for o in offs: f.write(f'{o:010d} 00000 n \n'.encode())
            f.write(f'trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xr}\n%%EOF\n'.encode())

GREEN = (0.13, 0.55, 0.13)
RED = (0.8, 0.1, 0.1)
GRAY = (0.5, 0.5, 0.5)
# ZapfDingbats: \x34 = checkmark, \x38 = cross, \x6c = circle
CHECK = '\x34'
CROSS = '\x38'

# Map non-Latin-1 Unicode punctuation to ASCII so it survives the PDF content
# stream (encoded latin-1); em-dashes etc. were rendering as '?'.
_ASCII_MAP = {
    '—': '-', '–': '-', '→': '->', '←': '<-',
    '’': "'", '‘': "'", '“': '"', '”': '"',
    '…': '...', '•': '*', '₿': 'BTC', '≤': '<=',
    '≥': '>=', '±': '+/-',
}
def _ascii(s):
    for k, v in _ASCII_MAP.items():
        if k in s:
            s = s.replace(k, v)
    return s

# Widths of printable ASCII in the two PDF core fonts, in 1/1000 em.
# Keep layout independent of optional font/PDF packages: these are also the
# fonts declared by PDF.write(). Unknown glyphs get a conservative full em.
_HELVETICA_WIDTHS = (
    278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,
    556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,
    1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,
    667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,
    333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,
    556,556,333,500,278,556,500,722,500,500,500,334,260,334,584,
)
_HELVETICA_BOLD_WIDTHS = (
    278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,
    556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,
    975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,
    667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,
    333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,
    611,611,389,556,333,611,556,778,556,556,500,389,280,389,584,
)

def _text_width(text, size, bold=False):
    widths = _HELVETICA_BOLD_WIDTHS if bold else _HELVETICA_WIDTHS
    return sum(widths[ord(c) - 32] if 32 <= ord(c) <= 126 else 1000
               for c in _ascii(text)) * size / 1000

def _fit_text(text, size, bold=False, width=532):
    """Wrap to the PDF content width, including URLs and long test names."""
    output = []
    for line in _ascii(text).split('\n'):
        while _text_width(line, size, bold) > width:
            length, used = 0, 0
            for char in line:
                advance = _text_width(char, size, bold)
                if used + advance > width:
                    break
                used += advance
                length += 1
            if not length:
                raise ValueError('font size exceeds PDF content width')
            split = line.rfind(' ', 0, length + 1)
            if split <= 0:
                split = length
            output.append(line[:split].rstrip())
            line = line[split:].lstrip()
        output.append(line)
    return output

class PB:
    def __init__(self, pdf):
        self.pdf = pdf; self.lines = []; self.y = 755
    def _flush(self):
        if self.lines: self.pdf.add_page(self.lines); self.lines = []; self.y = 755
    def need(self, h):
        if self.y - h < 45: self._flush()
    def text(self, sz, txt, bold=False, color=None):
        for line in _fit_text(txt, sz, bold):
            self.need(sz + 2)
            self.lines.append((self.y, sz, line, bold, color) if color else
                              (self.y, sz, line, bold))
            self.y -= sz + 2
    def check(self, sz, txt_after, passed):
        """Render checkmark/cross + text on same conceptual line"""
        bold = passed in ('pass', 'fail', 'error')
        prefix = '  ' if bold else '--  ' if passed == 'skip' else '    '
        lines = _fit_text(prefix + txt_after, sz, bold)
        self.need(sz + 2)
        if passed == 'pass':
            self.lines.append((self.y, sz, CHECK, 'ding', GREEN))
            self.lines.append((self.y, sz, lines[0], True, GREEN))
        elif passed in ('fail', 'error'):
            self.lines.append((self.y, sz, CROSS, 'ding', RED))
            self.lines.append((self.y, sz, lines[0], True, RED))
        elif passed == 'skip':
            self.lines.append((self.y, sz, lines[0], False, GRAY))
        else:
            self.lines.append((self.y, sz, lines[0], False, GRAY))
        self.y -= sz + 2
        color = GREEN if passed == 'pass' else RED if bold else GRAY
        for line in lines[1:]:
            self.text(sz, line, bold=bold, color=color)
    def image(self, png_path, display_w=400, display_h=100):
        """Embed a 256x64 OLED screenshot, scaled to display_w x display_h"""
        self.need(display_h + 4)
        img_name = self.pdf.register_image(png_path)
        # PDF images are placed from bottom-left; y is the bottom of the image
        self.lines.append(('IMG', 40, self.y - display_h, display_w, display_h, img_name))
        self.y -= display_h + 4
    def gap(self, h=4):
        self.y -= h
    def finish(self):
        self._flush()

def parse_report_junit(path):
    """parse_junit, plus section L from the bitcoin-only JUnit CI writes
    beside it: those tests only run on the bitcoin-only image and skip on
    the full one, so the full JUnit alone shows them as withheld."""
    results = parse_junit(path)
    btc = os.path.join(os.path.dirname(path), 'junit-merged-bitcoin-only.xml')
    if os.path.abspath(btc) != os.path.abspath(path) and os.path.isfile(btc):
        # The census and missing capabilities describe the full run only.
        census, missing = dict(JUNIT_CENSUS), set(JUNIT_MISSING_CAPABILITIES)
        btc_results = parse_junit(btc)
        JUNIT_CENSUS.clear(); JUNIT_CENSUS.update(census)
        JUNIT_MISSING_CAPABILITIES.clear(); JUNIT_MISSING_CAPABILITIES.update(missing)
        for key, status in btc_results.items():
            if key.startswith('test_msg_bitcoin_only_variant::'):
                results[key] = status
    return results

def _lookup(results, mod, meth):
    """Look up a test result by module::method. Every SECTIONS module is a
    test_msg_* module, so parse_junit always emits a 'mod::meth' key -- there is
    no bare-method fallback (it let a cross-module method-name collision render a
    never-run test as PASS, defeating the --validate-junit release gate)."""
    return results.get(f'{mod}::{meth}', '')

def ver_t(s):
    # Defensive: tolerate pre-release tags (7.15.0-rc3), 'v' prefixes and short
    # versions ('7.15' -> (7,15,0)) so report/filter/validate never crash.
    s = str(s).split('-')[0].replace('v', '')
    parts = (s.split('.') + ['0', '0', '0'])[:3]
    return tuple(int(''.join(ch for ch in p if ch.isdigit()) or '0') for p in parts)
def ver_ge(a, b): return ver_t(a) >= ver_t(b)

# Tests whose newer fail-closed behavior deliberately returns before drawing a
# confirmation screen. Keep their historical catalog text, but do not schedule
# or audit an OLED capture once the refusal behavior is active.
# (floor, ceiling): no capture from floor up to, not including, ceiling.
_NO_SCREEN_FROM = {
    # 7.14.x refuses an unlimited approve before drawing; from 7.15 it signs
    # after an UNLIMITED APPROVAL warning, which is the evidence to capture.
    ('test_msg_signtx_ethereum_erc20', 'test_approve_all'): ('7.14.2', '7.15.0'),
}


# From this release the dice ceremony is private over DebugLink.
DICE_PRIVATE_FROM = '7.15.0'


def _ctx_for(fw_version, ctx):
    """A case description; a {'private': ..., 'public': ...} pair is picked by
    whether this firmware keeps the dice ceremony private."""
    if isinstance(ctx, dict):
        return ctx['private' if ver_ge(fw_version, DICE_PRIVATE_FROM) else 'public']
    return ctx


def _screens_for(fw_version, mod, meth, screens):
    # Private dice displays cannot be captured through the interface whose
    # non-disclosure is being tested. Native known-draw fixtures cover device
    # page content; full integration still requires both wire tests to execute.
    if (ver_ge(fw_version, DICE_PRIVATE_FROM) and
            mod == 'test_msg_resetdevice' and meth in (
                'test_reset_device_dice_mixed_is_verifiable',
                'test_reset_device_dice_only_is_verifiable')):
        return []
    window = _NO_SCREEN_FROM.get((mod, meth))
    if window and ver_ge(fw_version, window[0]) and not ver_ge(fw_version, window[1]):
        return []
    return screens


def detect_fw():
    try:
        from keepkeylib.transport_udp import UDPTransport
        from keepkeylib.client import KeepKeyDebuglinkClient
        from keepkeylib import messages_pb2 as proto
        t = UDPTransport(os.environ.get('KK_TRANSPORT_MAIN','127.0.0.1:11044'))
        c = KeepKeyDebuglinkClient(t)
        r = c.call_raw(proto.Initialize())
        v = f'{r.major_version}.{r.minor_version}.{r.patch_version}'; c.close(); return v
    except: return None

# Census of everything the merged JUnit actually contained, so the report can
# state how much of the run it covers.  Without this the PDF silently implies
# that its catalog IS the test suite -- an RC audit read "no dice in the report"
# as "dice is untested" when the dice reset test had in fact run green.
JUNIT_CENSUS = {'ran': 0, 'skipped': 0, 'native': 0}


def parse_junit(path):
    """Parse junit XML for pass/fail. Returns dict keyed by 'module::method' (precise)
    and 'method' (fallback). Module is extracted from classname: tests.test_msg_foo.TestBar → test_msg_foo.

    Native gtest suites carry a bare classname ("Dice", "Storage") with no dotted
    python module, so they get keyed as 'Suite::Test'. They used to produce no
    'mod::meth' key at all, which made every native unit test structurally
    impossible to put in SECTIONS -- the firmware-unit XMLs were merged in and
    then silently unusable."""
    JUNIT_CENSUS.update(ran=0, skipped=0, native=0)
    JUNIT_MISSING_CAPABILITIES.clear()
    if not path or not os.path.exists(path): return {}
    import xml.etree.ElementTree as ET
    results = {}
    for tc in ET.parse(path).iter('testcase'):
        name = tc.get('name', '')
        cls = tc.get('classname', '')
        status = _junit_status(tc)
        JUNIT_CENSUS['ran'] += 1
        # 'ran' counts every collected testcase, skips included. A version-gated
        # feature test that SKIPs on an older emulator is NOT evidence the feature
        # works, so the two must never be reported as one number.
        if status == 'skip':
            JUNIT_CENSUS['skipped'] += 1
        # Extract module from classname: tests.test_msg_foo.TestBar → test_msg_foo
        mod = ''
        if cls:
            parts = cls.split('.')
            for p in parts:
                # Any test module, not just the test_msg_/test_sign_/test_verify_
                # families. test_storage_version_gate matched none of those, so
                # it produced no 'mod::meth' key and all eight of its results
                # were invisible -- the section rendered "Pending (no firmware
                # support yet)" while the tests were passing.
                if p.startswith('test_'):
                    mod = p
                    break
            if not mod and '.' not in cls:
                mod = cls               # native gtest suite
                JUNIT_CENSUS['native'] += 1
            results[f'{cls}.{name}'] = status
        # Key by module::method (disambiguates collisions like test_sign_btc_eth_swap)
        if mod:
            key = f'{mod}::{name}'
            if mod in _DEVICE_PRODUCTS and key in results:
                status = 'error'
            results[key] = status
        # Bare method fallback -- only set if no collision
        if name not in results or status == 'pass':
            results[name] = status
    return results

# ---------------------------------------------------------------
# Test catalog with full context per test
# ---------------------------------------------------------------
# (id, module, method, title, context, [screenshots])
# context = why this test exists, what it proves, what user sees

def _v_catalog_tests(start_id=17):
    """Generate one V-section test entry per CLEARSIGN_FLOWS flow (skipping
    'aave-v3-supply', the flagship V9 walkthrough). THE catalog is the
    single source of truth — growing it (keepkeylib/clearsign_catalog.py)
    needs no changes here, unlike a hand-typed per-flow entry that would
    silently go stale (as happened when the old hand-written V17-V23 test
    names drifted from the dynamically-generated ones).

    Signing entries get screenshot hints, the unlimited approval included:
    from 7.15 it signs after a warning screen.
    """
    if not CLEARSIGN_FLOWS:
        return []
    out = []
    i = start_id
    for f in CLEARSIGN_FLOWS:
        if f['key'] == 'aave-v3-supply':
            continue
        method = 'test_clearsign_' + f['key'].replace('-', '_').replace('.', '_')
        if f['key'] == 'erc20-approve-unlimited':
            out.append((
                'V%d' % i, 'test_msg_ethereum_clear_signing', method,
                'Unlimited ERC-20 approval signs after a warning',
                'From 7.15 an unlimited approval is signed after an UNLIMITED '
                'APPROVAL warning naming the spender and token; the signature is '
                'checked against the device address. 7.14.x refused it before '
                'any ButtonRequest.',
                ['Unlimited approval warning'],
            ))
            i += 1
            continue

        def _arg_shown(a):
            # Render what the OLED will actually show for this arg:
            # STRING -> the attested label; ADDRESS -> abbreviated 0x…;
            # TOKEN_AMOUNT -> decimal-scaled amount + symbol (or UNLIMITED).
            v = a['value']
            if a['format'] == 4:      # ARG_FORMAT_STRING
                return v.decode('ascii', 'replace')
            if a['format'] == 1:      # ARG_FORMAT_ADDRESS
                return '0x%s..%s' % (v.hex()[:4], v.hex()[-4:])
            if a['format'] == 5:      # ARG_FORMAT_TOKEN_AMOUNT
                dec, symlen = v[0], v[1]
                sym = v[2:2+symlen].decode('ascii', 'replace')
                amt = v[2+symlen:]
                if len(amt) == 32 and amt == b'\xff' * 32:
                    return 'UNLIMITED ' + sym
                n = int.from_bytes(amt, 'big')
                if dec:
                    scaled = ('%f' % (n / 10 ** dec)).rstrip('0').rstrip('.')
                else:
                    scaled = str(n)
                return '%s %s' % (scaled, sym)
            return a['name']

        shows = '; '.join('%s: %s' % (a['name'], _arg_shown(a))
                          for a in f['args'][:3])
        # Prefer any TOKEN_AMOUNT/ADDRESS/STRING label as the screenshot hint
        # so it reads like what the OLED will actually show.
        hint_names = [a['name'] for a in f['args'][:2]] or [f['method']]
        ctx = ('%s.%s (%s). %s AdvancedMode ON; runtime annotations are '
              'additional to ordinary raw review. Real tx: to=0x%s..%s, '
              'chainId %d. Decode: %s.' % (
                  f['protocol'], f['method'], f['category'], f.get('why', ''),
                  f['to'].hex()[:4], f['to'].hex()[-4:], f['chain_id'], shows))
        out.append((
            'V%d' % i, 'test_msg_ethereum_clear_signing', method,
            '%s %s — annotated with ordinary review' % (f['protocol'], f['method']),
            ctx,
            hint_names,
        ))
        i += 1
    return out


_V_CATALOG_TESTS = _v_catalog_tests(start_id=17)

SECTIONS = [
    ('AU', 'Authenticator identity and consent', '7.15.0',
     'New credentials use bounded printable identities and 16-20 byte secrets. '
     'Both confirmations are required; duplicates never replace an existing secret.',
     ['Applies to full and Bitcoin-only builds. Legacy short secrets remain usable.'],
     [('AU1', 'test_msg_authenticator_boundaries',
       'test_block09_add_reviews_complete_identity_and_secret',
       'Complete identity and secret review',
       'Maximum-length identities and the entire secret appear on separate confirmations.',
       ['Identity', 'Secret']),
      ('AU2', 'test_msg_authenticator_boundaries',
       'test_block09_duplicate_and_cancellation_have_exact_failures',
       'Refusal, retry and duplicate handling',
       'Declining either screen stores nothing; immediate retry succeeds and duplicates fail before review.', []),
      ('AU3', 'test_msg_authenticator_boundaries',
       'test_block09_invalid_identity_and_secret_fail_before_buttons',
       'Malformed and aliased identities are refused',
       'Empty, overlong, non-ASCII and control-containing identities and invalid secrets fail before consent. OTP prefix aliases fail.', []),
      ('AU4', 'test_msg_authenticator_boundaries',
       'test_block09_delete_decline_preserves_account_then_retry_removes',
       'Deletion requires consent',
       'Declining deletion preserves the account; an immediate confirmed retry removes it.', [])]),
    ('J', 'Display Binding - What the Device Signs Is What It Shows', '7.14.2',
     'The 7.14.2 security release changed what reaches the OLED on the signing paths. Every '
     'defect it fixed was a case of the device hashing bytes it never rendered, or rendering '
     'text it could not vouch for. These tests exist to capture those screens: a passing wire '
     'assertion proves the device refused or signed, but only the screen proves the user was '
     'told the truth about what they approved.',
     [
         'Review decoded fields or compare the complete payload hash on the raw review path.',
         '',
         'The defects this section guards against, all shipped at some point:',
         '- bytes past an embedded NUL were signed and never drawn ("%s" stops at 0x00)',
         '- whitespace padding pushed a tail past the cut with no warning',
         '- 456 bytes past the initial chunk were hashed with a clear-sign screen showing',
         '  confident token amounts for calldata the device had not seen',
         '- an unresolved token rendered as the literal "Unknown token value" and signed',
         '- a truncated memo dropped its last character (Confirm limit 42 vs 420)',
         '',
         'A test here with an EMPTY screenshot list is deliberate: refusal paths draw nothing,',
         'and their evidence is the Failure on the wire plus the absence of a ButtonRequest.',
     ],
     [
         ('J1', 'test_msg_ethereum_erc20_0x_signtx', 'test__sign_transformERC20',
          '0x transformERC20 raw disclosure',
          'A 1480-byte transformERC20 payload exceeds one 1024-byte chunk. The device must NOT '
          'clear-sign it as a token swap, because the bytes past the initial chunk are hashed '
          'without being decoded. With AdvancedMode on it falls to the raw path, where the final '
          'screen commits to all 1480 bytes with a Keccak-256 the user can compare to the host.',
          ['Complete contract-data Keccak-256 commitment']),
         ('J2', 'test_msg_ethereum_erc20_0x_signtx', 'test_sign_0x_swap_ERC20_to_ETH',
          '0x sellToUniswap names both assets',
          'Clear-signing is only honest when BOTH token words resolve to known assets. This '
          'payload resolves (USDC -> ETH) and must name both sides with real amounts. The '
          'failure this guards is a screen naming a DEX while showing no amount.',
          ['Swap screen naming both assets and amounts']),
         ('J3', 'test_msg_ethereum_erc20_0x_signtx', 'test_sign_longdata_swap',
          'Long 0x calldata stays disclosed',
          'Calldata spanning multiple chunks must not silently lose its tail from the user-visible '
          'commitment while remaining inside the signature.',
          ['Complete contract-data Keccak-256 commitment']),
         ('J4', 'test_msg_ethereum_signing_guards',
          'test_streamed_calldata_tail_changes_user_commitment',
          'A streamed tail changes the approval screens',
          'Signs two equal-length payloads with identical initial 1024-byte chunks and a one-bit '
          'difference in the final EthereumTxAck byte. Their ordered OLED frame sequences must '
          'differ, proving the complete-calldata Keccak-256 -- not merely the visible prefix or '
          'declared length -- reaches the user before either signature is emitted.',
          ['Complete contract-data Keccak-256 commitment']),
         ('J8', 'test_msg_ethereum_signing_guards',
          'test_contract_handler_streamed_calldata_signs_full_data',
          'Streamed calldata is fully covered',
          'Calldata delivered across several chunks must be hashed in full, and the final OLED '
          'commitment must cover that same complete byte string. This is the positive control for '
          'the chunk-completeness gate.',
          ['Complete contract-data Keccak-256 commitment']),
         ('J9', 'test_msg_ethereum_signing_guards', 'test_eip1559_requires_chain_id',
          'Omitted chain_id is refused before any screen',
          'Without a chain_id the device cannot name the network, and a signature would be '
          'pre-EIP-155 - replayable on every EVM chain. The refusal happens before the first '
          'confirm(), so NO screen is drawn and no ButtonRequest is emitted. The empty '
          'screenshot list below is the assertion.',
          []),
         ('J10', 'test_verify_typed_data', 'test_structured_eip712_is_refused',
          'Refuse the legacy EIP-712 JSON request',
          'The test checks refusal of the older one-shot JSON request. Section TD covers the '
          'separate streaming protocol for structured data.',
          []),
         ('J12', 'test_msg_ping', 'test_ping_long_body_is_paged',
          'A long body is paged, not clipped',
          'A body that will not fit one screen is shown across several, with the page number '
          'in the title. Before 7.14.2 the device drew what fitted and stopped - no ellipsis, '
          'no warning - and a later warning screen claimed "Hold to view it anyway" while '
          're-drawing the same clipped text. These captures are the evidence that the '
          'remainder is now actually reachable. The press DURATIONS (click to page, hold to '
          'approve) are not assertable in an emulator with no physical button.',
          ['Numbered page screens covering the whole body']),
         ('J13', 'test_msg_ping', 'test_ping_short_body_is_not_paged',
          'A body that fits is not paged',
          'The control for J12. A fitting body must still take exactly one screen with an '
          'unnumbered title - otherwise a pager that numbered every confirmation, making '
          'ordinary approvals cost extra presses, would pass unnoticed.',
          ['Single unnumbered confirmation screen']),
     ]),
    ('X', 'Device Specifications', '0.0.0',
     'KeepKey uses a 256 by 64 pixel display and one button to review requests. The emulator '
     'captures display contents and protocol messages. Hardware timing, button handling, USB '
     'compatibility and signed firmware installation require separate device checks.',
     [
         'Wallet access',
         '- The device signs transactions with the wallet keys.',
         '- The PIN grid changes for each request. The host sends positions from that grid.',
         '- A BIP-39 passphrase selects a wallet derived from the same backup words.',
         '',
         'Review and privacy',
         '- Bitcoin change recognized by the device may skip a separate output prompt.',
         '- In Full 7.17, sharing a Monero private view key reveals incoming payments',
         '  across networks and subaddresses at that wallet path. The key cannot spend funds.',
         '- Full also supports export of a Zcash full viewing key. See section Z for the checks.',
         '',
         'Product compatibility in 7.17',
         '- Full includes multiple chains and shielded Zcash. Bitcoin-only supports Bitcoin',
         '  and Testnet. A wallet created on Bitcoin-only uses a separate storage format.',
         '- Full refuses that wallet and preserves the stored record. A wallet created on',
         '  Full keeps its normal format when opened by Bitcoin-only. See section U.',
     ], []),

    ('C', 'Core - Device Lifecycle', '7.0.0',
     'The lifecycle tests cover setup, backup, recovery and access settings. Each example describes '
     'the checks its test performs. Hardware qualification requires separate evidence.',
     [
         'Reset creates a new backup. Wipe removes the wallet and its settings.',
         'Recovery uses a character mapping shown on the device.',
         'Use a dry run to compare backup words with the current wallet.',
         'In 7.17, removing the PIN also disables the wipe code and failed PIN limit.',
     ],
     [
         ('C1', 'test_msg_wipedevice', 'test_wipe_device',
          'Wipe device',
          'The test confirms the wipe and checks that the device reports an uninitialized wallet.',
          ['Wipe confirmation screen']),
         ('C2', 'test_msg_resetdevice', 'test_reset_device',
          'Create a 12-word backup',
          'This reset requests 128 bits and a 12-word backup without a PIN or passphrase. Separate '
          'reset tests request 18 and 24 words.',
          ['Seed word display']),
         ('C3', 'test_msg_resetdevice', 'test_reset_device_pin',
          'Generate seed with PIN',
          'Same as C2 but also sets a PIN. PIN is entered twice for confirmation via the '
          'randomized 3x3 grid on OLED. Verifies PIN is stored and required for subsequent operations.',
          ['PIN entry grid']),
         ('C4', 'test_msg_resetdevice', 'test_failed_pin',
          'PIN mismatch rejects setup',
          'If the user enters different PINs during confirmation, the device rejects the setup. '
          'This prevents accidentally setting a PIN the user cannot reproduce.',
          ['PIN mismatch warning']),
         ('C5', 'test_msg_resetdevice', 'test_already_initialized',
          'Reject reset on initialized device',
          'An already-initialized device must refuse reset without a wipe first. Prevents '
          'accidental seed replacement which would strand funds on the old seed.',
          []),
         ('C6', 'test_msg_loaddevice', 'test_load_device_1',
          'Load a 12-word test backup',
          'The debug test checks the loaded words, empty PIN and disabled passphrase setting.',
          []),
         ('C7', 'test_msg_loaddevice', 'test_load_device_2',
          'Load a protected 12-word backup',
          'The debug test checks the 12 words, the four-digit PIN and the enabled passphrase '
          'setting.',
          []),
         ('C8', 'test_msg_loaddevice', 'test_load_device_3',
          'Load an extended private key',
          'The test imports a known test key, checks that passphrase protection is off and compares '
          'the Bitcoin address with the expected address.',
          []),
         ('C9', 'test_msg_loaddevice', 'test_load_device_utf',
          'Normalize Unicode wallet inputs',
          'The debug test loads equivalent Unicode forms of the words and passphrase and compares '
          'the resulting Bitcoin addresses.',
          []),
         ('C10', 'test_msg_recoverydevice_cipher', 'test_nopin_nopassphrase',
          'Cipher recovery (no PIN)',
          'The test enters the backup through the character mapping on the display and checks the '
          'recovered words and wallet settings.',
          ['Cipher grid on OLED']),
         ('C11', 'test_msg_recoverydevice_cipher', 'test_pin_passphrase',
          'Cipher recovery with PIN + passphrase',
          'Same recovery flow as C10 but also sets PIN and enables passphrase protection during '
          'the recovery process.',
          ['Cipher + PIN entry']),
         ('C12', 'test_msg_recoverydevice_cipher', 'test_character_fail',
          'Invalid character rejection',
          'The test sends a digit during character entry and checks that recovery returns a '
          'failure.',
          []),
         ('C13', 'test_msg_recoverydevice_cipher', 'test_backspace',
          'Backspace during cipher entry',
          'User can correct mistakes during word entry without restarting recovery.',
          []),
         ('C14', 'test_msg_recoverydevice_cipher', 'test_reset_and_recover',
          'Compare the words after recovery',
          'The test records the backup, wipes the emulator and recovers the wallet. It compares the '
          'recovered words with the original backup. Address continuity requires a separate '
          'comparison.',
          []),
         ('C15', 'test_msg_recoverydevice_cipher', 'test_wrong_number_of_words',
          'Refuse incomplete recovery',
          'For a 12-word recovery, the test finishes after each possible count from zero through '
          '12. Only the complete 12-word phrase succeeds.',
          []),
         ('C16', 'test_msg_recoverydevice_cipher_dryrun', 'test_correct_same',
          'Dry-run recovery matches',
          'The user enters backup words without wiping the wallet. The test checks that a matching '
          'backup succeeds.',
          []),
         ('C17', 'test_msg_recoverydevice_cipher_dryrun', 'test_correct_notsame',
          'Dry-run detects wrong backup',
          'The test enters valid backup words for a different wallet and checks that the device '
          'reports a mismatch.',
          []),
         ('C18', 'test_msg_recoverydevice_cipher_dryrun', 'test_incorrect',
          'Dry-run rejects bad entry',
          'Invalid words or checksum failure during dry-run are reported to the user.',
          []),
         ('C19', 'test_msg_changepin', 'test_set_pin',
          'Set new PIN',
          'The test sets a PIN on an unprotected wallet. The user enters positions from the '
          'randomized grid shown on the device.',
          ['PIN entry grid']),
         ('C20', 'test_msg_changepin', 'test_change_pin',
          'Change existing PIN',
          'Requires entering the current PIN first (proving knowledge), then setting a new one.',
          []),
         ('C21', 'test_msg_changepin', 'test_remove_pin',
          'Remove PIN protection',
          'The test confirms the removal request, enters the current PIN and checks that PIN '
          'protection is off. In 7.17, removal also clears the duress PIN (wipe code) and failed '
          'PIN limit. The same warning should appear for every combination of settings. This test '
          'checks the request order and PIN state only.',
          []),
         ('C22', 'test_msg_applysettings', 'test_apply_settings',
          'Change the device label',
          'The test confirms the request, enters the PIN and checks that the returned device '
          'features contain the new label.',
          ['Label change confirm']),
         ('C23', 'test_msg_applysettings', 'test_apply_settings_passphrase',
          'Toggle passphrase protection',
          'The test changes the passphrase setting. Different BIP-39 passphrases select different '
          'wallets derived from the same backup.',
          ['Passphrase enable']),
         ('C24', 'test_msg_clearsession', 'test_clearsession',
          'Clear session state',
          'Clears cached PIN, passphrase, and session data. Next operation requires re-authentication.',
          []),
         ('C25', 'test_msg_ping', 'test_ping',
          'Ping with button confirmation',
          'Basic connectivity test. Verifies the device processes messages and button confirmation works.',
          []),
         ('C26', 'test_msg_ping', 'test_ping_format_specifier_sanitize',
          'Sanitize format specifiers',
          'Security test: printf-style format specifiers in ping message must not cause crashes '
          'or information leaks. Verifies input sanitization.',
          []),
         ('C27', 'test_msg_getentropy', 'test_entropy',
          'Entropy requests and approval limits',
          'The test checks confirmation while the wallet is locked. After a wipe it samples 64 '
          'blocks of 1,024 bytes, checks for repeated blocks and large imbalances, and checks when '
          'approval is required again. An emulator run cannot qualify the physical random source.',
          []),
         ('C28', 'test_msg_cipherkeyvalue', 'test_encrypt',
          'Symmetric key encryption',
          'Derives a symmetric key from the HD tree and encrypts data. Used for password manager '
          'integrations and encrypted communication.',
          []),
         ('C29', 'test_msg_cipherkeyvalue', 'test_decrypt',
          'Symmetric key decryption',
          'Reverse of C28. Verifies encrypt/decrypt round-trips correctly.',
          []),
         ('C30', 'test_msg_signidentity', 'test_sign',
          'Sign identity challenge (SSH/GPG)',
          'Signs an identity challenge for SSH login or GPG key derivation. Derives a key from '
          'the identity URI and signs the challenge.',
          []),
         ('C31', 'test_msg_recoverydevice_cipher', 'test_invalid_bip39_word_rejected',
          'BIP-39 invalid word rejected during cipher recovery',
          'Enter a non-BIP-39 word ("zz") during cipher recovery with enforce_wordlist=True. '
          'Firmware must reject immediately with Failure instead of silently accepting.',
          ['Wordlist rejection warning']),
         ('C32', 'test_msg_setpinfailurelimit', 'test_needs_a_pin',
          'PIN attempt limit needs a PIN',
          'Without a PIN there is nothing to count, so the device refuses the policy.',
          []),
         ('C33', 'test_msg_setpinfailurelimit', 'test_rejects_limit_above_max',
          'PIN attempt limit range',
          'A limit above 16 is refused before any screen; 16 and 0 (off) are accepted after the '
          'owner confirms and enters the current PIN.',
          []),
         ('C34', 'test_msg_setpinfailurelimit', 'test_limit_reached_wipes_and_last_try_needs_the_button',
          'Wrong PINs up to the limit erase the wallet',
          'With a limit of 2, one wrong PIN leaves the wallet. The try that would erase it first asks '
          'for the button; declining takes no attempt. A second wrong PIN erases the wallet.',
          []),
         ('C35', 'test_msg_setpinfailurelimit', 'test_declined_change_keeps_the_policy',
          'Declined change keeps the limit',
          'A limit change the owner declines on the device leaves the stored limit in force.',
          []),
         ('C36', 'test_msg_setpinfailurelimit', 'test_turned_off_never_wipes',
          'Limit turned off never erases',
          'After the limit is set to 0, wrong PINs only count toward the usual delay and the correct '
          'PIN still unlocks the wallet.',
          []),
         ('C37', 'test_msg_wipecode_setup', 'test_wipe_code_needs_initialized_device',
          'Duress PIN needs a wallet',
          'An empty device can hold a PIN, but ChangeWipeCode on it is refused with '
          '"Device not initialized" before any screen. A duress PIN set there would guard '
          'nothing and could equal the PIN later chosen for the new wallet.',
          []),
         ('C38', 'test_msg_wipecode_setup', 'test_setup_pin_equal_to_pre_setup_wipe_code_unlocks',
          'New wallet PIN never erases the wallet',
          'PIN set on an empty device, a duress PIN attempted, then a new wallet created with '
          'the attempted duress PIN as its PIN. Entering that PIN must unlock the wallet. '
          'Setup always starts the wallet with no duress PIN; RC12 erased the wallet here.',
          []),
         ('C39', 'test_msg_features_pin_failures', 'test_absent_without_pin',
          'No PIN, no failure count',
          'With no PIN set, GetFeatures and Initialize leave Features.pin_failures out.',
          []),
         ('C40', 'test_msg_features_pin_failures',
          'test_counts_wrong_pins_and_resets_on_correct_pin',
          'Failed PINs are readable before the PIN',
          'Features.pin_failures is 0 after setup, 1 and 2 after two wrong PINs, and 0 again '
          'after the correct PIN. Reading it never asks for the PIN, so a host can warn about '
          'the 2^N second wait before it starts.',
          []),
     ]),

    ('K', 'Seed Generation Hardening (7.15.0+)', '7.15.0',
     'The tests distinguish dice-only generation from mixing dice rolls with device randomness. '
     'They also check recovery from an interrupted setup and the ability to unlock older storage '
     'with the original PIN.',
     [
         'Dice-only derives the backup from the recorded rolls.',
         'Mixed mode combines a device draw with a separate digest of the rolls.',
         'The native tests compare the derivation against reference values.',
         'Storage tests check PIN handling under the key derivation enabled for the build.',
     ],
     [
         ('K1', 'test_msg_resetdevice', 'test_reset_device_dice_mixed_is_verifiable',
          'Dice + device entropy, verified offline',
          {'private': ('Strict privacy profile: the wire test checks every DebugLinkState is empty through '
           'consent, device-word pages, input, digest, entropy acknowledgement and backup. '
           'It checks successful commit and a valid mnemonic. The firmware native '
           'DiceCeremonyPrivacy fixture supplies a known draw and independently verifies '
           'MIXED derivation and device-side logical pages. Private screens are not captured.'),
           'public': ('Host selects MIXED (dice_entropy alone). The device shows the consent screen naming the '
          'mode, then its own 32-byte draw as 24 BIP-39 words BEFORE any roll, then collects 99 rolls '
          'over DebugLink with undo exercised. The test decodes the 24 words with its own '
          'checksum-verified BIP-39 decoder, recomputes '
          'seed = SHA256d(tag || draw || SHA256(tag || rolls)) from the published formula -- with the '
          'host\'s EntropyAck bytes nowhere in it -- and requires the backup words to match. That is '
          'the proof a user can repeat with tools/verify_dice_seed.py: the rolls reached the seed, '
          'the device draw was the one it committed to, and the host contributed nothing.')},
          ['Mode consent', 'Dice entry screen', 'Digest confirmation']),
         ('K1b', 'test_msg_resetdevice', 'test_reset_device_dice_only_is_verifiable',
          'Dice only, verified offline',
          {'private': ('Strict privacy profile: every DebugLinkState is empty until commit. The host '
           'injects 50 rolls, sends nonzero host entropy, and verifies the committed mnemonic '
           'equals BIP39(SHA256(rolls)). Native fixtures verify the private device-side pages. '
           'Private screens are not captured.'),
           'public': ('Host selects DICE ONLY (dice_entropy + dice_only), 50 rolls for a 12-word seed. No device '
          'words are shown -- the rolls are the entire derivation -- and the test requires the backup '
          'words to equal BIP39(SHA256(rolls)) while sending a nonzero EntropyAck that must be '
          'ignored. Byte-identical to Coldcard\'s Dice-Rolls-Only.')},
          ['Mode consent', 'Dice entry screen', 'Digest confirmation']),
         ('K1c', 'test_msg_resetdevice', 'test_reset_device_dice_rejects_biased_rolls',
          'Loaded die is refused',
          'Fifty ones -- one face on 100% of the rolls. Refused with SyntaxError before any digest '
          'is drawn: this exceeds the one-in-a-million fair-die frequency threshold. '
          'The frequency check detects severe bias; it is not an entropy guarantee.',
          []),
         ('K1d', 'test_msg_resetdevice', 'test_reset_device_dice_only_requires_dice_entropy',
          'dice_only without dice_entropy is refused',
          'The rolls-only derivation is a modifier of the dice ceremony, not a ceremony of its own; '
          'the request is refused before any screen.',
          []),
         ('K1e', 'test_msg_resetdevice', 'test_reset_device_dice_refuses_no_backup',
          'Dice with no_backup is refused',
          'The dice modes exist to be checked against the backup words. A reset that never shows '
          'them has nothing to verify and would put seed material on the screen under a WARNING '
          'that recovery is impossible; refused before any screen.',
          []),
         ('K1f', 'test_msg_resetdevice', 'test_reset_device_dice_consent_cancel_aborts',
          'Cancel at the consent screen aborts everything',
          'The consent screen\'s only "no" is the host\'s Cancel. Asserts ActionCancelled, that a '
          'subsequent EntropyAck finds no armed ceremony, and that the device is still uninitialized.',
          []),
         ('K2', 'test_msg_resetdevice', 'test_reset_reentry_disarms_entropy_ack',
          'Aborted reset disarms EntropyAck',
          'Regression for a host-chosen-seed hole: reset_init aborts left awaiting_entropy set from '
          'an earlier run while zeroing int_entropy, so a following EntropyAck derived the seed '
          'from host bytes alone. Arms a reset, re-enters with dice, cancels, and asserts the '
          'next EntropyAck is refused with "Not in Reset mode" and the device stays uninitialized.',
          []),
         ('K3', 'Dice', 'RollsForStrength',
          'Roll count per seed strength',
          'd6 carries log2(6)=2.585 bits, so 128/192/256-bit seeds need 50/75/99 rolls '
          '(the Coldcard convention). A short count would silently weaken the seed.',
          []),
         ('K4', 'Dice', 'DeriveOnlyIsPlainSha256OfRolls',
          'DICE ONLY known-answer vector',
          'seed = SHA256("123456") against a digest computed in Python from the published formula, '
          'not captured from this code. Pins the derivation to Coldcard\'s Dice-Rolls-Only byte '
          'for byte, so a refactor cannot quietly change what a user must recompute offline.',
          []),
         ('K5', 'Dice', 'DeriveMixedVector',
          'MIXED known-answer vector',
          'seed = SHA256d("KK\\x01SM" || 0x00..0x1f || SHA256("KK\\x01D" || "654321165243")) against a '
          'Python-computed digest. Pins the tag bytes, hash order and double-SHA of the mixed '
          'derivation -- the exact formula tools/verify_dice_seed.py implements.',
          []),
         ('K5b', 'Dice', 'DeriveMixedZeroDeviceVector',
          'MIXED known-answer vector (zero device draw)',
          'Same construction with an all-zero device draw, pinned to a Python-computed digest.',
          []),
         ('K5c', 'Dice', 'DeriveMixedAliasesInPlace',
          'MIXED derives safely into its own input buffer',
          'reset.c derives into the buffer the device draw lives in. In-place and separate-output '
          'results must be identical, or the aliasing would corrupt the seed.',
          []),
         ('K6', 'Dice', 'DeriveMixedDiffersFromUntaggedMix',
          'Tagged derivation cannot collide with the old formula',
          'The MIXED seed for zero draw and "123456" must differ from SHA256(draw || rolls), the '
          'derivation earlier firmware used, so a wallet is never silently re-derived under the '
          'wrong formula.',
          []),
         ('K7', 'Dice', 'DeriveOnlyUsesExactCount',
          'Only the counted rolls contribute',
          'Bytes past the declared roll count must not affect the result, so uninitialized tail '
          'bytes of the roll buffer can never leak into seed material.',
          []),
         ('K7b', 'Dice', 'BiasGateRefusesOnlyAtOneInAMillion',
          'Loaded-die gate threshold',
          'For every face, 25/50, 32/75, and 39/99 rolls are refused; one fewer passes. '
          'Each threshold bounds the fair-die probability of any face reaching that count '
          'below one in a million. This avoids rejecting ordinary fair-die sequences.',
          []),
         ('K7c', 'Dice', 'BiasGateRejectsNonDiceBytes',
          'Non-d6 bytes are refused',
          'A byte outside \'1\'-\'6\' anywhere inside the counted rolls is refused regardless of the '
          'distribution of the rest.',
          []),
         ('K8', 'Storage', 'PinKdfRewrapsToActiveVersionAfterCorrectPin',
          'Unlock with the original PIN',
          'The test checks whether the active key derivation requires a new wrapping of the storage '
          'key after the correct PIN is entered. This setting is independent of the storage version '
          'number.',
          []),
         ('K8b', 'Storage', 'PinUnlocksAfterRebootUnderV17',
          'Unlock a simulated V17 record',
          'The test writes a V17 record, reloads it into fresh state and exercises migration. It '
          'checks a wrong PIN, the original PIN, and recovery of the encrypted wallet data.',
          []),
         ('K9', 'Storage', 'PinKdfV2FlagIsVersionedInV19',
          'Check the V19 key derivation flag',
          'The V19 serializer and reader preserve a test flag that the V20 reader ignores. This '
          'isolated format check does not imply support for opening a retired V19 wallet at boot.',
          []),
         ('K10', 'Storage', 'StorageUpgrade_Normal',
          'Normal storage upgrade path',
          'Baseline upgrade across storage versions with policies and cache preserved.',
          []),
         ('K11', 'Storage', 'NoopSecMigrate',
          'Idempotent security migration',
          'Re-running the migration on already-migrated storage must be a no-op rather than a '
          'second rewrap.',
          []),
     ]),

    ('B', 'Bitcoin', '7.0.0',
     'The Bitcoin tests cover legacy, SegWit and Taproot addresses and transactions. A recognized '
     'change output can return funds to the wallet without a separate prompt. Some tests exercise '
     'other networks that share Bitcoin signing code.',
     [
         'Check the receiving address on the device.',
         'Review the payment and fee. B10 includes a separate change output.',
         'In Full 7.17, Groestlcoin address derivation and signing are retired.',
         'B33 is a historical signing example. A skip there gives no evidence of refusal.',
     ],
     [
         ('B1', 'test_msg_getaddress', 'test_btc',
          'Derive BTC legacy address',
          'Derives a P2PKH (1...) address from standard BIP-44 path m/44\'/0\'/0\'/0/0. '
          'Verifies the address matches the expected value from the test mnemonic.',
          []),
         ('B2', 'test_msg_getaddress', 'test_ltc',
          'Derive Litecoin address',
          'LTC uses the same derivation as BTC with coin_type=2. Verifies L... address format.',
          []),
         ('B3', 'test_msg_getaddress', 'test_tbtc',
          'Derive testnet address',
          'Testnet addresses use different version bytes (m/n prefix). Important for development testing.',
          []),
         ('B4', 'test_msg_getaddress_show', 'test_show',
          'Show BTC address on OLED',
          'Address displayed on OLED with QR code for visual verification. User compares the address '
          'shown on the trusted device display against the host application. This is the primary defense '
          'against address substitution attacks by compromised hosts.',
          ['BTC address + QR code']),
         ('B5', 'test_msg_getaddress_show', 'test_show_multisig_3',
          'Show 3-of-3 multisig address',
          'Multisig addresses require all co-signer xpubs. Device displays the P2SH multisig address '
          'derived from all provided public keys.',
          ['Multisig address']),
         ('B6', 'test_msg_getaddress_segwit', 'test_show_segwit',
          'Show SegWit P2SH address',
          'P2SH-wrapped SegWit (3... prefix). Backwards compatible with legacy wallets while '
          'getting SegWit fee savings.',
          ['SegWit address']),
         ('B7', 'test_msg_getaddress_segwit_native', 'test_show_segwit',
          'Show native SegWit bech32',
          'Native SegWit (bc1q... prefix). Lowest fees, modern address format. Verifies bech32 encoding.',
          ['bech32 address']),
         ('B8', 'test_msg_getpublickey', 'test_btc',
          'Get BTC xpub',
          'Exports the extended public key for a derivation path. Used by wallet software to '
          'derive addresses and monitor balances without the device connected.',
          []),
         ('B9', 'test_msg_signtx', 'test_one_one_fee',
          'Sign basic BTC transaction',
          'Simplest case: one input, one output. Device displays "Send X BTC to [address]" with '
          'the full recipient address (no truncation), then shows the fee. Verifies the signed '
          'transaction is valid.',
          ['Send amount + address', 'Fee confirmation']),
         ('B10', 'test_msg_signtx', 'test_one_two_fee',
          'Sign BTC tx with change',
          'One input, two outputs (payment + change). Device must identify the change output '
          '(same xpub tree) and only display the payment output to the user.',
          ['Output confirmation']),
         ('B11', 'test_msg_signtx', 'test_two_two',
          'Sign multi-input BTC tx',
          'Two inputs, two outputs. Verifies correct fee calculation across multiple inputs.',
          []),
         ('B12', 'test_msg_signtx', 'test_spend_coinbase',
          'Sign coinbase spend',
          'Spending a coinbase (mining reward) output. Coinbase outputs have special maturity rules.',
          []),
         ('B13', 'test_msg_signtx', 'test_lots_of_outputs',
          'Sign tx with many outputs',
          'Stress test with many recipients. Each output is displayed individually on the OLED.',
          []),
         ('B14', 'test_msg_signtx', 'test_fee_too_high',
          'Reject excessive fee',
          'If the fee exceeds a safety threshold, the device shows a prominent warning. Protects '
          'against fat-finger errors or malicious fee manipulation.',
          ['High fee warning']),
         ('B15', 'test_msg_signtx', 'test_not_enough_funds',
          'Reject insufficient funds',
          'If inputs don\'t cover outputs + fee, the device refuses to sign.',
          []),
         ('B16', 'test_msg_signtx', 'test_p2sh',
          'Sign P2SH transaction',
          'Pay-to-Script-Hash output. Used for multisig and complex scripts.',
          []),
         ('B17', 'test_msg_signtx', 'test_attack_change_outputs',
          'Detect output substitution',
          'Security test: the host attempts to substitute the change output address between '
          'the first and second signing pass. Device must detect the mismatch and refuse.',
          []),
         ('B18', 'test_msg_signtx_segwit', 'test_send_p2sh',
          'Sign SegWit P2SH tx',
          'SegWit transaction with P2SH-wrapped inputs. Different signing algorithm (BIP-143).',
          []),
         ('B19', 'test_msg_signtx_segwit', 'test_send_mixed',
          'Sign mixed legacy+SegWit tx',
          'Transaction with both legacy and SegWit inputs in the same transaction.',
          []),
         ('B20', 'test_msg_signtx_p2tr', 'test_send_p2tr_only',
          'Create a Taproot P2TR output',
          'Pays from SegWit inputs to a P2TR output. This exercises P2TR output parsing and '
          'display, but does not exercise a Schnorr key-path spend.',
          ['Taproot output confirmation']),
         ('B21', 'test_msg_signtx_taproot', 'test_send_p2tr',
          'Sign a Taproot key-path spend',
          'Spends a BIP-86 P2TR input using BIP-341 SIGHASH_DEFAULT and a BIP-340 Schnorr '
          'signature. The 64-byte witness is compared byte-for-byte with an independently '
          'computed reference value. The complete 153-byte transaction is then parsed as '
          'BIP-144 and must consume every byte, proving the witness stack and the 4-byte '
          'locktime footer actually reached the host rather than only the signature field.',
          ['P2TR recipient confirmation', 'Fee confirmation']),
         ('B22', 'test_msg_signtx_taproot', 'test_send_p2tr_with_change',
          'Sign P2TR with device-derived change',
          'Derives m/86\'/0\'/0\'/1/0 on-device, emits a P2TR change output, and verifies '
          'the Schnorr witness against an independent BIP-340/341 reference. The complete '
          '196-byte transaction is parsed as BIP-144 and must consume every byte, and the '
          'change output is matched as a full value/length/script triple.',
          ['P2TR recipient confirmation', 'Fee confirmation']),
         ('B23', 'test_msg_signtx_taproot', 'test_send_mixed_p2tr_and_legacy',
          'Sign mixed Taproot and legacy inputs',
          'Commits the P2TR signature to both inputs, including the legacy prevout amount and '
          'scriptPubKey, while independently verifying the resulting Schnorr witness. The '
          'complete 301-byte transaction is parsed as BIP-144; the Taproot input must carry '
          'a single 64-byte stack item and the legacy input its empty 0x00 witness.',
          []),
         ('B24', 'test_msg_signtx_taproot',
          'test_mixed_p2tr_requires_every_input_amount',
          'Reject incomplete mixed Taproot commitments',
          'Fails closed when any input amount is absent, preventing the device from producing '
          'a valid Schnorr signature over an incomplete BIP-341 commitment.',
          []),
         ('B25', 'test_msg_signtx_taproot',
          'test_mixed_p2tr_rejects_wrong_legacy_amount',
          'Reject a tampered legacy prevout amount',
          'Fetches the actual legacy prevout and rejects a host-provided amount that differs by '
          'one satoshi, preventing a false BIP-341 commitment in a mixed-input transaction.',
          []),
         ('B26', 'test_msg_getaddress_taproot', 'test_show_taproot_address',
          'Show BIP-86 address on OLED',
          'Displays the complete bech32m Taproot receive address and QR code on the trusted '
          'device screen for host-independent verification.',
          ['Taproot address + QR code']),
         ('B27', 'test_msg_signmessage', 'test_sign',
          'Sign message with BTC key',
          'Signs arbitrary text with a BTC address key. Used for proof-of-ownership and login.',
          ['Sign message on OLED']),
         ('B28', 'test_msg_signmessage_segwit', 'test_sign',
          'Sign message with SegWit key', 'Message signing with P2SH-SegWit address key.', []),
         ('B29', 'test_msg_signmessage_segwit_native', 'test_sign',
          'Sign message with bech32 key', 'Message signing with native SegWit address key.', []),
         ('B30', 'test_msg_verifymessage', 'test_message_verify',
          'Verify signed message', 'Device verifies a message signature against a BTC address.', []),
         ('B31', 'test_msg_signtx_bgold', 'test_send_bitcoin_gold_nochange',
          'Sign Bitcoin Gold tx', 'BTG fork uses same signing code with different chain parameters.', []),
         ('B32', 'test_msg_signtx_dash', 'test_send_dash',
          'Sign Dash transaction', 'Dash special transaction types (InstantSend-compatible).', []),
         ('B33', 'test_msg_signtx_grs', 'test_one_one_fee',
          'Historical Groestlcoin signing',
          'This signing case requires Groestlcoin support. On Full 7.17, test_grs_removed '
          'separately checks refusal of address requests for Groestlcoin and GRS Testnet.', []),
         # Zcash transparent signing moved to its own section Y (Zcash Transparent).
     ]),

    ('E', 'Ethereum', '7.0.0',
     'Ethereum covers native ETH transfers, ERC-20 tokens, EIP-1559 gas, personal message signing '
     '(EIP-191), and contract interactions. The device displays checksummed addresses (EIP-55) and '
     'gas parameters. Amount UNIT rule: values below 1 gwei (1e9 wei) show as raw "Wei" (there is '
     'no smaller human unit to scale to); values at or above 1 gwei show 18-decimal-scaled ETH (or '
     'the chain-native ticker on other EVM chains). Some tests below use small conformance-vector '
     'amounts (e.g. 10 wei) for deterministic-signature pinning — their OLED frames legitimately '
     'show raw "Wei", not a display bug. From 7.17, E25-E31 cover NEAR 1Click orders on every '
     'source chain (UTXO, EVM, Solana, TRON, TON and XRP), not only Ethereum.',
     [
         'ETH TRANSFER: Show "Send X ETH to 0x..." -> show gas -> confirm -> sign with secp256k1',
         'ERC-20: Decode transfer(to,amount) from contract data -> show token name + amount',
         'EIP-1559: Show maxFeePerGas + maxPriorityFeePerGas (not legacy gasPrice)',
         'MESSAGE: EIP-191 prefix -> show text on OLED -> sign with ETH key',
     ],
     [
         ('E1', 'test_msg_ethereum_getaddress', 'test_ethereum_getaddress',
          'Derive ETH address', 'Standard m/44\'/60\'/0\'/0/0 derivation. EIP-55 checksum address. No screen: GetAddress without show_display returns on the wire and draws nothing.', []),
         ('E2', 'test_msg_ethereum_signtx', 'test_ethereum_signtx_nodata',
          'Sign ETH transfer',
          'Simple value transfer with no contract data. Device shows recipient + amount + gas.',
          ['ETH send confirmation']),
         ('E2b', 'test_msg_ethereum_signtx', 'test_ethereum_unichain_amounts_read_eth',
          'Unichain amounts in ETH (7.17)',
          'A 1.5 ETH send on Unichain (chain 130). The value and the fee read ETH, as on '
          'Optimism, Base and Arbitrum, instead of a fee in Wei, and the last screen is titled '
          '"Tx on Unichain".',
          ['Unichain fee in ETH']),
         ('E3', 'test_msg_ethereum_signtx', 'test_ethereum_signtx_data',
          'Sign ETH tx with contract data',
          'Transaction with data field (contract call). Device shows data as hex since it cannot '
          'decode arbitrary ABI without metadata.',
          ['Contract data hex']),
         ('E4', 'test_msg_ethereum_signtx', 'test_ethereum_signtx_nodata_eip155',
          'Sign ETH with EIP-155 replay protection',
          'Chain ID embedded in signature v value to prevent cross-chain replay attacks.', []),
         ('E5', 'test_msg_ethereum_signtx', 'test_ethereum_eip_1559',
          'Sign EIP-1559 transaction',
          'Type 2 transaction with base fee + priority fee. Device shows both gas parameters.',
          ['EIP-1559 gas display']),
         ('E5b', 'test_msg_ethereum_signtx_chunked_data_eip1559',
          'test_eip1559_chunked_data_signature_recovers_to_device_address',
          'Sign EIP-1559 with data > 1024 B (chunked transmission)',
          'Regression for an access-list ordering bug in firmware/ethereum.c — when data exceeded '
          'the 1024-byte single-chunk threshold, the empty access-list byte (0xC0) was hashed '
          'between data chunks instead of after them, producing a non-canonical pre-image. The '
          'signature recovered to a wrong-but-deterministic address and the broadcast tx was '
          'dropped from the mempool. Fixed in 7.14.1.',
          []),
         ('E6', 'test_msg_ethereum_signtx', 'test_ethereum_signtx_knownerc20_eip_1559',
          'Sign known ERC-20 (EIP-1559)',
          'Known token (in firmware token list) via EIP-1559. Shows human-readable token name + amount.',
          ['Token transfer display']),
         ('E7', 'test_msg_ethereum_message', 'test_ethereum_sign_message',
          'Sign personal message',
          'EIP-191 personal_sign. Device shows the message text on OLED for user to verify before signing.',
          ['Sign message screen']),
         ('E8', 'test_msg_ethereum_message', 'test_ethereum_sign_bytes',
          'Sign raw bytes', 'Signs arbitrary bytes (displayed as hex on OLED).', []),
         ('E8b', 'test_msg_ethereum_message', 'test_ethereum_sign_safe_tx_hash_shows_hex',
          'Safe safeTxHash shown as 0x hex (7.17)',
          'A real Safe safeTxHash signed with eth_sign. Bytes that are not text are shown as 0x hex '
          'under "Sign Binary Message", as Safe{Wallet} prints the hash, instead of C-escaped '
          'bytes. The signature equals 7.16.0\'s.',
          ['Sign Binary Message: 0x hex']),
         ('E9', 'test_msg_ethereum_message', 'test_ethereum_verify_message',
          'Verify ETH signed message', 'Device-side verification of EIP-191 signed messages.', []),
         ('E10', 'test_msg_signtx_ethereum_erc20', 'test_approve_some',
          'ERC-20 approve specific amount',
          'Token approval for a specific amount. Device shows spender address + approved amount.',
          ['Approval screen']),
         ('E11', 'test_msg_signtx_ethereum_erc20', 'test_approve_all',
          'ERC-20 approve unlimited',
          'MAX_UINT256 approval. 7.14.2 through 7.14.x refuse it before drawing anything. From '
          '7.15 it signs after an UNLIMITED APPROVAL warning that names the spender and token.',
          ['Unlimited approval warning']),
         ('E12', 'test_msg_ethereum_makerdao', 'test_generate',
          'MakerDAO generate DAI', 'Complex DeFi contract interaction (MakerDAO CDP).', []),
         ('E13', 'test_msg_ethereum_sablier', 'test_sign_salarywithdrawal',
          'Sablier salary withdrawal', 'Streaming payment protocol contract call.', []),
         ('E14', 'test_msg_ethereum_erc20_0x_signtx', 'test_sign_0x_swap_ETH_to_ERC20',
          '0x swap ETH to ERC-20', 'DEX aggregator swap via 0x protocol.', []),
         ('E15', 'test_msg_ethereum_cfunc', 'test_sign_execTx',
          'Contract function call', 'Generic contract call signing.', []),
         ('E16', 'test_sign_typed_data', 'test_ethereum_sign_typed_data_hash',
          'Precomputed EIP-712 hashes are BLIND-signed, behind AdvancedMode',
          'For a host that sends only the two 32-byte hashes. The device cannot show a recipient, '
          'an amount or a chain from them -- it shows the digests and asks whether to trust the '
          'host. The test proves both halves of the gate: with AdvancedMode ON the signature is '
          'produced, and with it OFF the device refuses with "Enable AdvancedMode to blind-sign '
          'typed hashes". From 7.15 a host that sends the document itself gets the streamed path '
          'in section TD, where the device reads and shows every field it signs.',
          []),
         ('E16b', 'test_sign_typed_data', 'test_ethereum_sign_x402_eip3009',
          'The legacy one-shot JSON EIP-712 endpoint stays refused',
          'Ethereum712TypesValues is answered with "Structured EIP-712 disabled". Its JSON parser '
          'could not guarantee that the value displayed was the value hashed, so 7.14.2 withdrew it '
          'and 7.15 keeps it closed: structured EIP-712 goes through the streamed protocol in '
          'section TD instead. The vector is an x402 EIP-3009 TransferWithAuthorization; its EIP-712 '
          'V4 reference hashes stay in the fixture as an independent oracle. The screen list is '
          'empty because a refusal draws nothing -- the evidence is the Failure on the wire.',
          []),
         ('E17', 'test_msg_ethereum_erc20_uniswap_liquidity', 'test_sign_uni_approve_liquidity_ETH_refused',
          'Uniswap V2 unlimited LP-token approval refused (7.14.x)',
          'Enables AdvancedMode, then attempts an unlimited FOX/WETH LP-token approval. '
          '7.14.x refuses it with Failure_ActionCancelled before any signing consent, checked on '
          'the wire. From 7.15 unlimited approvals sign after a warning, so this skips there.',
          ['Enable Policy: AdvancedMode']),
         ('E18', 'test_msg_ethereum_erc20_uniswap_liquidity', 'test_sign_uni_add_liquidity_ETH',
          'Uniswap V2 add liquidity ETH+token',
          'Clear-signs both desired/minimum FOX and ETH amounts, the signed recipient, and the '
          'deadline before the final fee review. The fixed signature binds those confirmations '
          'to the complete addLiquidityETH calldata.',
          ['FOX desired amount', 'FOX minimum', 'Recipient', 'ETH desired amount',
           'ETH minimum', 'Deadline', 'Fee and final approval']),
         ('E19', 'test_msg_ethereum_erc20_uniswap_liquidity', 'test_sign_uni_remove_liquidity_ETH',
          'Uniswap V2 unsafe remove-liquidity recipient refused',
          'Enables AdvancedMode and reviews the LP burn amount and minimum FOX output, then '
          'discloses that the signed recipient is not the signing wallet and refuses before '
          'the remaining output, deadline, fee, or signing consent. The Failure_ActionCancelled '
          'response proves the non-self recipient cannot route both withdrawn assets away.',
          ['Enable Policy: AdvancedMode', 'LP burn amount', 'FOX minimum',
           'Non-self recipient refusal']),
         ('E20', 'test_msg_ethereum_thorchain_deposit', 'test_deposit_legacy_selector',
          'THORChain router deposit() (legacy selector)',
          'Cross-chain swap via the THORChain router contract — a daily-driver EVM<->THORChain '
          'swap path, natively decoded (asset/amount/memo) without clear-sign metadata. The '
          'native amount shown is the signed msg.value (the ABI amount word is a router-ignored '
          'hint and is never displayed as the send amount).',
          ['Deposit amount (msg.value)', 'Full memo']),
         ('E21', 'test_msg_ethereum_thorchain_deposit', 'test_deposit_with_expiry_selector',
          'THORChain router depositWithExpiry()',
          'Newer router selector variant with an expiry field; same native decode path. The ABI '
          'memo length word is read from the calldata (not assumed 64 bytes) and the padded memo '
          'must end exactly at the calldata end.',
          ['Deposit amount (msg.value)', 'Full memo']),
         ('E22', 'test_msg_ethereum_thorchain_deposit',
          'test_deposit_with_expiry_non_thor_address_blind_sign_blocked',
          'THORChain router call to a non-pinned address is blind-sign gated',
          'WHY it can be trusted: the router CONTRACT ADDRESS is pinned; a call shaped like a '
          'THORChain deposit but sent to an unpinned address is refused native decoding and falls '
          'through to the ordinary blind-sign gate instead of being silently native-decoded — the '
          'fix for the router-spoofing / blind-sign-bypass class of attack.',
          ['Blind sign disabled (Blocked)']),
         ('E23', 'test_msg_ethereum_thorchain_deposit',
          'test_deposit_with_expiry_avalanche_router',
          'THORChain deposit on Avalanche clear-signs (per-chain router pin)',
          'THORChain deploys its router at a DIFFERENT address on every EVM chain, so the pin is '
          '(chain_id, address) together. Before the chain scope, only mainnet deposits ever '
          'matched and an AVAX->ETH swap fell into the blind-sign gate. The Avalanche C-Chain '
          'router (00dc61..f1d4) is verified live against THORChain /inbound_addresses; the '
          'native amount screen shows msg.value with the CHAIN\'s ticker (AVAX), and the '
          'signature is ECDSA-recovered against the host-built pre-image over chainId 43114.',
          ['Thorchain router screen', 'AVAX amount', 'Full memo']),
         ('E24', 'test_msg_ethereum_thorchain_deposit',
          'test_deposit_unpinned_chain_blind_sign_blocked',
          'Deposit on an unpinned chain is blind-sign gated',
          'The mainnet router ADDRESS on a chain with no pinned router (BSC) must not inherit '
          'the deposit UX — the same address on another chain may hold unrelated attacker code. '
          'Falls to the AdvancedMode gate; rejection is pre-UI (no frame).',
          []),
     ]),

    ('R', 'Ripple (XRP)', '7.0.0',
     'XRP Ledger support for the third-largest cryptocurrency by market cap. XRP uses a unique '
     'account-based model (not UTXO) with 20 XRP minimum reserve. Amounts are denominated in '
     'drops (1 XRP = 1,000,000 drops). Destination tags are required for exchange deposits to '
     'route funds to the correct account. The device displays the full rAddress (34 chars starting '
     'with r) and converts drop amounts to human-readable XRP values.',
     [
         'ADDRESS: Derive from m/44\'/144\'/0\'/0/0 -> display full rAddress + QR on OLED',
         'SIGN: Host sends Payment tx (destination, amount, fee, destination_tag) -> device shows XRP amount + recipient',
         'FEE: XRP requires a minimum fee (currently 10 drops). Device validates fee is within bounds.',
     ],
     [
         ('R1', 'test_msg_ripple_get_address', 'test_ripple_get_address',
          'Derive XRP address', 'Standard m/44\'/144\'/0\'/0/0 derivation. No screen: address is returned on the wire; the display path is the show variant.', []),
         ('R2', 'test_msg_ripple_sign_tx', 'test_sign',
          'Sign XRP payment', 'Payment with amount in drops (1 XRP = 1,000,000 drops).', ['XRP send']),
         ('R3', 'test_msg_ripple_sign_tx', 'test_ripple_sign_invalid_fee',
          'Reject invalid fee', 'Fee outside acceptable range is rejected.', []),
     ]),

    ('A', 'Cosmos (ATOM)', '7.0.0',
     'Cosmos Hub is the anchor chain for the Cosmos IBC ecosystem. Transactions use amino encoding '
     '(legacy Cosmos SDK format). The device supports MsgSend (transfers), MsgDelegate (staking to '
     'validators), and MsgWithdrawDelegatorReward (claiming staking rewards). Addresses use bech32 '
     'encoding with the cosmos1 prefix. Memo field is critical for exchange deposits and IBC transfers - '
     'the device displays it in full on the OLED for user verification.',
     [
         'ADDRESS: Derive from m/44\'/118\'/0\'/0/0 -> display cosmos1... bech32 address',
         'SEND: Show recipient address + ATOM amount + memo on OLED -> user confirms',
         'MEMO: Displayed in full - required for exchange deposits (e.g. numeric account ID)',
     ],
     [
         ('A1', 'test_msg_cosmos_getaddress', 'test_standard',
          'Derive Cosmos address', 'Bech32 cosmos1... address from m/44\'/118\'/0\'/0/0.',
          []),  # show_display=True + set_expected_responses breaks with screenshot mode
         ('A2', 'test_msg_cosmos_signtx', 'test_cosmos_sign_tx',
          'Sign Cosmos send', 'MsgSend with amount + recipient display.', ['ATOM send']),
         ('A3', 'test_msg_cosmos_signtx', 'test_cosmos_sign_tx_memo',
          'Sign Cosmos with memo', 'Memo field displayed for exchange deposit tags.', []),
     ]),

    ('P', 'Osmosis', '7.15.0',
     'Osmosis is the Cosmos-ecosystem DEX, signed with the same amino encoding as Cosmos Hub and '
     'derived from the same coin type (118). 7.15.0 CHANGED how every Osmosis amount is drawn: the '
     'confirm screens formatted with atof() + "%.6f", and a float carries only ~7 significant '
     'decimal digits, so a large transfer was displayed ROUNDED on the screen the user approves '
     '(123456789.123456 OSMO rendered as 123456792.000000). The signature was always over the '
     'correct amount — the error was confined to the display, which is the half a hardware wallet '
     'exists to get right. Amounts now use bounded decimal-string formatting; native uosmo is '
     'canonical uint64, unknown denominations remain exact base-unit strings, and every long '
     'signed asset is renderer-paged before signing.',
     [
         'SEND: recipient + OSMO amount rendered from integer base units, never a float',
         'PRECISION: 15-significant-digit amounts display exactly, not rounded to 7',
         'UNKNOWN DENOM: shown as raw base units — the device does not guess a decimal point',
     ],
     [
         ('P1', 'test_msg_osmosis_signtx', 'test_osmosis_sign_tx',
          'Sign Osmosis send',
          'Baseline MsgSend: recipient and a whole-OSMO amount on the confirm screen.',
          ['OSMO send']),
         ('P2', 'test_msg_osmosis_signtx', 'test_osmosis_send_amount_beyond_float_precision',
          'Amount beyond float precision displays exactly',
          'The regression this section exists for: 123456789123456 uosmo needs 15 significant '
          'digits. The old float path drew 123456792.000000 OSMO over a transaction moving '
          '123456789.123456 OSMO. The captured frame is the evidence.',
          ['Exact large amount']),
         ('P3', 'test_msg_osmosis_signtx', 'test_osmosis_send_subunit_amount',
          'Sub-unit amount keeps its tail',
          '500 uosmo is 0.000500 OSMO — no integer part and six decimals; it must not collapse '
          'to 0 or lose the trailing digits.',
          ['Sub-unit amount']),
         ('P4', 'test_msg_osmosis_signtx', 'test_osmosis_send_denom_is_committed_to_the_signature',
          'Direct-wire denomination is committed',
          'Two otherwise-identical raw MsgSend requests using uosmo and uatom produce different '
          'signatures, proving the reviewed denomination is part of the signed payload rather '
          'than a hardcoded display-only label.',
          []),
         ('P5', 'test_msg_osmosis_signtx', 'test_osmosis_send_rejects_noncanonical_wire_amounts',
          'Noncanonical and overflowing uosmo are refused',
          'Raw-wire 01, -1, leading-space and UINT64 overflow values are rejected before any '
          'display/signature divergence can occur.',
          []),
         ('P6', 'test_msg_osmosis_signtx', 'test_osmosis_swap_max_fields_are_fully_paged',
          'Maximum Swap fields are fully paged',
          'Two maximum-size 68-character IBC denominations plus 32-digit amounts force the '
          'exact OLED renderer across separate bounded screens. The full ordered input and minimum-output '
          'sequence is captured before the signature is returned.',
          ['Swap Input', 'Minimum Output']),
         ('P7', 'test_msg_osmosis_signtx', 'test_osmosis_amount_is_committed_to_the_signature',
          'Displayed amount is in the digest',
          'Two sends differing only in amount produce different signatures, so the confirm '
          'screen is bound to what is signed rather than decorative.',
          []),
         ('P8', 'test_msg_osmosis_signtx', 'test_osmosis_signing_is_deterministic',
          'Deterministic nonces (RFC6979)',
          'Identical input yields an identical signature; a mismatch is a key-recovery risk, '
          'not a cosmetic one.',
          []),
     ]),

    ('H', 'THORChain', '7.0.0',
     'THORChain is a decentralized cross-chain liquidity protocol. Native RUNE transactions use amino '
     'encoding with thor1... bech32 addresses. The memo field is the critical security element - it '
     'encodes the entire swap/LP instruction (e.g. "SWAP:BTC.BTC:bc1q..." or "=:ETH.ETH:0x..."). A '
     'compromised host could substitute the memo destination address to steal funds. The device '
     'displays the full memo text on OLED so users can verify the swap destination, pool, and '
     'parameters before signing. THORChain also supports LP add/remove operations and deposits.',
     [
         'ADDRESS: Derive from m/44\'/931\'/0\'/0/0 -> display thor1... bech32 address',
         'SEND: Show RUNE amount + recipient + full memo text on OLED',
         'SWAP MEMO: "SWAP:BTC.BTC:bc1q..." - user verifies destination chain, asset, and receiving address',
         'LP MEMO: "ADD:BTC.BTC:thor1..." or "WITHDRAW:BTC.BTC:10000" - user verifies pool and basis points',
     ],
     [
         ('H1', 'test_msg_thorchain_getaddress', 'test_thorchain_get_address',
          'Derive THORChain address', 'Bech32 thor1... address.', []),
         ('H2', 'test_msg_thorchain_signtx', 'test_thorchain_sign_tx',
          'Sign THORChain tx — raw memo paged in full (7 memo variants)',
          'Native RUNE transfer. The COMPLETE raw memo is paged on the OLED (MEMO 1/N..N/N, '
          '72-char pages) as the sole memo gate — no structured summary can hide trailing '
          'content, and a reject on any page aborts signing. The frames below show every page '
          'for each routed memo shape (SWAP/s/=/ADD/a/+ and bare-pool).',
          ['Memo pages 1/N..N/N', 'Send + asset', 'Sign confirm']),
         ('H3', 'test_msg_thorchain_signtx', 'test_sign_btc_eth_swap',
          'Sign BTC->ETH swap', 'Cross-chain swap via THORChain memo routing.', ['Swap memo']),
         ('H4', 'test_msg_2thorchain_signtx', 'test_thorchain_sign_tx_deposit',
          'Sign THORChain deposit', 'LP deposit transaction (MsgDeposit): asset, amount and the '
          'full memo are displayed from the exact bytes being signed.',
          ['Deposit asset + memo']),
     ]),

    ('M', 'Maya Protocol', '7.0.0',
     'Maya Protocol is a THORChain fork providing cross-chain liquidity with its native CACAO token. '
     'Uses identical amino transaction format and memo-based routing as THORChain but with maya1... '
     'bech32 addresses. Maya bridges assets between Bitcoin, Ethereum, THORChain, Dash, and Kujira. '
     'The same memo security considerations apply - the device must display the full memo for swap '
     'destination verification.',
     [
         'ADDRESS: Derive from m/44\'/931\'/0\'/0/0 -> display maya1... bech32 address',
         'SEND: Show CACAO amount + recipient + full memo on OLED',
         'SWAP: Same memo format as THORChain with Maya-specific pool routing',
     ],
     [
         ('M1', 'test_msg_mayachain_getaddress', 'test_mayachain_get_address',
          'Derive Maya address', 'Bech32 maya1... address.', []),
         ('M2', 'test_msg_mayachain_signtx', 'test_sign_btc_eth_swap',
          'Sign BTC-ETH swap via Maya', 'Cross-chain swap via Maya memo routing (BTC OP_RETURN '
          'side).', []),
         ('M3', 'test_msg_mayachain_signtx', 'test_sign_eth_add_liquidity',
          'Add liquidity via Maya router (EVM side)',
          'depositWithExpiry() to the firmware-pinned Maya router; the signature is recovered '
          'to the device signer over the exact calldata.', []),
         ('M4', 'test_msg_mayachain_signtx', 'test_mayachain_sign_tx',
          'Sign native CACAO MsgSend — raw memo paged',
          'Native CACAO transfer. Signature verified host-side against the amino sign-doc '
          'digest (account/chain/fee/memo/amount/addresses all bound) and the known device '
          'pubkey — no frozen vectors to go stale. The complete raw memo is paged on the OLED '
          '(thorchain_confirm_full_memo is the sole memo gate for native MAYA too).',
          ['CACAO send confirm', 'Memo page', 'Sign confirm']),
         ('M5', 'test_msg_mayachain_signtx', 'test_mayachain_sign_tx_memos',
          'Native memo variants — every routed shape paged in full',
          'Each memo shape MAYA routes on (SWAP/s/=/ADD/a/+ and bare-pool) signs, each '
          'signature is bound to its exact memo bytes via the sign-doc digest, and every page '
          'of every memo is displayed (frames below, in order).',
          ['Memo pages 1/N..N/N per variant']),
         ('M6', 'test_msg_mayachain_signtx', 'test_mayachain_remove_liquidity',
          'Native WITHDRAW memo',
          'WITHDRAW:pool:basis-points memo paged in full; signature digest-verified.',
          ['WITHDRAW memo page']),
     ]),

    # Binance Chain (BNB) - REMOVED: chain deprecated, beacon chain shut down 2024.
    # Tests remain in python-keepkey but excluded from report.

    ('O', 'Native EOS retirement', '7.0.0',
     'Full 7.17 removes native EOS public-key export and signing. This entry checks refusal on '
     'builds that have retired EOS.',
     [
         'The test checks the coin table and the public-key, signing and continuation requests.',
     ],
     [
         ('O1', 'test_msg_eos_getpublickey', 'test_retired_eos_commands_are_refused',
          'Retired EOS wire commands', 'Each native EOS request receives an unexpected-message failure.', []),
     ]),

    ('W', 'Nano', '7.0.0',
     'Nano uses a unique block-lattice architecture where each account has its own blockchain. '
     'Transactions are feeless and near-instant. The device validates balance encoding for Nano state '
     'blocks, which represent the entire account state (balance, representative, link) in a single block. '
     'Balance values use 128-bit raw amounts (1 Nano = 10^30 raw).',
     [
         'ENCODE: Validate 128-bit balance representation for state block construction',
         'STATE BLOCK: account + previous + representative + balance + link -> hash -> sign',
     ],
     [('W1', 'test_msg_nano_signtx', 'test_encode_balance',
       'Encode Nano balance',
       'Validates the 128-bit balance encoding used in Nano state blocks. Incorrect encoding would '
       'cause fund loss or invalid transactions on the block-lattice.',
       [])]),

    # ===== 7.15.0 NEW FEATURES =====
    ('V', 'EVM Clear-Signing', '7.15.0',
     'Review depends on who supplied the transaction description. A signer loaded for the session '
     'adds context while ordinary review stays in place. In Full 7.17, a matching description '
     'verified under an authorized key can replace the raw fields it covers.',
     [
         'The device checks the description against the transaction being signed.',
         'A session signer requires approval and is identified during review. See F.',
         'User-approved contacts identify an address separately. See AB.',
         'The Safe execTransaction example uses empty inner data. See SAFE for inner calls.',
     ],
     [
         ('V1', 'test_msg_ethereum_clear_signing', 'test_valid_metadata_returns_verified',
          'Valid metadata accepted',
          'The test loads a signer and checks that correctly signed metadata receives the VERIFIED '
          'classification. The result is a protocol response. This case stops before transaction '
          'review.',
          []),
         ('V2', 'test_msg_ethereum_clear_signing', 'test_wrong_key_returns_malformed',
          'Wrong signing key rejected', 'Metadata signed with wrong key is rejected as malformed.', []),
         ('V3', 'test_msg_ethereum_clear_signing', 'test_tampered_method_returns_malformed',
          'Tampered method rejected', 'Modified method name in blob fails signature check.', []),
         ('V4', 'test_msg_ethereum_clear_signing', 'test_tampered_contract_returns_malformed',
          'Tampered contract rejected', 'Modified contract address fails signature check.', []),
         ('V5', 'test_msg_ethereum_clear_signing', 'test_no_metadata_then_sign_unchanged',
          'No metadata = blind sign path',
          'Without metadata, transaction goes through existing blind-sign path.',
          ['Blind sign warning']),
         ('V6', 'test_msg_ethereum_clear_signing', 'test_signature_verification',
          'Signature verification math', 'Unit test for the metadata blob signature algorithm.', []),
         ('V7', 'test_msg_ethereum_clear_signing', 'test_tampered_blob_fails_verification',
          'Tampered blob fails', 'Any byte change in the blob invalidates the signature.', []),
         ('V7a', 'test_msg_ethereum_clear_signing', 'test_empty_payload_returns_malformed',
          'Empty metadata payload rejected', 'A zero-length blob classifies MALFORMED, never VERIFIED.', []),
         ('V7b', 'test_msg_ethereum_clear_signing', 'test_truncated_payload_returns_malformed',
          'Truncated metadata payload rejected',
          'A blob cut short of the minimum structural size classifies MALFORMED.', []),
         ('V7c', 'test_msg_ethereum_clear_signing', 'test_extra_trailing_bytes_returns_malformed',
          'Trailing garbage bytes rejected',
          'A blob with extra bytes appended past its declared structure classifies MALFORMED — '
          'the parser cannot be tricked by appended data.', []),
         ('V7d', 'test_msg_ethereum_clear_signing', 'test_wrong_version_returns_malformed',
          'Unknown version byte rejected', 'A blob with a version byte the firmware does not '
          'recognize classifies MALFORMED rather than being guessed-parsed.', []),
         ('V7e', 'test_msg_ethereum_clear_signing', 'test_zero_signature_returns_malformed',
          'All-zero signature rejected', 'A blob with a zeroed signature field classifies '
          'MALFORMED — an attacker cannot skip signing by leaving the field blank.', []),
         ('V7f', 'test_msg_ethereum_clear_signing', 'test_empty_key_slot_returns_malformed',
          'Metadata against an empty key slot rejected',
          'A blob referencing a signer slot with no key loaded classifies MALFORMED.', []),
         ('V8', 'test_msg_ethereum_signtx', 'test_ethereum_blind_sign_allowed',
          'Blind sign permitted (AdvancedMode ON)',
          'Contract data with AdvancedMode enabled. Device allows signing. '
          'Blind-sign policy gating covered in 7.15.0+.',
          []),
         ('V9', 'test_msg_ethereum_clear_signing', 'test_binding_happy_path_signs_and_recovers',
          'Review an Aave V3 supply request',
          'The example describes a 10.5 DAI supply call. The test signs the transaction and '
          'recovers its signer from the transaction digest. F1 compares the ordinary screens before '
          'and after the session description is added.',
          ['warning', 'Call: supply', 'Contract', 'protocol: Aave V3', 'asset', 'amount: 10.5 DAI',
           'onBehalfOf', 'tx confirm']),
         ('V10', 'test_msg_ethereum_clear_signing', 'test_replay_rejected_when_digest_differs',
          'Replay reject (binding enforced)',
          'Metadata committed to tx A; signing tx B (same contract/selector/chain, different '
          'calldata) is refused at send_signature with "Metadata does not match signed transaction".',
          ['Verified screen then reject']),
         ('V11', 'test_msg_ethereum_clear_signing', 'test_advanced_mode_gate',
          'AdvancedMode blind-sign gate',
          'AdvancedMode OFF + unknown contract + no metadata is hard-rejected; ON signs; a '
          'natively-decoded ERC-20 transfer is unaffected.',
          ['Blind sign disabled (Blocked)']),
         ('V12', 'test_msg_ethereum_clear_signing', 'test_cancel_clears_metadata_not_reused',
          'Cancel clears metadata (no stale reuse)',
          'Cancelling the verified confirm clears the blob; a later matching tx is not silently '
          'signed with the stale metadata.',
          []),
         ('V13', 'test_msg_ethereum_clear_signing', 'test_load_required_before_verify',
          'An unloaded session signer cannot verify metadata',
          'This case checks the empty session slot. It expects MALFORMED before a signer is loaded.',
          []),
         ('V14', 'test_msg_ethereum_clear_signing', 'test_load_signer_cancel_refuses',
          'Load signer requires on-device consent',
          'Pressing reject on the LoadClearsignSigner confirm refuses the signer; the slot stays '
          'empty and metadata for it is MALFORMED.',
          ['Load clearsigner confirm']),
         ('V15', 'test_msg_ethereum_clear_signing', 'test_load_signer_invalid_pubkey_rejected',
          'Invalid signer key rejected',
          'Uncompressed, zero (empty-slot sentinel), and truncated pubkeys are refused before any '
          'confirm — a malicious host cannot install a bogus key.',
          []),
         ('V16', 'test_msg_ethereum_clear_signing', 'test_load_signer_bad_alias_rejected',
          'Signer alias sanitized',
          'Empty, oversized, control-char and format-specifier aliases are rejected — the alias '
          'is rendered on the warning screen, so it cannot carry a display-spoofing payload.',
          []),

         # ── ethereum signing-path guards (the blind-sign policy negative
         # half + the EIP-1559 type/fee/chain_id regression suite) ──
         ('VG1', 'test_msg_ethereum_signtx', 'test_ethereum_blind_sign_blocked',
          'Blind sign refused (AdvancedMode OFF)',
          'Unknown contract data with AdvancedMode disabled is hard-rejected before any confirm '
          'screen — the negative half of the V8 policy pair.',
          ['Blind signing disabled (Failure)']),
         ('VG2', 'test_msg_ethereum_signing_guards', 'test_eip1559_requires_chain_id',
          'EIP-1559 requires chain_id',
          'A type-2 tx with no chain_id would hash a garbage pre-image and recover the wrong '
          'signer; the device rejects it outright instead of signing an unbroadcastable tx.',
          []),
         ('VG3', 'test_msg_ethereum_signing_guards', 'test_eip1559_no_priority_fee_signs',
          'EIP-1559 zero priority fee signs correctly',
          'Regression test for the non-canonical-RLP wrong-signer bug: a type-2 tx with zero/'
          'absent priority fee must still hash and sign to the correct device address.',
          []),
         ('VG4', 'test_msg_ethereum_signing_guards', 'test_type2_without_max_fee_rejected',
          'Type-2 tx without max_fee_per_gas rejected',
          'The 0x02 envelope prefix comes from msg.type but the fee fields come from '
          'has_max_fee_per_gas, so a type-2 tx carrying only gas_price would hash a legacy '
          'fee into a 1559 field list. Refused, because a signature over a malformed field '
          'list is still a valid signature over SOMETHING.',
          []),
         ('VG5', 'test_msg_ethereum_signing_guards', 'test_legacy_with_max_fee_rejected',
          'Legacy tx with max_fee_per_gas rejected',
          'Mixing legacy gas_price semantics with EIP-1559 fee fields is refused rather than '
          'silently mis-hashed.',
          []),
         ('VG6', 'test_msg_ethereum_signing_guards',
          'test_contract_handler_streamed_calldata_signs_full_data',
          'Streamed calldata signs the full payload',
          'A contract-clear-sign handler must not confirm only the first chunk while signing '
          'unshown streamed bytes after it.',
          []),
     ] + [
         (tid, module, method, title, {
             'test_clearsign_safe_exectransaction': (
                 'The Safe execTransaction example uses CALL with zero value and empty '
                 'inner data. The test signs the outer transaction with a session '
                 'description. See SAFE for a populated inner transfer.'),
             'test_clearsign_erc4337_entrypoint_v0_7_handleops': (
                 'The ERC-4337 handleOps example contains one UserOperation with empty '
                 'inner callData. The description names the sender, nonce and beneficiary. '
                 'Review of a populated inner call requires separate evidence.'),
             'test_clearsign_erc20_approve_unlimited': (
                 'On builds with unlimited approval review, the device warns about '
                 'unlimited spending and signs after approval. The test checks refusal '
                 'on older builds without that capability.'),
         }.get(method, context), screens)
         for tid, module, method, title, context, screens in _V_CATALOG_TESTS
     ] + [
         ('V%d' % (17 + len(_V_CATALOG_TESTS)),
          'test_msg_ethereum_clear_signing', 'test_clearsign_batch_all_payloads',
          'Batch: sign + device-validate the whole catalog',
          'Signs every CLEARSIGN_FLOWS payload (%d real-world flows spanning DEX swaps, lending, '
          'staking, approvals/permits, NFTs, governance, bridges, and account abstraction — '
          'ERC-4337, EIP-7702, Safe multisig, Permit2, Uniswap V4) in one batch and has the '
          'device validate each: every blob returns VERIFIED, and the same blob with one '
          'tampered byte returns MALFORMED. Together with the frozen offline reference vectors '
          '(RFC 6979 deterministic — byte-identical blobs, sha256 snapshots in the test), this '
          'makes python-keepkey the complete signer reference: produce these bytes and the '
          'device accepts them; deviate by one byte and it refuses.' % (
              len(CLEARSIGN_FLOWS) if CLEARSIGN_FLOWS else 0),
          []),

         # ── v2 static schema (no online signer) ──────────────────────
         # v2 attests only the decode SCHEMA (no tx_hash, no arg values); the
         # DEVICE decodes the argument values from the calldata it signs. This
         # removes the per-tx online signer: the catalog is signed once, offline.
         # Offline format tests run every cycle; the on-device decode test is
         # gated to the release that ships v2 (METADATA_VERSION_SCHEMA).
         ('VS1', 'test_msg_ethereum_clear_signing', 'test_layout_has_no_tx_hash',
          'v2 schema blob carries no tx_hash / no values',
          'The v2 (static schema) blob attests only how to decode a curated '
          '(chainId, contract, selector): method + per-arg name/format (+ static '
          'decimals/symbol). It has NO committed tx_hash and NO argument values — '
          'so it can be signed ONCE, offline, and served from a CDN with no hot '
          'key. The device decodes the values itself from the calldata it signs.',
          []),
         ('VS2', 'test_msg_ethereum_clear_signing',
          'test_token_arg_carries_static_decimals_symbol_not_value',
          'v2 token arg = static decimals/symbol, value decoded on-device',
          'A TOKEN_AMOUNT arg encodes the token\'s static decimals + symbol (a '
          'property of the contract), but NOT the amount — the amount is decoded '
          'from the calldata word on-device, then rendered "1.5 USDC".',
          []),
         ('VS3', 'test_msg_ethereum_clear_signing', 'test_frozen_body_snapshot',
          'v2 wire format frozen vs firmware parser',
          'The canonical v2 body\'s length + sha256 are frozen, so the '
          'serializer can never drift from firmware\'s parse_v2_args() undetected '
          '— the same byte-parity discipline the v1 reference vectors use.',
          []),
         ('VS4', 'test_msg_ethereum_clear_signing', 'test_rejects_dynamic_format',
          'v2 scope: fixed-word types only',
          'v2 decodes fixed single ABI words (ADDRESS / AMOUNT / TOKEN_AMOUNT) — '
          'approve/transfer/transferFrom and fixed-arg calls. Dynamic types '
          '(string/bytes/arrays) are rejected by the serializer and fall to the '
          'blind-sign path on-device; a bounded dynamic decoder is future work.',
          []),
         ('VS5', 'test_msg_ethereum_clear_signing',
          'test_v2_transfer_decodes_signs_and_recovers',
          'v2 on-device: decode from calldata, sign, recover',
          'END-TO-END with AdvancedMode OFF: a v2 transfer() schema blob + a real '
          'transfer(to, amount) tx. The device decodes to/amount from the calldata '
          'and clear-signs; the signature recovers to this device\'s signer over '
          'the tx digest — so the who/what/why shown was bound to the exact tx, '
          'with no tx_hash. The offline format tests above pin the wire format '
          'the device decodes.',
          ['Clearsign warning', 'v2 decoded transfer to/amount', 'Sign transaction']),
         ('VS6', 'test_msg_ethereum_clear_signing',
          'test_v2_calldata_length_mismatch_falls_back_to_raw_review',
          'v2 decode-mismatch falls back to raw review (fail-closed)',
          'THE headline v2 security property: schema says 2 words, calldata carries 3. '
          'decode_v2_args\' structural completeness check fails, so the device does NOT '
          'clear-sign a decode that would not match what it is about to sign. With '
          'AdvancedMode ON it falls through to the ordinary unverified raw review, and '
          'the ordered OLED captures prove the decoded ClearSign display was not used.',
          ['Unverified transaction warning', 'Raw data review', 'Sign transaction']),
         ('VS7', 'test_msg_ethereum_clear_signing',
          'test_v2_unsupported_arg_format_returns_malformed',
          'v2 unsupported arg format rejected at blob load',
          'A hand-crafted v2 blob using an unsupported dynamic format (STRING) — the kind the '
          'Python serializer itself refuses to build — is independently rejected by the '
          'device\'s own parser as MALFORMED, before any calldata is even considered.',
          []),
     ]),

    ('G', 'Hive', '7.15.0',
     'Hive uses distinct owner, active, posting and memo keys. The transaction cases cover '
     'transfers, account authorities and selected Graphene operations. On builds with '
     'HiveSignMessage, G11 through G18 separately exercise message signing and refusal.',
     [
         'Transactions use the role authorized for each operation.',
         'The message cases check signatures for posting, active and memo keys.',
         'They also cover owner-key refusal, invalid paths, binary input and message size.',
         'A skipped message case gives no evidence about support on that build.',
     ],
     [
         ('G1', 'test_msg_hive', 'test_hive_get_public_key_active',
          'Derive active-role key',
          'Active-role key derives and returns an STM-prefixed key plus the 33-byte compressed '
          'raw pubkey (0x02/0x03 prefix).',
          []),
         ('G2', 'test_msg_hive', 'test_hive_get_public_keys_all_roles',
          'Derive all four role keys',
          'Owner, active, posting and memo keys all derive, are distinct, and STM-formatted. The '
          'bulk path agrees with the single-key path for the active role.',
          []),
         ('G3', 'test_msg_hive', 'test_hive_sign_transfer',
          'Sign Hive transfer',
          'Transfer (op 2) signs; the signature recovers to the active key. The device shows the '
          'recipient account and amount, and every serialized field (from/to/amount/asset/memo) '
          'is bound at its position so a rewritten recipient or amount fails.',
          ['Transfer amount + recipient']),
         ('G4', 'test_msg_hive', 'test_hive_sign_account_create',
          'Sign account-create attestation',
          'account_create (op 9) signs and recovers to the owner key — the attestation a Pioneer '
          'sponsor verifies before spending an account-creation token. Binds the four role '
          'authorities, creator, new-account name and fee at their exact positions.',
          ['Account-create confirm']),
         ('G5', 'test_msg_hive', 'test_hive_sign_account_update',
          'Sign account-update',
          'account_update (op 10) signs and recovers to the owner key; the replacement '
          'authorities are bound to their slots so updating the wrong authority fails.',
          ['Account-update confirm']),
         ('G6', 'test_msg_hive', 'test_hive_sign_transfer_max_memo_ok',
          'Max-length memo paged in full (boundary)',
          'A memo of exactly 440 bytes (the serialization limit) still signs, and the OLED '
          'pages the COMPLETE memo (MEMO 1/7..7/7) — nothing is truncated behind a '
          'benign-looking prefix.',
          ['Memo pages 1/7..7/7']),
         ('G7', 'test_msg_hive', 'test_hive_sign_transfer_rejects_long_memo',
          'Over-limit memo rejected',
          'A 441-byte memo fails with a specific "memo too long" error before any signing. '
          'Rejection happens before any confirm UI, so there is no OLED frame — the proof is '
          'the specific device error.',
          []),
         ('G8', 'test_msg_hive', 'test_hive_sign_transfer_rejects_foreign_path',
          'Foreign derivation paths rejected',
          'BIP-44 trees, wrong registry, unassigned roles and short paths are all refused for '
          'transaction signing — the SLIP-0048 fence.',
          []),
         ('G9', 'test_msg_hive', 'test_hive_sign_transfer_rejects_wrong_network',
          'Wrong network index rejected',
          'A path whose network index is not Hive (13\') must not sign.',
          []),
         ('G10', 'test_msg_hive', 'test_hive_sign_transfer_rejects_non_active_roles',
          'Transfer requires the active role',
          'Transfers signed under owner/posting/memo paths are refused; only active\' moves '
          'funds.',
          []),
         ('G11', 'test_msg_hive', 'test_hive_sign_message_posting',
          'Sign a Hive login challenge',
          'The test checks that the returned public key and the key recovered from the challenge '
          'signature both match the posting key for the requested path.',
          ['Signing-role screen', 'Message text']),
         ('G12', 'test_msg_hive', 'test_hive_sign_message_all_roles',
          'Message signing across roles',
          'Posting, active and memo roles may sign (owner\' is refused); each signature '
          'recovers to that role\'s distinct key.',
          ['Role + message screens']),
         ('G13', 'test_msg_hive', 'test_hive_sign_message_long_printable_ok',
          'Sign a long printable message',
          'The test recovers the posting key from the signature over all 300 bytes of printable '
          'text. Reviewing the page contents requires the captured screens.',
          ['Message pages']),
         ('G14', 'test_msg_hive', 'test_hive_sign_message_max_length_ok',
          'Sign a 1,024-byte message',
          'The test checks that a signature over the maximum length of printable text recovers the '
          'posting key.',
          ['1024-byte message paged']),
         ('G15', 'test_msg_hive', 'test_hive_sign_message_nonprintable_bytes',
          'Refuse nonprintable messages',
          'The test sends nonprintable inputs to HiveSignMessage and checks the refusal returned by '
          'the device.',
          []),
         ('G16', 'test_msg_hive', 'test_hive_sign_message_rejects_chain_id_prefix',
          'Chain-id-prefixed message refused',
          'A message that starts with the Hive mainnet chain identifier must be refused.',
          []),
         ('G17', 'test_msg_hive', 'test_hive_sign_message_rejects_oversize',
          'Oversize message refused',
          '1025 bytes must fail — the proto cap and the handler agree on 1024.',
          []),
         ('G18', 'test_msg_hive', 'test_hive_sign_message_rejects_bad_paths',
          'Message signing path fence',
          'Foreign trees, wrong network, unassigned roles, owner\' and short paths are all '
          'refused — the same SLIP-0048 fence as transactions.',
          []),
         ('G19', 'test_msg_hive', 'test_hive_sign_ops_vote',
          'Parsed vote operation',
          'The device re-parses the Graphene bytes and displays voter, author, permlink and '
          'weight from the exact bytes being signed — a host serializer bug can only produce a '
          'rejection, never a silent wrong-sign.',
          ['Vote op screens']),
         ('G20', 'test_msg_hive', 'test_hive_sign_ops_comment',
          'Parsed comment operation',
          'Comment title and body are user-controlled strings — both paged in full (72-char '
          'ASCII pages / complete hex for non-ASCII).',
          ['Comment fields paged']),
         ('G21', 'test_msg_hive', 'test_hive_sign_ops_custom_json_active',
          'Parsed custom_json (active)',
          'custom_json id and payload paged in full under the active role.',
          ['custom_json paged']),
         ('G22', 'test_msg_hive', 'test_hive_sign_ops_custom_json_posting',
          'Parsed custom_json (posting)',
          'Same shape under the posting role (the common dApp path).',
          []),
         ('G23', 'test_msg_hive', 'test_hive_sign_ops_downvote_and_default_chain_id',
          'Downvote + default chain id',
          'Negative weights display correctly and the default chain id binds the mainnet '
          'digest.',
          []),
         ('G24', 'test_msg_hive', 'test_hive_sign_ops_role_fences',
          'Ops role fences',
          'vote/comment sign under posting\'; custom_json under its declared auth; memo\' and '
          'owner\' never sign operations.',
          []),
         ('G25', 'test_msg_hive', 'test_hive_sign_ops_rejects_excluded_and_unknown_ops',
          'Unknown/excluded ops refused (no blind-sign)',
          'transfer-shaped and unrecognized operations inside SignOperations are refused — '
          'there is no blind-sign fallback for Graphene bytes the device cannot display.',
          []),
         ('G26', 'test_msg_hive', 'test_hive_sign_ops_rejects_malformed_structure',
          'Malformed Graphene structure refused',
          'Truncated fields, wrong op counts and trailing bytes are all parse failures, not '
          'sign-what-you-can.',
          []),
         ('G27', 'test_msg_hive', 'test_hive_sign_ops_rejects_oversize',
          'Oversize operations refused',
          'Payloads beyond the proto cap are refused before parsing.',
          []),
         ('G28', 'test_msg_hive', 'test_hive_sign_account_ops_reject_non_owner_roles',
          'Account authority ops require owner',
          'account_create / account_update sign only under the owner role.',
          []),
         # ── Phase 2/3 op table (fw #315) ────────────────────────────────
         # These ran green in the full suite from the day they landed, but had
         # no SECTIONS entry, so screenshot_filter() never selected them and
         # eleven newly clear-signed ops shipped with zero OLED proof. A
         # correct signature over bytes the user was shown something else for
         # is the exact failure the clear-sign table exists to prevent, so
         # every op that renders a confirm screen gets a non-empty hint.
         ('G29', 'test_msg_hive', 'test_hive_sign_ops_limit_order_create',
          'Internal market: limit_order_create',
          'The op that motivated phase 3 — a HIVE->HBD market swap. Both sides of the order '
          'are shown with their symbols pinned (a swapped symbol hides a ~2000x value '
          'difference behind an identical-looking number), and order id / fill-or-kill / '
          'expiry get their own screen so they cannot be crowded off the first.',
          ['Sell and receive amounts', 'Order terms screen']),
         ('G30', 'test_msg_hive', 'test_hive_sign_ops_limit_order_cancel',
          'Internal market: limit_order_cancel',
          'Cancelling names the order id and the owner. No recipient row is forged — the op '
          'acts on the signer\'s own book entry.',
          ['Cancel order screen']),
         ('G31', 'test_msg_hive', 'test_hive_sign_ops_active_tier_value_ops',
          'Active-tier value ops',
          'transfer_to_vesting, convert, transfer_to/from_savings, delegate_vesting_shares '
          'and withdraw_vesting all move or lock value, so all six sign only under active. '
          'Each renders its own amount + counterparty.',
          ['Power up', 'Convert', 'Savings deposit/withdraw', 'Delegation', 'Power down']),
         ('G32', 'test_msg_hive', 'test_hive_sign_ops_posting_tier_ops',
          'claim_reward_balance is posting tier',
          'Claiming is not spending, so it signs under posting. Three reward assets across '
          'two screens (the OLED body fits three rows; a fourth would be signed but never '
          'shown).',
          ['Claim rewards screens']),
         ('G33', 'test_msg_hive', 'test_hive_sign_ops_zero_amount_semantics',
          'Zero means something for two ops, nothing for the rest',
          '0 VESTS stops a power-down and removes a delegation — both legitimate, so zero is '
          'NOT rejected there and the screen must say which action it is. Everywhere else a '
          'zero amount is a no-op and refused.',
          ['Stop power down', 'Remove delegation']),
         ('G34', 'test_msg_hive', 'test_hive_sign_ops_asset_symbol_and_precision_pinned',
          'Asset symbol pinned to its protocol precision',
          'HIVE/HBD are 3-decimal, VESTS is 6. The parser refuses any other pairing: a wrong '
          'precision moves the decimal point on the confirmation screen relative to what the '
          'chain applies.',
          []),
         ('G35', 'test_msg_hive', 'test_hive_sign_ops_comment_options_binds_to_its_comment',
          'comment_options binds to its own comment',
          'Payout redirection is only accepted immediately after a comment op with the same '
          'author and permlink. Standing alone it could attach beneficiaries to a post the '
          'user published earlier and is not reviewing on this screen.',
          ['Payout options screens']),
         ('G36', 'test_msg_hive', 'test_hive_sign_ops_comment_options_beneficiary_rules',
          'Beneficiary ordering, uniqueness and total enforced on-device',
          # Scoped to exactly what the mapped test asserts. It covers three
          # rejections — unsorted, duplicate, and weights summing over 100%.
          # The extension-count cap, the 1-8 count bound and per-beneficiary
          # weight range are enforced by the parser but are NOT exercised here,
          # so the entry must not claim them.
          'Beneficiaries must be strictly ascending by account (which also makes them unique) '
          'and their weights must sum to no more than 10000 bp. Unsorted, duplicate and '
          'over-100% lists are each refused.',
          # Rejection-only: every case here is _assert_ops_fails, so the device
          # refuses before drawing anything and the capture would be three
          # frames of the idle home screen — a report entry that LOOKS like
          # visual proof and is not. The per-beneficiary confirm screens are
          # captured by G35, which actually signs a two-beneficiary payout.
          []),
         ('G37', 'test_msg_hive', 'test_hive_sign_ops_account_update2_is_rejected',
          'account_update2 is refused',
          'Any owner/active/posting authority or memo_key present is a hard reject, so a key '
          'change is never summarized as a profile-only update.',
          []),
         ('G38', 'test_msg_hive', 'test_hive_sign_ops_truncated_bodies_rejected',
          'Truncated op bodies refused',
          'A body cut short mid-field is a parse failure, not sign-what-you-can.',
          []),
     ]),

    ('S', 'Solana', '7.14.0',
     'Full Solana with Ed25519 (SLIP-10), base58 addresses, 37 instruction types across 7 '
     'programs. The 44-character address is displayed in full: the old 8-character truncation '
     'was a spoofing vector, because two addresses agreeing on their first eight base58 '
     'characters are cheap to grind.  The open gap this release closes is versioned (v0) '
     'transactions whose accounts live in an Address Lookup Table. The device cannot resolve a '
     'table it has never seen, so until now it routed them to the blind-sign gate (S24) and '
     'signed accounts it never showed. S26-S29 are KKSOLSW1: a loaded provider attests the '
     'resolved accounts, bound to sha256(raw_tx), and the device DISPLAYS them -- in addition '
     'to, never instead of, the review that already existed.',
     [
         'ADDRESS: m/44\'/501\'/0\' Ed25519 -> full 44-char base58 on OLED',
         'SIGN TX: Parse instructions -> per-instruction confirmation -> Ed25519 sign',
         'SIGN MESSAGE: Arbitrary bytes -> hex display -> Ed25519 sign',
     ],
     [
         ('S1', 'test_msg_solana_getaddress', 'test_solana_get_address',
          'Derive Solana address', 'Full 44-character base58 address displayed on OLED. No screen: the drawn address is test_solana_show_address (S3b).', []),
         ('S2', 'test_msg_solana_getaddress', 'test_solana_different_accounts',
          'Different account indices', 'Verifies different accounts produce different addresses.', []),
         ('S3', 'test_msg_solana_getaddress', 'test_solana_deterministic',
          'Deterministic derivation', 'Same path always produces same address.', []),
         ('S3b', 'test_msg_solana_getaddress', 'test_solana_show_address',
          'Show address on OLED', 'Full 44-char base58 address with QR code on OLED display.', ['Solana QR + 44-char address']),
         ('S4', 'test_msg_solana_signtx', 'test_solana_sign_system_transfer',
          'Sign SOL transfer', 'System::Transfer with full address + amount display.', ['SOL amount + address']),
         ('S5', 'test_msg_solana_signtx', 'test_solana_sign_message',
          'Sign Solana message', 'Arbitrary message signing with Ed25519 key. Requires AdvancedMode policy (no domain separation).', ['Message screen']),
         ('S6', 'test_msg_solana_signtx', 'test_solana_sign_empty_rejected',
          'Empty tx rejected', 'Zero-length transaction data is refused.', []),
         ('S7', 'test_msg_solana_signtx', 'test_solana_sign_deterministic',
          'Deterministic signing', 'Same tx always produces same signature.', []),
         ('S8', 'test_msg_solana_signtx', 'test_solana_sign_token_transfer',
          'Unchecked SPL Transfer requires AdvancedMode',
          'Unchecked Transfer (op 3) carries NO signed mint — the device cannot prove which '
          'token is moving, so it is forced through the AdvancedMode blind-sign gate (matching '
          'Trezor and Ledger, which both reject it). Only TransferChecked clear-signs.',
          ['Blind-sign gate']),
         ('S9', 'test_msg_solana_signtx', 'test_solana_sign_stake_delegate',
          'Stake delegate',
          'Delegate SOL to a validator for staking rewards. OLED shows delegate confirmation.',
          ['Delegate stake confirm']),
         ('S10', 'test_msg_solana_signtx', 'test_solana_sign_memo',
          'Memo instruction',
          'Attach memo text to transaction. OLED shows memo content.',
          ['Memo text']),
         ('S11', 'test_msg_solana_signtx', 'test_solana_sign_compute_budget_unit_price',
          'Compute budget unit price',
          'Set priority fee for transaction. OLED shows compute unit price.',
          ['Unit price']),
         ('S12', 'test_msg_solana_signtx', 'test_solana_sign_token_transfer_with_metadata',
          'Host metadata does NOT bypass the unchecked-transfer gate',
          'An unchecked Transfer accompanied by host SolanaTokenInfo still requires '
          'AdvancedMode: the mint is not part of the signed instruction, so the metadata is '
          'unauthenticated and must not make the tx look clear-signable.',
          ['Blind-sign gate']),
         ('S13', 'test_msg_solana_signtx', 'test_solana_sign_token_transfer_checked',
          'TransferChecked clear-signs with the mint on its own screen',
          'TransferChecked (op 12) binds the mint in the signed instruction bytes. The device '
          'shows "Token mint <full base58>" on a DEDICATED screen before the amount — the '
          'authenticated token identity cannot be pushed off-view by a host-controlled symbol '
          '— and decimals come from the signed instruction, never from the host. AdvancedMode '
          'stays OFF.',
          ['Token mint screen', 'Amount + symbol']),
         ('S14', 'test_msg_solana_signtx',
          'test_solana_sign_token_transfer_checked_attested_symbol',
          'Signed token definition: symbol attested by a loaded signer',
          'The token_info carries a secp256k1 attestation over (mint, decimals, symbol) by a '
          'signer loaded via LoadClearsignSigner — the same chain-agnostic trust anchor as EVM '
          'clear-sign metadata (KeepKey\'s open equivalent of Trezor\'s CoSi-signed token '
          'definitions). The device verifies it, requires the attested decimals to equal the '
          'signed instruction\'s, and adds a \'Token "USDC" signed by <alias> <fingerprint>\' '
          'screen. An invalid attestation rejects the symbol outright (never falls back to the '
          'claim).',
          ['Load signer consent', 'Token mint screen', 'Signed-by alias + fingerprint']),
         ('S15', 'test_msg_solana_signtx', 'test_solana_sign_token_approve',
          'Unchecked SPL Approve requires AdvancedMode',
          'Approve (op 4) hides the delegated token\'s mint — same gate as unchecked Transfer.',
          ['Blind-sign gate']),
         ('S16', 'test_msg_solana_signtx',
          'test_solana_sign_create_account_requires_advanced_mode',
          'CreateAccount requires AdvancedMode',
          'CreateAccount assigns the new account\'s owner program and space, which the screen '
          'does not fully disclose — gated rather than partially clear-signed.',
          ['Blind-sign gate']),
         ('S17', 'test_msg_solana_signtx',
          'test_solana_sign_set_authority_requires_advanced_mode',
          'SetAuthority requires AdvancedMode',
          'SetAuthority hands over control of a mint/account (including the undistinguishable '
          '"clear authority" case) — an account-takeover vector, gated.',
          ['Blind-sign gate']),
         ('S18', 'test_msg_solana_signtx', 'test_solana_sign_stake_authorize_clearsigns',
          'StakeAuthorize clear-signs role + new authority',
          'Shows the stake account, the role being reassigned (staker/withdrawer) and the full '
          'new authority address.',
          ['Role + new authority']),
         ('S19', 'test_msg_solana_signtx', 'test_solana_sign_stake_withdraw',
          'Stake withdraw shows the destination',
          'The withdrawal destination account is displayed in full — a host cannot silently '
          'redirect withdrawn SOL.',
          ['Withdraw + destination']),
         ('S20', 'test_msg_solana_signtx', 'test_solana_sign_stake_deactivate',
          'Stake deactivate shows the stake account',
          'The acted-on stake account is named on-screen.',
          ['Stake account']),
         ('S21', 'test_msg_solana_signtx', 'test_solana_sign_multi_instruction_2x_transfer',
          'Multi-instruction: each instruction confirmed',
          'Two transfers in one tx produce INSTR 1/2 and INSTR 2/2 screens — nothing rides '
          'along unconfirmed.',
          ['INSTR 1/2 + 2/2']),
         ('S22', 'test_msg_solana_signtx',
          'test_solana_sign_multi_instruction_transfer_and_memo',
          'Transfer + memo both shown',
          'A transfer with an attached memo instruction confirms both.',
          ['Transfer + memo screens']),
         ('S23', 'test_msg_solana_signtx', 'test_solana_sign_versioned_v0_static_verified',
          'Versioned (v0) tx with static keys clear-signs',
          'A v0-format tx whose accounts are all static parses and clear-signs like legacy.',
          ['v0 instruction screens']),
         ('S24', 'test_msg_solana_signtx', 'test_solana_sign_versioned_v0_opaque',
          'v0 with address-table lookups requires AdvancedMode',
          'Lookup-table accounts cannot be resolved on-device, so the tx routes to the '
          'blind-sign gate.',
          []),
         ('S25', 'test_msg_solana_signtx',
          'test_solana_sign_x402_zero_lut_usdc_payment',
          'x402 zero-LUT v0 USDC payment is hardware verified',
          'The sponsor pays fees while the KeepKey key authorizes TransferChecked. The device '
          'renders 0.002 USDC from firmware-owned mint metadata and shows the wallet '
          'when its derived token account matches the signed destination. The send prompt '
          'includes the full destination token account. The required x402 uniqueness memo is displayed; '
          'AdvancedMode stays OFF.',
          ['Compute budget', 'Known USDC mint', 'Token account derived for wallet',
           'Send 0.002 USDC to the destination token account', 'x402 memo']),
         # KKSOLSW1 -- the answer to S24. A v0 tx whose accounts live in a
         # lookup table cannot be resolved on-device, so today the device signs
         # accounts it never showed. These four are the additive invariant
         # (section F) restated for Solana, and R-4.1 of SRS-7.15. The
         # canonical 7.15 product includes this protocol work.
         ('S26', 'test_msg_solana_lut_attestation',
          'test_attested_accounts_are_shown_and_blind_sign_still_follows',
          'Attested lookup-table accounts are shown, and the blind-sign warning survives',
          'A loaded provider attests the resolved accounts over '
          '"KeepKeySolanaTxAccounts/1" || sha256(raw_tx) || count || keys. The device verifies '
          'through the same chain-agnostic anchor as every other runtime signer, then adds one '
          'identity screen and one screen per account IN FRONT of the existing flow. The '
          'assertion is exact and it is the whole point: the attested run shows '
          'len(base) + 1 + len(accounts) screens and its TAIL equals the baseline sequence '
          'exactly. More screens, never fewer.',
          ['Provider identity + NOT verified by KeepKey', 'Lookup account 1',
           'Lookup account 2', 'Existing blind-sign warning']),
         ('S27', 'test_msg_solana_lut_attestation',
          'test_bad_signature_degrades_to_todays_flow',
          'A signature that does not verify changes nothing',
          'The failure mode of a describer must be silence, not a refusal: a provider outage '
          'or a botched signature costs the user the extra screens and nothing else. The '
          'confirmation sequence is asserted EQUAL to the no-attestation baseline, and the '
          'transaction still signs.',
          []),
         ('S28', 'test_msg_solana_lut_attestation',
          'test_attestation_does_not_replay_onto_another_transaction',
          'An attestation cannot be replayed onto another transaction',
          'sha256(raw_tx) is inside the preimage, so an attestation is worthless anywhere but '
          'the transaction it was issued for. The test perturbs one byte of the lookup-table '
          'address and replays the signature: the device falls back to the baseline flow. '
          'Without this binding, a provider\'s single honest attestation could be reused to '
          'describe a transaction it never saw -- the accounts would be real, and the '
          'transaction spending them would not be.',
          []),
         ('S29', 'test_msg_solana_lut_attestation',
          'test_no_signer_loaded_means_no_extra_screens',
          'With no signer loaded a well-formed attestation is inert',
          'Trust is opt-in and per-session. A perfectly valid attestation from a provider the '
          'user never loaded verifies against nothing and renders nothing, which is the '
          'property that keeps sessions without a loaded provider safe.',
          []),
         # KKSOLSC1 v2, certified: the real SoltoshiDICE "Blackjack join" with the
         # schema and SDICE token definition the deployed ClearSign Worker signs.
         ('S30', 'test_msg_solana_schema_v2',
          'test_certified_soltoshi_join_reviews_every_screen',
          'Certified SoltoshiDICE join with AdvancedMode off',
          'This test checks the ordered review of a Blackjack join using signed definitions. It '
          'compares all 13 screens, including the selected seat between the revision and buy-in, '
          'and verifies the Ed25519 signature over the message. It exercises the schema v2 suite.',
          ['Summary: SoltoshiDICE Blackjack join',
           'Limits: also sends 0.002 SOL to session key', 'Limits: network fee bound',
           'Round 86', 'Revision 980', 'Seat 1', 'Buy-in 1000 SDICE + mint',
           'Session key', 'Expires in 1 h', 'Allowance 1000 SDICE + mint',
           'Max wager 1000 SDICE + mint', 'Described by / certified by KeepKey',
           'Sign this Solana transaction?']),
         ('S31', 'test_msg_solana_schema_v2',
          'test_certified_soltoshi_join_priority_fee_names_fee_payer',
          'Certified join with a priority fee raises the fee bound',
          'With a SetComputeUnitPrice added, the Limits fee screen of the same '
          'certified review raises its bound to include the priority fee: Network fee '
          'up to 0.000205000 SOL.',
          []),
         ('S32', 'test_msg_solana_schema_v2',
          'test_certified_soltoshi_join_untrusted_definition_shows_base_units',
          'Certified join without a valid token definition shows base units',
          'Without the SDICE definition, the three amounts read 1000000000 base units of '
          'mint with the full mint. A definition whose signature differs by one byte '
          'gives exactly the same screens, frame for frame. No symbol, and no scaling, '
          'comes from an unverified definition.',
          []),
         ('S33', 'test_msg_solana_schema_v2',
          'test_certified_soltoshi_join_ignores_blind_sign_policy',
          'Certified join is not a blind sign when AdvancedMode is on',
          'Turning AdvancedMode on leaves the certified review identical, frame for frame, '
          'and never adds the Blind Sign screen: the certificate, not the policy, decides '
          'how the transaction is shown.',
          []),
         ('S34', 'test_msg_solana_two_step', 'test_legacy_transfer',
          'Review a SOL transfer before refreshing its blockhash',
          'The signer and the recipient of 1.000000001 SOL appear during review. '
          'A final hold signs the refreshed legacy message. The signature fails '
          'verification against the original message and a repeated Finish is refused.',
          ['Transfer from', 'Send 1.000000001 SOL to recipient',
           'Sign reviewed Solana transaction?']),
         ('S35', 'test_msg_solana_two_step', 'test_v0_transfer',
          'Review a version 0 SOL transfer in two steps',
          'A v0 message with static accounts shows the same signer and amount. '
          'The Ed25519 signature verifies only for the refreshed message.',
          ['Transfer from', 'Send 1.000000001 SOL to recipient',
           'Sign reviewed Solana transaction?']),
         ('S36', 'test_msg_solana_two_step', 'test_certified_relay_deposit',
          'Refresh a certified Relay deposit with AdvancedMode off',
          'Review includes the network fee bound, 0.996374000 SOL, the vault '
          'and the certificate attribution. A final hold returns '
          'a signature for the refreshed deposit.',
          ['Relay Bridge', 'Network fee', 'Amount', 'Order 1/2', 'Order 2/2',
           'Vault', 'Certificate', 'Sign reviewed Solana transaction?']),
         ('S37', 'test_msg_solana_two_step', 'test_decline_then_review_again',
          'Decline either step and start a fresh review',
          'Declining the review or the final signature cancels the operation. '
          'A retry shows identical review screens and uses a new challenge.',
          []),
         ('S38', 'test_msg_solana_two_step', 'test_unchanged_blockhash_consumes_review',
          'Finish requires a new blockhash',
          'Reusing the initial blockhash consumes the challenge. A later refresh '
          'with the same challenge is also refused.',
          []),
         ('S39', 'test_msg_solana_two_step', 'test_changed_amount_consumes_review',
          'The refreshed transfer must keep the reviewed amount',
          'Changing the transfer by one lamport during refresh is refused before '
          'confirmation and consumes the challenge.',
          []),
         ('S40', 'test_msg_solana_two_step', 'test_feature_poll_cancels_review',
          'A feature poll ends the pending review',
          'GetFeatures between review and refresh invalidates the challenge. '
          'Finish then fails without a signing prompt.',
          []),
         ('S41', 'test_msg_solana_two_step', 'test_near_sol_order_refuses_certified_review',
          'A Solana 1Click order refuses a certified review',
          'With a Solana NEAR 1Click order loaded, a certified Solana review is refused with the '
          'NEAR 1CLICK REFUSED page and reply. An Ethereum order leaves the review and its '
          'signature alone.',
          []),
     ]),

    ('T', 'TRON', '7.14.0',
     'Full 7.17 recognizes supported TRON transfers and approvals. Separate TRC-20 tests check a '
     'known USDT transfer and a warning for an unknown contract. The raw TRC-10 example below uses '
     'blind signing.',
     [
         'For the known transfer, the device shows 1.5 USDT and the recipient, then the fee limit.',
         'For an unknown token, the warning precedes the contract, recipient and base units.',
         'T6 through T9 cover USDT approvals, staking and witness votes on 7.17.',
     ],
     [
         ('T1', 'test_msg_tron_getaddress', 'test_tron_get_address',
          'Derive TRON address', 'Full 34-character base58 address. No screen: the drawn address is test_tron_show_address (T3b).', []),
         ('T2', 'test_msg_tron_getaddress', 'test_tron_different_accounts',
          'Different accounts', 'Different indices produce different addresses.', []),
         ('T3', 'test_msg_tron_getaddress', 'test_tron_deterministic',
          'Deterministic derivation', 'Same path always produces same address.', []),
         ('T3b', 'test_msg_tron_getaddress', 'test_tron_show_address',
          'Show address on OLED', 'Full 34-char Base58Check TRON address with QR code.', ['TRON QR + 34-char address']),
         ('T4', 'test_msg_tron_signtx', 'test_tron_sign_transfer_legacy_raw_data',
          'Blind signing for a raw TRC-10 request',
          'The test enables AdvancedMode and sends a serialized TRC-10 transfer. It checks for '
          'a 65-byte signature. That check cannot establish that a payment amount or recipient '
          'was verified.', ['TRON blind sign']),
         ('T5', 'test_msg_tron_signtx', 'test_tron_sign_missing_fields_rejected',
          'Missing fields rejected', 'Incomplete transaction data is refused.', []),
         ('T6', 'test_msg_tron_signtx', 'test_tron_usdt_unlimited_approve_names_spender',
          'USDT unlimited approve (7.17)',
          'Real mainnet approve(spender, 2^256-1) on USDT. AdvancedMode off: the device names the '
          'full spender and says UNLIMITED, then the energy fee limit.',
          ['UNLIMITED approval', 'Energy fee limit']),
         ('T7', 'test_msg_tron_signtx', 'test_tron_usdt_approve_shows_amount',
          'USDT approve with an amount (7.17)',
          'Real mainnet approve of 100 USDT whose address word carries the 0x41 prefix. Spender and '
          'amount are shown in USDT units.',
          ['TRC-20 Approve', 'Energy fee limit']),
         ('T8', 'test_msg_tron_signtx', 'test_tron_freeze_v2',
          'Stake 2.0 freeze (7.17)',
          'Real mainnet FreezeBalanceV2: amount in TRX and the resource (ENERGY).',
          ['TRON Stake']),
         ('T9', 'test_msg_tron_signtx', 'test_tron_vote_witness',
          'Vote for SRs (7.17)',
          'Real mainnet VoteWitness with three votes: a summary that it replaces current votes, '
          'then one screen per SR with its full address and vote count.',
          ['TRON Vote', 'Vote 1/3', 'Vote 2/3', 'Vote 3/3']),
     ]),

    ('N', 'TON', '7.14.0',
     'Full 7.17 can verify a supported WalletV4R2 transfer by rebuilding the signing cell and '
     'checking its 32-byte hash. Separate tests verify a transfer and reject a changed amount, a '
     'changed recipient and a missing sequence number.',
     [
         'The verified example checks transfer details on screen and the Ed25519 signature.',
         'N4 through N6 use 64-byte raw inputs with AdvancedMode enabled.',
         'These blind examples check the signature response only. Supplied details are unverified.',
     ],
     [
         ('N1', 'test_msg_ton_getaddress', 'test_ton_get_address',
          'Derive TON address', 'Full 48-character base64url address. No screen: the drawn address is test_ton_show_address (N2b).', []),
         ('N2', 'test_msg_ton_getaddress', 'test_ton_different_accounts',
          'Different accounts', 'Different indices produce different addresses.', []),
         ('N2b', 'test_msg_ton_getaddress', 'test_ton_show_address',
          'Show address on OLED', 'Full 48-char base64url TON address with QR code.', ['TON QR + 48-char address']),
         ('N3', 'test_msg_ton_getaddress', 'test_ton_address_format',
          'Address format validation', 'Bounceable/non-bounceable format check.', []),
         ('N4', 'test_msg_ton_signtx', 'test_ton_sign_structured',
          'Blind request with transfer fields',
          'The request includes an amount and destination alongside 64 raw bytes. The test '
          'checks for a nonzero 64-byte signature. It makes no assertion about display of the '
          'supplied fields.', ['TON blind signing']),
         ('N5', 'test_msg_ton_signtx', 'test_ton_sign_with_memo',
          'Blind request with a memo',
          'The request includes a memo alongside 64 raw bytes. The test checks the signature '
          'length only. It does not establish that the device displayed or verified the memo.', ['TON blind signing']),
         ('N6', 'test_msg_ton_signtx', 'test_ton_sign_legacy_raw_tx',
          'Blind request with raw bytes only',
          'The test submits 64 raw bytes without transfer fields and checks that the returned '
          'signature is 64 bytes long.', ['Blind warning']),
         ('N7', 'test_msg_ton_signtx', 'test_ton_sign_missing_fields_rejected',
          'Missing fields rejected',
          'The test sends a destination without the required transaction bytes and expects '
          'refusal.', []),
     ]),

    ('Y', 'Zcash Transparent', '7.0.0',
     'Transparent Zcash transfers use the Bitcoin-style signing path with Zcash network parameters. '
     'These examples cover transparent outputs and fees. Section Z covers shielded transactions '
     'separately.',
     [
         'INPUT: TxInputType over the Zcash coin (t-address, SECP256K1)',
         'METADATA: version_group_id + branch_id for the target upgrade',
         'CONFIRM: amount + destination on the OLED, then sign each input',
         'FEE GUARD: an implausibly high fee triggers a confirmation prompt',
     ],
     [
         ('Y1', 'test_msg_signtx_zcash', 'test_transparent_one_one',
          'Transparent 1-in 1-out',
          'Sign a standard transparent Zcash spend; the device shows the amount and destination '
          't-address before producing a signature over the overwinter sighash.',
          ['Zcash send confirm']),
         ('Y2', 'test_msg_signtx_zcash', 'test_transparent_one_one_fee_too_high',
          'High-fee guard',
          'An implausibly high fee triggers the FeeOverThreshold confirmation before signing.',
          []),
         ('Y3', 'test_msg_signtx_zcash', 'test_shieldedIn_one_one_fee_1',
          'Transparent spend (fee scenario 1)',
          'Despite the legacy method name, this signs a transparent input/output over the same '
          'overwinter path (no Orchard).',
          []),
         ('Y4', 'test_msg_signtx_zcash', 'test_shieldedIn_one_one_fee_2',
          'Transparent spend (fee scenario 2)',
          'Second transparent fee scenario over the overwinter path.',
          []),
     ]),

    ('Z', 'Zcash Shielded (Orchard)', '7.14.0',
     'The shielded Zcash tests cover viewing keys, unified addresses and partially created Zcash '
     'transactions (PCZTs). These examples use a mixture of client simulations and firmware '
     'requests. A firmware response from an emulator gives no evidence of physical device behavior.',
     [
         'Viewing key export and address display use a wallet seed fingerprint.',
         'Z15 through Z21 check the Python client with scripted responses.',
         'Z22 through Z26 exercise firmware review or checks for the selected shielded pool.',
         'Z27 is a separate multisig input check outside the shielded transaction path.',
     ],
     [
         ('Z1', 'test_msg_zcash_orchard', 'test_fvk_reference_vectors',
          'FVK reference vectors', 'FVK output matches known test vectors. No screen: reference-vector arithmetic, compared in memory.', []),
         ('Z2', 'test_msg_zcash_orchard', 'test_fvk_field_ranges',
          'FVK field ranges', 'ak, nk, rivk are within valid Pallas curve ranges.', []),
         ('Z3', 'test_msg_zcash_orchard', 'test_fvk_consistency_across_calls',
          'FVK deterministic', 'Same account always produces same FVK.', []),
         ('Z4', 'test_msg_zcash_orchard', 'test_fvk_different_accounts',
          'FVK different accounts', 'Different accounts produce different FVKs.', []),
         ('Z5', 'test_msg_zcash_orchard', 'test_fvk_abandon_mnemonic',
          'FVK abandon-mnemonic vector',
          'FVK derivation matches the Orchard reference vector for the standard abandon mnemonic.',
          []),
         ('Z6', 'test_msg_zcash_display_address', 'test_zcash_display_address_basic',
          'Display unified address',
          'Device derives its OWN Orchard unified address (u1...) from the ZIP-32 path, shows it '
          'on the OLED for confirmation, and returns it with the device seed fingerprint. The host '
          'does not supply the address — this defends against a compromised host showing a fake UA.',
          ['Unified address (u1...)']),
         ('Z7', 'test_msg_zcash_display_address', 'test_zcash_display_address_bad_path_rejected',
          'Reject malformed address path',
          'A path that is neither m/32\'/133\'/account\' nor an explicit account is rejected with a '
          'SyntaxError, so no wrong-account address is ever derived silently.',
          []),
         ('Z8', 'test_msg_zcash_seed_fingerprint', 'test_get_orchard_fvk_returns_seed_fingerprint',
          'FVK carries seed fingerprint',
          'ZcashGetOrchardFVK returns a 32-byte ZIP-32 §6.1 seed fingerprint alongside the FVK.',
          []),
         ('Z9', 'test_msg_zcash_seed_fingerprint', 'test_fingerprint_stable_across_accounts',
          'Fingerprint bound to seed not account',
          'The seed fingerprint is identical across account indices — it identifies the device seed.',
          []),
         ('Z10', 'test_msg_zcash_seed_fingerprint', 'test_display_address_helper_accepts_matching_fingerprint',
          'Address display accepts matching fingerprint',
          'When the host supplies expected_seed_fingerprint and it matches, the device derives and '
          'displays the address and echoes the fingerprint.',
          ['Unified address (u1...)']),
         ('Z11', 'test_msg_zcash_seed_fingerprint', 'test_display_address_helper_rejects_wrong_fingerprint',
          'Address display rejects wrong fingerprint',
          'A mismatched expected_seed_fingerprint is rejected before any derivation — the host '
          'cannot get an attestation from the wrong device.',
          []),
         ('Z12', 'test_msg_zcash_seed_fingerprint', 'test_display_address_helper_backward_compat',
          'Address display without fingerprint',
          'Omitting expected_seed_fingerprint still works; the device populates the fingerprint on '
          'the response regardless.',
          []),
         ('Z13', 'test_msg_zcash_seed_fingerprint', 'test_device_fingerprint_matches_python_helper',
          'Fingerprint matches host computation',
          'The device-derived fingerprint equals calculate_seed_fingerprint(seed) — firmware C and '
          'the python helper agree byte-for-byte for the all-all-all seed.',
          []),
         ('Z14', 'test_msg_zcash_seed_fingerprint', 'test_sign_pczt_helper_rejects_wrong_fingerprint',
          'PCZT signing rejects wrong fingerprint',
          'A wrong expected_seed_fingerprint on a PCZT signing request is rejected before any '
          'signing crypto runs.',
          []),
         ('Z15', 'test_msg_zcash_sign_pczt',
          'test_all_dummy_shield_streams_outputs_inputs_and_no_orchard_sigs',
          'Shield streams dummy actions without device signatures',
          'The client streams transparent inputs/outputs and both dummy Orchard actions, preserves '
          'their finalized PCZT signatures, and expects no compact device Orchard signatures.',
          []),
         ('Z16', 'test_msg_zcash_sign_pczt',
          'test_mixed_deshield_returns_only_real_spend_signature',
          'Deshield returns only real-spend signatures',
          'A mixed real/dummy Orchard action set returns one compact signature for the real spend.',
          []),
         ('Z17', 'test_msg_zcash_sign_pczt',
          'test_private_send_preserves_compact_real_spend_order',
          'Private send preserves real-spend signature order',
          'The client sends a mixture of real and dummy actions to a scripted transport and checks '
          'signature ordering for the real spends. Z22 exercises firmware review separately.',
          []),
         ('Z18', 'test_msg_zcash_sign_pczt',
          'test_missing_is_spend_is_rejected_before_device_call',
          'Missing spend classification rejected',
          'Every action must explicitly declare is_spend before any device call is made.',
          []),
         ('Z19', 'test_msg_zcash_sign_pczt',
          'test_host_transparent_sighash_is_rejected_before_device_call',
          'Host transparent sighash rejected',
          'The client refuses a host-provided transparent sighash instead of forwarding it as '
          'trusted device input.',
          []),
         ('Z20', 'test_msg_zcash_sign_pczt',
          'test_signature_count_must_match_real_spends',
          'Signature count bound to real spends',
          'The returned compact signature count must equal the number of real-spend actions.',
          []),
         ('Z21', 'test_msg_zcash_sign_pczt',
          'test_duplicate_action_request_is_rejected',
          'Duplicate action requests rejected',
          'A repeated device request for the same action index aborts the streaming session.',
          []),
         ('Z22', 'test_msg_zcash_sign_pczt_device',
          'test_shielded_output_review_is_two_screens',
          'Review the amount, recipient and memo',
          'The firmware test sends a shielded transaction built from a known note. It checks three '
          'output confirmations in order, covering the amount, the complete recipient address and '
          'the memo. In CI the emulator handles these requests.',
          ['Shielded amount review', 'Shielded recipient address', 'Shielded memo review']),
         ('Z23', 'test_msg_zcash_sign_pczt_device',
          'test_note_commitment_binds_the_recipient',
          'Reject a changed recipient',
          'The note commitment no longer matches when the test changes one bit of the recipient. '
          'Signing must fail.',
          []),
         ('Z24', 'test_msg_zcash_sign_pczt_device',
          'test_pool_selection_is_honoured',
          'Reject an Orchard commitment for Ironwood',
          'A commitment created for the Orchard pool fails verification when the request selects '
          'Ironwood. Z25 checks the corresponding valid input.',
          []),
         ('Z25', 'test_msg_zcash_sign_pczt_device',
          'test_ironwood_note_is_accepted',
          'Accept an Ironwood commitment',
          'With the same note and a matching Ironwood commitment, the request succeeds.',
          []),
         ('Z26', 'test_msg_zcash_sign_pczt_device',
          'test_ironwood_rejects_a_non_empty_orchard_bundle',
          'Refuse an unexpected Orchard bundle',
          'For a version 6 transaction with Ironwood actions, the test expects rejection when the '
          'supplied Orchard digest describes a nonempty bundle.',
          []),
         ('Z27', 'test_multisig',
          'test_oversized_signature_is_rejected',
          'Refuse an oversized multisig signature',
          'This separate Bitcoin multisig test checks refusal of a signature above the accepted '
          'length.',
          []),
     ]),

    ('D', 'BIP-85 Child Derivation', '7.14.0',
     'BIP-85 derives a child backup from the master seed and a chosen index. The device displays '
     'the words privately. The protocol tests check success or refusal. A separate native test '
     'compares the child words with published vectors.',
     [
         'Fsm.Bip85DerivationMatchesPublishedVectors checks 12, 18 and 24 words at index 0.',
         'D4 and D5 check request handling. The response contains no child words to compare.',
     ],
     [
         ('D1', 'test_msg_bip85', 'test_bip85_12word_flow',
          'Derive 12-word child',
          'The test requests 12 words at index 0 and checks for success. Private backup pages are '
          'intentionally excluded from the screen captures.',
          ['Derivation params']),
         ('D2', 'test_msg_bip85', 'test_bip85_24word_flow',
          'Derive 24-word child',
          'The test requests 24 words at index 0 and checks for success.', []),
         ('D3', 'test_msg_bip85', 'test_bip85_18word_flow',
          'Derive 18-word child',
          'The test requests 18 words at index 0 and checks for success.', []),
         ('D4', 'test_msg_bip85', 'test_bip85_different_indices_different_flows',
          'Request two different indexes',
          'The test requests 12 words at indexes 0 and 1 and checks that both requests succeed.', []),
         ('D5', 'test_msg_bip85', 'test_bip85_deterministic_flow',
          'Repeat the same request',
          'The test requests 12 words at index 0 twice and checks that both requests succeed.', []),
         ('D6', 'test_msg_bip85', 'test_bip85_invalid_word_count',
          'Invalid count rejected',
          'A request for 15 words must fail with an error identifying the word count.', []),
     ]),
    ('Q', 'Display Disclosure - What Is Shown Is What Is Signed', '7.14.2',
     'The single property behind every display/sign divergence found in the 7.14.2 audit: two '
     'requests whose SIGNED BYTES differ must not produce IDENTICAL screens. If two payloads render '
     'the same pixels, whatever separates them was invisible when the user approved, and the '
     'signature covers the difference. A failure here means a host can show one thing and have '
     'another signed - the exact class the OLED exists to prevent.',
     [
         'ASSERTED DIFFERENTIALLY: DebugLinkState.layout is the framebuffer, not text, so these',
         'compare screen sequences. That assumes nothing about wording, fonts or truncation',
         'strategy, so it survives copy changes and cannot be satisfied by a plausible-looking screen.',
         '',
         'EACH CASE PUTS THE DIFFERENCE WHERE AN IMPLEMENTATION STOPS LOOKING:',
         '- past an embedded NUL: a protobuf bytes field is not a C string; "%s" stops, the signature does not',
         '- past whitespace padding: a leading space costs no pixels once wrapped, so a padded body measures as fitting',
         '- past one screenful: a truncating renderer drops the tail instead of paging it',
         '- behind newlines: exercises the row counter rather than the character count',
         '',
         'REFUSAL COUNTS AS A PASS. Declining to sign what it cannot display honestly satisfies',
         'the property; the failure under test is signing it while looking identical to the benign case.',
     ],
     [
         ('Q1', 'test_msg_display_disclosure', 'test_bytes_past_an_embedded_nul_are_disclosed',
          'Bytes after a NUL are shown',
          'A protobuf bytes field is not a NUL-terminated string. Rendering it with "%s" stops at the '
          'first NUL while the signature covers message.size bytes, so a payload like '
          '"benign login\\0 AND APPROVE TRANSFER" displays only the benign prefix. This asserts the '
          'two payloads do not present identically.',
          ['Message screen, plain', 'Message screen, NUL-suffixed']),
         ('Q2', 'test_msg_display_disclosure', 'test_bytes_past_whitespace_padding_are_disclosed',
          'Whitespace cannot hide signed text',
          'Whitespace is the cheapest way to push content out of view: a leading space costs zero '
          'pixels once a line has wrapped, so padding can make an over-long body measure as fitting '
          'while the tail is neither shown nor dropped from the signature.',
          ['Message screen, short', 'Message screen, padded']),
         ('Q3', 'test_msg_display_disclosure', 'test_bytes_past_the_first_screen_are_disclosed',
          'Content beyond one screen is not silently dropped',
          'Whether the device pages the remainder, states how much is hidden, or refuses is not '
          'asserted - only that a long payload with a distinct tail does not look identical to a '
          'short one.',
          ['Message screen, fits', 'Message screen, overlong']),
         ('Q4', 'test_msg_display_disclosure', 'test_newline_padding_does_not_collapse_the_screen',
          'Line counting cannot be overflowed',
          'Line counting is a security boundary once it gates a truncation warning. A body carrying '
          'many newlines exercises the row counter rather than the character count; if that counter '
          'wraps, an arbitrarily long body reports as fitting.',
          ['Message screen, one line', 'Message screen, newline-padded']),
         ('Q5', 'test_msg_display_disclosure', 'test_signing_shows_at_least_one_screen',
          'Guard: the comparisons are not vacuous',
          'Every other test in this section compares screen sequences. A flow that produced no '
          'ButtonRequest would make two payloads compare equal as empty tuples and pass while showing '
          'the user nothing. This asserts at least one non-blank screen is actually displayed.',
          ['Control message screen']),
     ]),
    ('F', 'Session descriptions and ordinary review', '7.15.0',
     'The tests load a signer for the session and compare two reviews of the same Aave transaction. '
     'The description can add screens. Every ordinary frame must remain in order at the end of the '
     'review.',
     [
         'F1 and F2 compare the final display frames with the ordinary review byte for byte.',
         'F3 checks the fallback when the supplied description fails verification.',
         'F4 and F5 exercise the four session signer slots with and without a loaded key.',
         'Separate authorized definitions can replace covered fields in Full 7.17.',
     ],
     [
         ('F1', 'test_msg_ethereum_clearsign_additive',
          'test_successful_decode_still_runs_the_raw_review',
          'Keep the ordinary review after decoding',
          'After adding the session description, the test compares the final display frames with '
          'the original approval sequence and checks the transaction signer.',
          ['Identity screen naming the loaded signer and its fingerprint',
           'Decoded argument screens (protocol / asset / amount / onBehalfOf)',
           'Raw contract data screen, unchanged from the baseline',
           'Fee screen']),
         ('F2', 'test_msg_ethereum_clearsign_additive',
          'test_v2_schema_decode_still_runs_the_raw_review',
          'Keep the ordinary review with a schema',
          'The device decodes the Aave call using the supplied schema. The test compares the final '
          'frames with the review of the same call without the schema.',
          ['Decoded screens with values read from the calldata being signed (amount: 10.5 DAI)',
           'Raw contract data screen, unchanged from the baseline',
           'Fee screen']),
         ('F3', 'test_msg_ethereum_clearsign_additive',
          'test_failed_signature_falls_back_to_the_unverified_review',
          'Fall back after a failed metadata check',
          'The test changes one byte of the description. With AdvancedMode enabled, the review must '
          'match the ordinary review of the same transaction, frame for frame.',
          ['Amount/recipient screen identical to the no-metadata baseline',
           'Raw contract data screen identical to the no-metadata baseline',
           'Fee screen identical to the no-metadata baseline']),
         ('F4', 'test_msg_ethereum_clearsign_additive',
          'test_no_runtime_slot_can_reach_the_suppression_branch',
          'Check all four session signer slots',
          'The test repeats the review with a signer loaded in each slot and compares the final '
          'frames with the baseline.',
          ['Identity screen for each loaded slot',
           'Raw contract data screen after every slot\'s decode']),
         ('F5', 'test_msg_ethereum_clearsign_additive',
          'test_no_slot_verifies_without_a_runtime_load',
          'Reject metadata for an empty signer slot',
          'With no session signer loaded, the device must classify the test description as '
          'malformed for each of the four slots. This check applies to session keys only.',
          []),
     ]),
    ('AB', 'Certified Contacts - The User\'s Own Address Book', '7.15.0',
     'The owner reviews contact names, networks and addresses on the device. The host stores the '
     'list and presents a proof with a later payment. A valid proof lets the device show the '
     'approved name alongside the recipient address. Approving a contact gives no authority to '
     'describe a contract call.',
     [
         'RULE: a name is shown only for an address the user approved on this device under that',
         'name, on that network, and the full address is always shown as well.',
         '',
         '- Certify: one summary screen, then a name screen and an address screen for EVERY contact.',
         '  The device signs only the 46-byte commitment, never bytes it did not parse and show.',
         '- Send:    "Send <amount> to <name>", then "Contact Address" with the full address.',
         '- Shown for a plain send or a transfer of a known token. Never for an approval, a contract',
         '  call, an unknown token, or when a contract description is loaded.',
         '- A proof that fails, or is for another address or network, changes nothing: the review',
         '  is the ordinary one, frame count included.',
         '',
         'KNOWN LIMIT: the device keeps no state, so a contact certified once stays provable for that',
         'seed. Removing a contact in the host does not revoke the earlier certification.',
         '',
         'The request, the commitment and the proof are built in the test from the format alone,',
         'and the device signature is checked with python-ecdsa.',
     ],
     [
         ('AB1', 'test_msg_ethereum_certified_contacts',
          'test_certifying_shows_every_contact_and_signs_only_the_commitment',
          'Every contact is reviewed before anything is signed',
          'Three contacts on two networks are certified with AdvancedMode off. The device shows a '
          'summary with the count and revision, then each contact\'s name with its network and, on '
          'its own screen, the full address. The signature it returns verifies, with an independent '
          'library, over the commitment the test computed itself.',
          ['Address Book: Approve 3 contacts? Revision 7',
           'Certify Contact: Alice / eip155:1',
           'Destination: Alice\'s full address',
           'Certify Contact: Bob at the bank / eip155:8453',
           'Destination: Bob\'s full address',
           'Certify Contact: Carol / eip155:1',
           'Destination: Carol\'s full address']),
         ('AB2', 'test_msg_ethereum_certified_contacts',
          'test_a_send_to_a_contact_names_it_and_still_shows_the_address',
          'A send to a contact names it, then shows the full address',
          'The same 1 ETH send is signed three times. Without a proof the send screen shows the '
          'address. With Alice\'s proof it reads "Send 1 ETH to Alice" and one extra screen follows '
          'with her full address, so the review is the baseline plus one screen. The third send, '
          'with no new proof, is the baseline again: one proof names one send.',
          ['Send 1 ETH to the full address (baseline)',
           'Send 1 ETH to Alice',
           'Contact Address: the full address']),
         ('AB3', 'test_msg_ethereum_certified_contacts',
          'test_a_known_token_transfer_names_the_recipient',
          'A token transfer names the recipient, not the token contract',
          'A USDC transfer to Alice. The label applies to the recipient inside the transfer call; '
          'the token contract is what the device already knows.',
          ['Send 0.000001 USDC to Alice',
           'Contact Address: the full address']),
         ('AB4', 'test_msg_ethereum_certified_contacts',
          'test_a_proof_names_only_its_own_address_and_network',
          'A proof is for one address on one network',
          'Carol\'s proof on a send to Alice names nobody. Bob is a contact on Base only, so a send '
          'to his address on Ethereum shows the address.',
          ['Send 1 ETH to the full address, with another contact\'s proof loaded',
           'Send 1 ETH to Bob\'s full address on a network he was not certified for']),
         ('AB5', 'test_msg_ethereum_certified_contacts',
          'test_an_altered_proof_is_refused_and_the_send_is_unchanged',
          'An altered proof is refused and the send is the ordinary one',
          'Four alterations: one letter of the label, the address, one bit of the signature, and a '
          'proof computed over a different list. Each is answered "Invalid contact" and the send '
          'that follows has the baseline number of screens and no name.',
          ['Send 1 ETH to the full address after a refused proof']),
         ('AB6', 'test_msg_ethereum_certified_contacts',
          'test_a_book_the_device_cannot_vouch_for_is_refused_unreviewed',
          'A list the device could not stand behind is refused before any screen',
          'One address under two names, one name on two addresses, a label ending in a space, a '
          'label padded to push text onto another line, and a non-EVM network. Each is refused with '
          '"Invalid address book" and no confirmation is ever requested, so the empty screenshot '
          'list is the assertion.',
          []),
     ]),
    ('SAFE', 'Authenticated Safe typed calls', '7.17.0',
     'On builds with authenticated Safe typed calls, these tests check the transfer inside an owner '
     'approval, refusal of missing metadata and refusal to label a delegatecall as an ordinary '
     'transfer.',
     [
         'The EIP-712 digest covers the original Safe transaction.',
         'These examples are separate from the nested Safe suite. Check its status independently.',
     ],
     [
         ('SAFE1', 'test_msg_ethereum_erc7730_safe',
          'test_transfer_uses_signed_inner_metadata_and_signs_the_same_digest',
          'Inner transfer amount and recipient', 'Checks the displayed transfer and compares its signature to the ordinary Safe review.',
          ['Inner action', 'Recipient and amount']),
         ('SAFE2', 'test_msg_ethereum_erc7730_safe', 'test_missing_inner_metadata_refuses_before_signing',
          'Missing inner definition', 'The device refuses the unresolved inner call before signing.', []),
         ('SAFE3', 'test_msg_ethereum_erc7730_safe', 'test_delegatecall_cannot_claim_the_callees_normal_action',
          'Delegatecall refusal', 'The device refuses to describe a delegatecall as a normal transfer.', []),
     ]),
    ('XMR', 'Monero wallet', '7.15.0',
     'Sharing a Monero private view key lets the computer see incoming payments across networks and '
     'subaddresses at the same wallet path. The key cannot spend funds. Each export requires a new '
     'approval.',
     [
         'XMR2 checks the warning followed by the full selected address.',
         'Separate tests check repeat requests and cancellation during export.',
         'XMR4 and XMR5 scan both outputs using public test wallets.',
         'Fresh transaction verification by Monero Core requires a separate verifier.',
         'Check test_core_verifies_fresh_streamed_transactions for that result.',
     ],
     [
         ('XMR1', 'test_msg_monero_getaddress', 'test_shows_the_full_address',
          'Monero receive addresses', 'The device displays the full primary and subaddresses.',
          ['Derivation and address']),
         ('XMR2', 'test_msg_monero_getwatchkey', 'test_consent_shows_warning_and_full_address',
          'Approve private view key export',
          'The first confirmation identifies the network and warns about incoming-payment '
          'visibility. The next displays the full selected address. The test checks the '
          'warning, address and confirmation order.',
          ['Export warning', 'Selected address']),
         ('XMR3', 'test_msg_monero_key_image', 'test_key_images_match_monero_core',
          'Key-image sync', 'The user approves four outputs. The exported key images and signatures are verified.',
          ['Key-image consent']),
         ('XMR4', 'test_msg_monero_sign_stream', 'test_standard_address',
          'Standard transfer', 'The host assembles the signed transaction and scans both outputs.',
          ['Recipient', 'Change', 'Fee and total']),
         ('XMR5', 'test_msg_monero_sign_stream', 'test_sweep_signs_the_balance_and_zero_amount_output',
          'Send the full balance', 'The zero-amount output is reviewed explicitly and both outputs are scanned.',
          ['Recipient', 'Zero-amount output', 'Fee and total']),
     ]),
    ('AN', 'Certified Names - Who An Approval Or Send Goes To', '7.17.0',
     'An approval hands a contract the right to move the user\'s tokens, and the device can only '
     'show that contract as forty hex characters. From 7.17 a name record certified by KeepKey '
     '(a 0x06 record from a ClearSign ceremony, signed under the root every 7.17 build embeds) '
     'can name that address. The device checks the record, and only when it names exactly the '
     'spender of a native approve, or the recipient of a token transfer or plain send, on this '
     'chain does it add one screen with the name and who vouched for it. The address screens '
     'stay exactly as in 7.16, so the name never pushes part of the address onto another page.',
     [
         'RULE: a name is added, never substituted. The 7.16 screens are all still shown, unchanged,',
         'and one "KeepKey ClearSign" screen follows the first one that shows the full address.',
         '',
         '- Shown for: a native approve (and the UNLIMITED warning of approve or increaseAllowance),',
         '  an ERC-20 transfer of a known token, and a plain send.',
         '- A record for another address or another chain changes nothing: the screens and the',
         '  signature equal the run with no record.',
         '- A malformed record refuses the request, as every malformed record does.',
         '',
         'The tests select the Ethereum Universal Router record for the compiled-in production root',
         'or the emulator alpha root. Both signed records name the same spender. The approve is the calldata swaps.pro',
         'sent through Desktop on 2026-10-29. Each case signs the same request with and without',
         'the record and requires the same signature.',
     ],
     [
         ('AN1', 'test_msg_ethereum_approve_names',
          'test_vouched_spender_is_named_after_its_address',
          'A certified name follows the approve screen, which stays whole',
          'The same 25000 USDC approve to the Universal Router is signed without and with its '
          'name record. The named review is the unnamed one plus one screen, '
          '"Spender: Uniswap Universal Router" with the verified signer and "certified '
          'by KeepKey", right after the approve screen, which still shows the whole address on '
          'one page. The signatures are equal, and the next approve with no new record is the '
          'unnamed review again.',
          ['Approve screen, unchanged from 7.16, with the whole spender address',
           'KeepKey ClearSign: Spender: Uniswap Universal Router',
           'Fee screen']),
         ('AN2', 'test_msg_ethereum_approve_names',
          'test_vouched_send_recipient_is_named_after_its_address',
          'A plain send names its recipient the same way',
          'A 1 ETH send to the Universal Router, with and without its record: the send screen is '
          'unchanged and one "Recipient: Uniswap Universal Router" screen follows it. Control: '
          'the same record on a send to another address leaves every screen and the signature '
          'as they were.',
          ['Send 1 ETH to the whole address, unchanged from 7.16',
           'KeepKey ClearSign: Recipient: Uniswap Universal Router',
           'Fee screen']),
         ('AN3', 'test_msg_ethereum_approve_names',
          'test_name_for_another_spender_is_ignored',
          'A name for another address names nothing',
          'The Universal Router record is loaded before the CoW approve. The review and the '
          'signature equal the run with no record.',
          ['Approve screen identical to the unnamed run']),
         ('AN4', 'test_msg_ethereum_approve_names',
          'test_name_for_another_chain_is_ignored',
          'A name for another chain names nothing',
          'The Ethereum record for the Universal Router is loaded before a BNB Chain send to the '
          'same address. The review and the signature equal the run with no record. Control: '
          'on Ethereum the same send is named.',
          ['Send screen identical to the unnamed run']),
         ('AN5', 'test_msg_ethereum_approve_names',
          'test_malformed_name_record_refuses_the_approve',
          'A malformed record refuses, and does not linger',
          'One bit of the delegate\'s signature is flipped. The record is classified MALFORMED and '
          'the approve after it is refused before any screen. The next approve, with no record, '
          'is the ordinary unnamed review.',
          ['Approve screen of the next, unnamed request']),
     ]),
    ('I', 'Session and Trust Lifetime', '7.15.0',
     'Clear-signing works by trusting somebody else. A provider key loaded with LoadClearsignSigner '
     'decides which transactions the device is willing to describe in words, and AdvancedMode decides '
     'whether the device will sign contract data it cannot describe at all. Neither is a decision a '
     'user should still be living with tomorrow. Both are session state by design: AdvancedMode is a '
     'policy the storage writer refuses to persist, and loaded signers are RAM slots that no code path '
     'writes to flash. Design intent is not evidence, so this section revokes them for real - it '
     'restarts the firmware process with its flash image intact, which is a reboot and not a wipe, and '
     'watches what comes back.',
     [
         'LIFETIME RULE: trust granted by a button press dies with the session that granted it.',
         '',
         'The two claims under test, and where they live:',
         '- AdvancedMode is session-scoped. Storage flags bit 12 is written as zero and ignored on',
         '  read at four sites in storage.c; policy.h calls the bit BURNED because firmware <= 7.15',
         '  would read a reused bit as "blind signing enabled".',
         '- Loaded signers are RAM only. session_clear() calls signed_metadata_clear_signers()',
         '  unconditionally, so Initialize and ClearSession both drop them; a reboot drops them',
         '  because they were never anywhere else.',
         '',
         'The asymmetry between the two is deliberate and is asserted, not assumed: Initialize drops',
         'the signer but LEAVES AdvancedMode armed (hosts send Initialize before nearly every',
         'operation, so disarming there would demand a button press each time), while ClearSession',
         'drops both.',
         '',
         'READING THE POWER-CYCLE TESTS: on the emulator flash_erase_word() is compiled out, so the',
         'sectors that storage_commit() abandons keep their "stor" magic and find_active_storage()',
         'may boot into a record two commits stale. A test that ignored this would read every policy',
         'back OFF for the wrong reason and pass against firmware that persisted it. Each power-cycle',
         'test therefore sets a MARKER policy (Experimental) after the state under test and commits',
         'until every sector carries it; the marker coming back is what licenses any conclusion about',
         'AdvancedMode, and the surviving seed and label are what distinguish a reboot from a wipe.',
     ],
     [
         ('I1', 'test_msg_session_trust_lifetime',
          'test_advanced_mode_is_off_after_power_cycle',
          'AdvancedMode does not survive a reboot',
          'AdvancedMode and Experimental are neighbouring bits of the same storage flags word, set by '
          'the same ApplyPolicies message and written by the same storage_writeStorageV16Plaintext '
          'call. Both are turned on, Experimental second, and the firmware is restarted with its flash '
          'image untouched. Experimental must come back - proving flash survived AND that the record '
          'read at boot was written while AdvancedMode was armed - and AdvancedMode must be OFF. A '
          'device that inherited the policy from flash would boot with blind signing already enabled '
          'and no confirmation, which is precisely why bit 12 was retired.',
          ['Enable Policy: AdvancedMode', 'Enable Policy: Experimental (marker, four commits)']),
         ('I2', 'test_msg_session_trust_lifetime',
          'test_advanced_mode_survives_initialize_but_not_clear_session',
          'Initialize keeps the policy, ClearSession revokes it',
          'session_clear_impl() disarms AdvancedMode only when clear_pin is set: ClearSession passes '
          'true, Initialize passes false. This pins the asymmetry from both sides. If Initialize ever '
          'started disarming, every host that sends it before an operation would demand a fresh '
          'confirmation and the policy would be unusable; if ClearSession ever stopped, an explicit '
          'lock would leave the blind-signing capability armed behind it.',
          ['Enable Policy: AdvancedMode']),
         ('I3', 'test_msg_session_trust_lifetime', 'test_signer_dropped_by_initialize',
          'Session teardown drops the loaded signer',
          'A signer is loaded, verified live, and then Initialize is sent. The metadata blob that was '
          'VERIFIED becomes MALFORMED. AdvancedMode is asserted still ON immediately before that probe, '
          'so the policy gate cannot be what refused it - the slot is empty. An ordinary GetFeatures is '
          'sent first as the negative control: if merely exchanging messages dropped signers, the '
          'teardown assertion would be proving nothing.',
          ['Enable Policy: AdvancedMode',
           "Load Clearsigner: Trust 'CI Test' (fingerprint) ... NOT verified by KeepKey"]),
         ('I4', 'test_msg_session_trust_lifetime', 'test_signer_dropped_by_clear_session',
          'ClearSession revokes both halves of the trust',
          'ClearSession is the explicit lock, and it must take the provider key with it. Straight '
          'afterwards the metadata message is refused outright ("AdvancedMode required") - that Failure '
          'is the policy gate and says nothing about the slot, so the policy is re-armed with a bare '
          'ApplyPolicies (no Initialize, which would clear the slot by itself) and the blob probed '
          'again. MALFORMED is the assertion: the signer itself is gone.',
          ['Enable Policy: AdvancedMode',
           "Load Clearsigner: Trust 'CI Test' (fingerprint) ... NOT verified by KeepKey",
           'Enable Policy: AdvancedMode (re-armed to isolate the slot)']),
         ('I5', 'test_msg_session_trust_lifetime', 'test_signer_dropped_by_power_cycle',
          'Reboot drops the loaded signer',
          'RAM-only should make this true by construction, but "by construction" is exactly what a '
          'persistence bug breaks, and the report should carry the reboot rather than infer it. The '
          'marker policy is set AFTER the signer is loaded, so the record the device boots into is one '
          'that was written while the signer was live - the record a firmware that persisted signers '
          'would have persisted them into. Seed, label and marker all come back; the signer does not.',
          ['Enable Policy: AdvancedMode',
           "Load Clearsigner: Trust 'CI Test' (fingerprint) ... NOT verified by KeepKey",
           'Enable Policy: Experimental (marker, four commits)',
           'Enable Policy: AdvancedMode (re-armed after the reboot to isolate the slot)']),
         ('I6', 'test_msg_session_trust_lifetime',
          'test_disabling_advanced_mode_revokes_the_signer',
          'Disabling AdvancedMode revokes the signer, it does not suspend it',
          'With the policy off, revoking and suspending are indistinguishable: every consumer in '
          'signed_metadata.c refuses a runtime slot while AdvancedMode is off, so metadata fails '
          'closed either way. The difference shows on the way back. Suspending would mean '
          're-enabling the policy silently re-arms a provider the user never re-loaded, on a '
          'confirmation screen that names the policy and never names the signer - so a user who '
          'disabled AdvancedMode to drop a provider would not have dropped it. '
          'fsm_msgApplyPolicies therefore calls signed_metadata_clear_signers() on disable. The '
          're-enable is sent as the bare ApplyPolicies with an exact expected-response list - one '
          'ButtonRequest and a Success - so the absence of a trust screen there is proof, not '
          'observation: trust cannot be restored by a policy toggle at all. Coming back costs a '
          'fresh LoadClearsignSigner consent, the screen that names the alias and fingerprint.',
          ['Enable Policy: AdvancedMode',
           "Load Clearsigner: Trust 'CI Test' (fingerprint) ... NOT verified by KeepKey",
           'Disable Policy: AdvancedMode',
           'Enable Policy: AdvancedMode - the only confirm on re-arming, and the signer does NOT '
           'come back with it']),
     ]),
    ('L', 'Bitcoin-Only Variant', '7.15.0',
     'These tests run on Bitcoin-only firmware. They check Bitcoin signing, cancellation, allowed '
     'coins and refusal of unsupported requests. The Bitcoin-only run supplies the evidence for '
     'this section when its results are available.',
     [
         'The coin table contains Bitcoin and Testnet. Altcoin and shielded Zcash handlers are absent.',
         'The device reviews a THORChain memo as raw OP_RETURN data and still decodes OMNI.',
         'Declining the raw data review must cancel signing.',
         'A wallet created on Bitcoin-only uses a separate storage format. See U4.',
     ],
     [
         ('L1', 'test_msg_bitcoin_only_variant', 'test_bitcoin_signing_survives_the_strip',
          'Bitcoin still signs, byte for byte',
          'The one thing the bitcoin-only product must still do. Stripping coins, handlers and the '
          'Orchard engine touches coins.def, messagemap.def, fsm.c and the AES table selection; any '
          'of them going wrong surfaces here first. The signature is compared against the exact '
          'vector test_msg_signtx.test_one_one_fee pins on the multi-chain build, so both products '
          'must produce identical transactions from the same seed. The two review screens are '
          'asserted as well: a signing test alone cannot see a dropped confirmation.',
          ['Send 0.0038 BTC to 1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1',
           'TRANSACTION: send 0.0039 BTC from your wallet, including a 0.0001 BTC fee']),
         ('L2', 'test_msg_bitcoin_only_variant', 'test_coin_table_is_bitcoin_and_testnet_only',
          'The coin table is the product boundary',
          'GetCoinTable must report exactly two coins, Bitcoin and Testnet, with no ERC-20 tokens '
          '(TOKENS_COUNT is 0 and `tokens` is not linked at all). A host enumerating coins is the '
          'only way a user learns what the device will sign, so the count and the names are part '
          'of the product, not an implementation detail. On the regular image the same test '
          'asserts the table is larger -- the strip must not leak.',
          []),
         ('L3', 'test_msg_bitcoin_only_variant', 'test_firmware_variant_names_the_bitcoin_only_product',
          'Identify the Bitcoin-only product',
          'The test checks that the product name in the firmware_variant field ends in BTC when the '
          'coin table identifies the Bitcoin-only product. A pass on the emulator covers its '
          'reported name.',
          []),
         ('L4', 'test_msg_bitcoin_only_variant', 'test_altcoin_message_handlers_are_absent',
          'Every stripped chain refuses without drawing',
          'Thirteen probes -- Ethereum, Cosmos, Osmosis, Nano, EOS, THORChain, Maya, Ripple, '
          'Binance, TRON, TON, Solana, Hive -- must each answer Failure_UnexpectedMessage, the '
          'board dispatcher\'s answer for a message type that is not in the map. The two ways this '
          'goes wrong are a half-linked handler (wrong failure, or a hang) and one that renders '
          'before refusing: a bitcoin-only device must never draw a chain it cannot sign. The '
          'framebuffer is compared byte-for-byte across all thirteen for exactly that reason, and '
          'a Ping afterwards proves the message loop is not wedged. The screenshot list is '
          'deliberately empty -- the evidence is that nothing was drawn.',
          []),
         ('L5', 'test_msg_bitcoin_only_variant', 'test_altcoin_coin_names_are_refused',
          'Stripped coins are refused by name',
          'The other half of the boundary. GetPublicKey is a Bitcoin-family message and stays in '
          'the map, so coinByName() is what has to say no: Litecoin, Dogecoin, BitcoinCash, Zcash, '
          'DigiByte and Dash must each come back Failure_Other "Invalid coin name" rather than '
          'falling through to Bitcoin\'s parameters and returning an xpub with the wrong version '
          'bytes under an altcoin label. Bitcoin and Testnet must still work.',
          []),
         ('L6', 'test_msg_bitcoin_only_variant', 'test_zcash_privacy_is_compiled_out',
          'Zcash privacy is compiled out with the coin',
          'The Orchard engine is the largest thing in the image and its handlers live behind '
          'ZCASH_PRIVACY, not BITCOIN_ONLY -- the two gates are tied together in CMakeLists, not '
          'in the source, so nothing in C would catch that wiring breaking. ZcashGetOrchardFVK and '
          'ZcashDisplayAddress must be unknown messages, and transparent Zcash must be gone from '
          'the coin table in the same breath, so no Zcash path of either kind survives.',
          []),
         ('L7', 'test_msg_bitcoin_only_variant', 'test_op_return_thorchain_memo_is_confirmed_raw',
          'A THORChain memo is disclosed raw, not decoded',
          'The arm the alpha merge added to compile_output(). With no memo parser linked, a memo '
          'the multi-chain image explains -- swap, asset, destination, affiliate -- is shown on the '
          'bitcoin-only image as the bytes themselves. That is the right answer (a decode the image '
          'cannot perform must never be faked) but it had never been executed, because CI runs only '
          'the multi-chain emulator. Screen counts are measured, not modelled: bitcoin-only shows '
          'exactly three requests (output, raw OP_RETURN, SignTx) while the regular image expands '
          'the same memo into strictly more ConfirmOutput screens. Both must sign a script carrying '
          'the memo verbatim, so disclosure and signature are pinned to the same bytes.',
          ['Send 0.0038 BTC to 1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1',
           'CONFIRM OP_RETURN: SWAP:ETH.ETH:0x41e5560054824ea6b0732e656e3ad64e20e94e45:420:kk:75',
           'TRANSACTION: send 0.0039 BTC from your wallet, including a 0.0001 BTC fee']),
         ('L8', 'test_msg_bitcoin_only_variant', 'test_op_return_refusal_cancels_the_signature',
          'Refusing the OP_RETURN screen aborts the signature',
          'The BITCOIN_ONLY arm returns -1 when confirm_data is refused, and the multi-chain arm '
          'has its own CANCELLED path that must not answer a refusal by asking again on a second '
          'screen. Both must surface as Failure_ActionCancelled with no signature, and the flow '
          'must stop AT the refused screen -- a SignTx request afterwards would mean the refusal '
          'was recorded and then ignored.',
          ['Send 0.0038 BTC to 1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1',
           'CONFIRM OP_RETURN: the memo screen the user refuses']),
         ('L9', 'test_msg_bitcoin_only_variant', 'test_omni_op_return_is_still_decoded',
          'The shared OMNI branch survived the strip',
          'compile_output() tests for an "omni" prefix ABOVE the BITCOIN_ONLY split, so an OMNI '
          'simple send is still decoded into a sentence on the bitcoin-only image. The regression '
          'guarded against is the new #else swallowing the OMNI case, silently downgrading a '
          'decoded amount to a hex dump. Proved by contrast rather than by OCR: the same twenty '
          'bytes with the leading "o" changed to "p" are no longer OMNI and fall through to the '
          'raw-data screen, so the two screens must differ and the decoded one must be the sparser '
          'of the two. Both payloads ride in ONE transaction, as two data outputs, because L11 '
          'makes a second signing in the same session impossible.',
          ['CONFIRM OMNI: Do you want to send 1 OMNI?',
           'CONFIRM OP_RETURN: 706D6E6900000000000000010000000005F5E100 -- the same bytes, raw',
           'Send 0.0038 BTC to 1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1',
           'TRANSACTION: send 0.0039 BTC from your wallet, including a 0.0001 BTC fee']),
         ('L10', 'test_msg_bitcoin_only_variant', 'test_repeated_transaction_is_allowed_without_op_return',
          'An exact repeat is not a duplicate',
          'The control for L11. compile_output() carries an anti-malware check (txin_check.c): warn '
          'when a transaction pays the same amount to the same address as the previous one but was '
          'built from DIFFERENT inputs, which is what a host rewriting a segwit txid looks like. An '
          'exact repeat -- same outputs AND same inputs -- is not that and is deliberately allowed. '
          'Signing it twice here pins that, so the refusal in L11 cannot be explained away as the '
          'duplicate guard doing its job.',
          []),
         ('L11', 'test_msg_bitcoin_only_variant', 'test_op_return_does_not_poison_the_duplicate_detector',
          'An OP_RETURN output must not poison the duplicate detector',
          'Sign a transaction whose last output is OP_RETURN, then sign the transaction L10 proved '
          'is allowed: it must sign. It once failed on both products with "WARNING: DUPLICATE '
          'TRANSACTION!", because an OP_RETURN output returned before txin_dgst_save_and_reset() '
          're-initialised the digest context, so the next transaction hashed its inputs into a '
          'finalised context. Every THORChain and Maya swap ends in OP_RETURN and armed it. The '
          'common setUp wipes the device, so no other test signs two transactions in one session.',
          ['Send 0.0038 BTC to 1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1 (first transaction)',
           'CONFIRM OP_RETURN: the memo that used to arm the detector']),
     ]),
    ('U', 'Wallet storage and upgrade compatibility', '7.15.0',
     'Full 7.17 rewrites normal V17 and V20 wallet records as V21 so older readers cannot ignore '
     'the new PIN protections. After that rewrite, 7.16 cannot open the wallet. Its reader treats '
     'V21 as too new and preserves the stored record. Other older readers may reset unknown '
     'formats.',
     [
         'Storage compatibility in 7.17',
         '- Bitcoin-only upgrades wallets created on that product from 10017 to 10021.',
         '- Full refuses a Bitcoin-only wallet and preserves it in storage.',
         '- Wallets created on Full keep the normal version range when opened on Bitcoin-only.',
         '- Retired alpha formats 18 and 19 follow the invalid-record path. The firmware',
         '  resets and rewrites storage. This differs from preserving a newer record.',
         '',
         'Evidence and limits',
         '- U1 through U4 restart an emulator using a test flash image.',
         '- Native migration tests use simulated records, including the V20 to V21 rewrite.',
         '- U5 through U8 inspect source code. They never install a firmware image.',
         '- A signed upgrade on each product still needs a physical device check of wallet',
         '  identity, PIN policies, passkeys and authenticator data after reboot.',
     ],
     [
         ('U1', 'test_storage_version_gate', 'test_reboot_preserves_the_wallet',
          'Reopen a wallet after emulator restart',
          'The test compares the stored version with the build declaration, checks the unchanged '
          'flash image after restart and derives the same Bitcoin address behind the original PIN.',
          ['Wipe Device confirm (the arrangement wipes before loading the seed)',
           'Import Recovery Sentence confirm',
           'Home screen after the power cycle: locked, wallet still present',
           'Bitcoin Account #0 / Address #0 showing the same address as before the reboot']),
         ('U2', 'test_storage_version_gate', 'test_v16_blob_upgrades_without_wiping',
          'Migrate a simulated V16 wallet',
          'The test adapts a current emulator record to the V16 layout. After restart, the flash '
          'image must change and the original PIN must still unlock the same Bitcoin address. This '
          'is a synthetic migration, separate from a signed firmware upgrade.',
          ['Wipe Device confirm', 'Import Recovery Sentence confirm',
           'Home screen after the migrating boot: wallet still present',
           'Bitcoin Account #0 / Address #0 - the same address the V16 record held']),
         ('U3', 'test_storage_version_gate', 'test_unrecognised_version_wipes_on_boot',
          'Refuse the next storage version',
          'The test changes the stored version to the next number and restarts the emulator. It '
          'checks that the wallet, PIN flag and label are unavailable. The expected flash contents '
          'depend on the reader. A reader that recognizes newer storage preserves the image. Older '
          'readers may reset it.',
          ['Wipe Device confirm', 'Import Recovery Sentence confirm',
           'Home screen after the incompatible boot: no wallet']),
         ('U4', 'test_storage_version_gate', 'test_bitcoin_only_band_refuses_without_wiping',
          'Check the Bitcoin-only storage range',
          'Full must refuse a simulated Bitcoin-only record without changing its sector. The test '
          'restores the original test version and checks the Bitcoin address again. On '
          'Bitcoin-only, the test checks that the product can reopen its own wallet.',
          ['Wipe Device confirm', 'Import Recovery Sentence confirm',
           'Home screen while locked out by the bitcoin-only band: no wallet',
           'Bitcoin Account #0 / Address #0 after the band stamp is removed - the wallet is back']),
         ('U5', 'test_storage_version_gate', 'test_last_shipped_never_moves_backwards',
          'Check the last shipped version',
          'The test compares the declared last shipped format against a separately maintained lower '
          'bound. In the 7.17 source, the lower bound is V20 from 7.16 and the write format is V21.',
          []),
         ('U5b', 'test_storage_version_gate',
          'test_burned_versions_are_dispatched_to_the_wipe_path',
          'Check how retired alpha formats are handled',
          'The test reads the list of retired formats and checks that each returns an '
          'invalid-record result without calling a storage reader. For 7.17 this includes formats '
          '18 and 19. Startup resets and rewrites invalid storage.',
          []),
         ('U6', 'test_storage_version_gate', 'test_version_never_drops_below_a_shipped_release',
          'Keep version ranges separate',
          'The normal write version must be at least the last shipped version and stay below 10000, '
          'where the reserved Bitcoin-only range begins.',
          []),
         ('U7', 'test_storage_version_gate',
          'test_version_ladder_is_contiguous_and_ends_at_storage_version',
          'Keep storage versions in sequence',
          'The source check verifies consecutive version numbers from 1 through the declared write '
          'version. Retired versions keep their place in the sequence.',
          []),
         ('U8', 'test_storage_version_gate', 'test_every_shipped_version_has_a_reader',
          'Check for a reader for each shipped format',
          'The source test checks that each shipped version has a reader. It excludes retired '
          'experimental formats. This check cannot establish that an individual wallet migrates '
          'successfully.',
          []),
     ]),

    ('ER', 'ERC-7730 v2 Certified Clear-Signing Conformance', '7.19.0',
     'ERC-7730 definitions are compiled into a bounded canonical program, authenticated by '
     'KeepKey\'s certified delegation hierarchy, and interpreted against the exact calldata or '
     'EIP-712 document being signed. The host supplies types, labels and formatting policy; it '
     'never supplies authoritative decoded transaction values. A certified-definition failure '
     'refuses signing and cannot silently downgrade to a less-specific certified display.',
     [
         'AUTHENTICATION AND REPLAY BOUNDARY:',
         '- K773 envelope: version + purpose + canonical C773 program + sorted Merkle proof +',
         '  139-byte KeepKey delegation certificate + compact secp256k1 signature.',
         '- Purpose digest: SHA256("KEEPKEY:ERC7730:CATALOG\\0" || catalog_root).',
         '- Definition id commits to the complete envelope; offset-zero replay is re-hashed before',
         '  staged interpreter output becomes authoritative.',
         '- Catalog lookup binds kind, chain, target and selector/typeHash. Unknown, ambiguous,',
         '  reordered, oversized and recursively repeated definitions fail closed.',
         '',
         'CANONICAL PROGRAM AND DEVICE INTERPRETER:',
         '- 179-byte header; sorted UTF-8 strings; canonical recursive ABI/EIP-712 node tree;',
         '  typed structured/container/literal paths; typed literals and conditions;',
         '  formatter, display, deployment/domain binding and resource sections.',
         '- Recursive tuples and arrays through depth 12, 64 ABI nodes, 64 aggregate array',
         '  elements, negative indices, half-open slices, nested array frames and separators.',
         '- Display bytecode: intent, atomic interpolation fallback, fields, nested groups, arrays,',
         '  embedded calls and explicit end; all forward/back links and depth are recomputed.',
         '- Conditions: always, never, optional, empty/not-empty, in/not-in and must-match.',
         '- Formatters: raw, native/token amounts, NFT, date, duration, unit, enum, chain, address',
         '  name, ticker, ERC-7930 interoperable address, embedded calldata and encrypted fallback.',
         '- Signed token/network records establish ticker, decimals and native currency. Live',
         '  results may annotate but cannot replace a device-decoded value.',
         '',
         'REAL-WORLD AND EXHAUSTIVE EVIDENCE:',
         '- Exact KeepKey SDK THORChain router deposit calldata, including vault, asset, amount and',
         '  memo, is selector-bound and firmware-validated.',
         '- Official Uniswap Router02 signed transaction and Permit2 typed-data fixtures bind the',
         '  expected selector, target, chain, typeHash and domain constraints.',
         '- The pinned ERC-7730 registry covers 1,450 calldata formats. The compiler refuses',
         '  10 beyond device limits. The verifier checks the remaining 1,440 programs.',
         '- Deep ParaSwap Augustus multiSwap/megaSwap definitions exercise depths 9 and 11 while',
         '  the compacted signing workflow remains exactly 4,096 bytes of fixed SRAM.',
         '- The SDK/Vault consumer path accepts the same signed catalog on ethSignTransaction and',
         '  from Relay/ShapeShift quote payloads, preserves it through swap construction, preloads',
         '  the primary envelope, and answers device-driven definition requests in 1,024-byte',
         '  chunks. Missing, malformed, mismatched, oversized and over-depth requests abort.',
         '- Consumer evidence: hdwallet PR #3 passed build/lint and 8 focused catalog/policy tests;',
         '  keepkey-vault PR #444 passed 59 focused REST schema and real Relay swap parser tests,',
         '  Linux/macOS release builds and the packaged Intel macOS smoke test before merge.',
         '- Device evidence: 133 focused firmware tests pass: ABI (5), streamed ABI (7), catalog',
         '  (19), conditions (6), canonical EIP-712 (33), formatting (8), program readers (20),',
         '  transaction continuation (3), and authenticated workflow execution (32).',
         '- Host evidence: 25 focused python-keepkey tests pass for deterministic compilation,',
         '  official-registry traversal, signed envelopes, request policy and protobuf transport.',
         '',
         'COMPLETE ACTIVE-V2 SUPPORT BREAKDOWN:',
         '- Descriptor/context: schema-major enforcement; bounded includes and deterministic merge;',
         '  owner/info/constants/maps/enums; canonical selector and EIP-712 encodeType/typeHash;',
         '  exact chain/deployment/domain/contract/selector binding; unknown selectors refuse.',
         '- ABI/value model: every legal int width; address/bool/bytesN/bytes/string; fixed and',
         '  dynamic arrays; static/dynamic tuples; depth-12 recursion; negative index, full-array',
         '  and bounded-slice paths; transaction, structured and literal containers.',
         '- References: #/$/@ names, fields, groups, constants, maps, enums, tokens and networks are',
         '  host-resolved to typed canonical ids; the device rechecks type, range and section links.',
         '- Display: string/object intents, atomic interpolated intent fallback, ordered fields,',
         '  recursive groups, authenticated array iteration and separators.',
         '- Visibility/assertions: always, never, empty, not-empty, in, not-in and must-match;',
         '  condition operands are captured from device-decoded calldata or streamed typed data.',
         '- Formatting: raw integer/string/bytes/address; native/token amounts and thresholds; NFT;',
         '  date, duration, unit, enum, chain id, trusted-name fallback, ticker and ERC-7930.',
         '- Nested/special: embedded calldata requests a separately certified definition with a',
         '  depth-4/cycle boundary; encrypted data never claims plaintext without verified proof;',
         '  ERC-4337/EIP-5792 shapes are handled as ordinary bounded EIP-712 structs/arrays.',
         '- Failure policy: dirty padding, gaps/overlap/trailing bytes, bad offsets, wrong context,',
         '  missing definitions, invalid proof/certificate/purpose, resource excess, ambiguity and',
         '  host/device value conflicts all refuse signing; certified failure never downgrades.',
         '',
         'LIMIT OF THIS SECTION: catalog-verifier success ends at the expected UNTRUSTED result',
         'when tests use a synthetic certificate. A trusted-success emulator capture additionally',
         'requires a certificate issued by the KeepKey root for the test delegate.',
     ],
     [
         ('ER1', 'test_erc7730_compiler',
          'test_official_registry_all_calldata_formats_reach_firmware',
          'Check all 1,450 official calldata formats against device limits',
          'Recursively merges bounded includes, compiles every applicable registry format and '
          'feeds each complete canonical program through the firmware catalog verifier.', []),
         ('ER2', 'test_erc7730_compiler',
          'test_compiles_and_checks_exact_keepkey_sdk_thorchain_swap',
          'Exact KeepKey SDK THORChain swap fixture',
          'Checks selector, vault, asset, amount, dynamic memo and transaction value before '
          'firmware validation.', []),
         ('ER3', 'test_erc7730_compiler',
          'test_compiles_official_uniswap_tuple_fixture_through_firmware',
          'Official Uniswap signed transaction',
          'Binds the real Router02 target, chain, selector and published transaction hash.', []),
         ('ER4', 'test_erc7730_compiler',
          'test_compiles_official_uniswap_eip712_fixture_through_firmware',
          'Official Permit2 EIP-712 fixture',
          'Proves canonical encodeType/typeHash, domain constraints and signed token/network '
          'metadata reach the firmware parser.', []),
         ('ER5', 'test_erc7730_compiler',
          'test_loads_bounded_includes_and_compiles_array_backed_group',
          'References, includes and grouped arrays',
          'Exercises deterministic include merge, shared field references and a group executed '
          'inside an authenticated array frame.', []),
         ('ER6', 'test_erc7730_compiler',
          'test_compiles_recursive_array_iteration_frames',
          'Recursive ABI arrays and separators',
          'Builds nested array begin/end links and validates their declared resource depth.', []),
         ('ER7', 'test_erc7730_compiler',
          'test_compiles_interpolated_intent_and_metadata_enum',
          'Atomic interpolation and enum maps',
          'Every interpolated operand is also an unconditional field; failure selects the '
          'fallback intent atomically.', []),
         ('ER8', 'test_erc7730_compiler',
          'test_compiles_typed_if_not_in_and_must_match_conditions',
          'Typed visibility and must-match conditions',
          'Typed literal sets control visibility; must-match is a signing assertion.', []),
         ('ER9', 'test_erc7730_catalog',
          'test_signed_catalog_envelope_commits_program_proof_and_certificate',
          'Certified Merkle catalog envelope',
          'Verifies deterministic root construction, purpose digest, signature and exact wire '
          'layout.', []),
         ('ER10', 'test_erc7730_catalog',
          'test_catalog_refuses_unknown_ambiguous_and_malformed_requests',
          'Catalog lookup fails closed',
          'Unknown selectors, oversized chunks, excessive recursion and ambiguous tuples are '
          'rejected.', []),
         ('ER11', 'test_erc7730_protocol_bindings',
          'test_definition_chunk_round_trip_is_byte_exact',
          'Canonical protocol transport is byte exact',
          'Protobuf bindings preserve definition id, offsets, total length and envelope bytes.', []),
         ('ER12', 'test_erc7730_compiler',
          'test_token_amount_without_token_uses_firmware_raw_fallback',
          'Unknown tokens never become trusted labels',
          'A missing token reference displays the device-decoded raw integer and forbids '
          'token-specific auxiliary metadata.', []),
         ('ER13', 'test_erc7730_compiler',
          'test_parses_recursive_tuple_and_array_signature',
          'Canonical recursive ABI signature parsing',
          'Parses nested tuple and array fragments into the exact bounded forward tree consumed by '
          'the firmware interpreter.', []),
         ('ER14', 'test_erc7730_compiler',
          'test_compiles_deterministic_canonical_calldata_program',
          'Compilation is byte-for-byte deterministic',
          'Equivalent descriptor input produces one canonical program, selector and source-binding '
          'identity rather than host-dependent wire bytes.', []),
         ('ER15', 'test_erc7730_compiler',
          'test_compiles_array_iteration_separator_and_optional_visibility',
          'Array iteration, separators and optional visibility',
          'Compiles array-backed fields with authenticated length, separator control flow and '
          'ifEmpty/ifNotEmpty behavior.', []),
         ('ER16', 'test_erc7730_compiler',
          'test_compiles_nested_field_group_with_balanced_links',
          'Recursive groups have balanced control flow',
          'Every group call/return and display-program forward link is recomputed and bounded.', []),
         ('ER17', 'test_erc7730_catalog',
          'test_catalog_serves_exact_lookup_and_id_replays',
          'Exact-context lookup and authenticated replay',
          'Serves only the requested identity tuple and re-authenticates offset-zero definition-id '
          'replays before interpreter output becomes authoritative.', []),
         ('ER18', 'test_erc7730_catalog',
          'test_preload_streams_and_checks_every_acknowledgement',
          'Preload transport checks every acknowledgement',
          'Streams bounded chunks and refuses reordered, missing or mismatched device acknowledgements.', []),
         ('ER19', 'test_erc7730_protocol_bindings',
          'test_erc7730_message_ids_and_mapping',
          'Canonical message ids are stable',
          'Pins request, chunk and acknowledgement messages to the canonical protocol mapping.', []),
         ('ER20', 'test_erc7730_protocol_bindings',
          'test_lookup_kinds_encode_expected_context',
          'Every definition kind carries its security context',
          'Calldata, EIP-712, token and network lookups encode only their required chain, target, '
          'selector or type-hash identity fields.', []),
     ]),

    ('EX', 'ERC-7730 transaction descriptions', '7.15.0',
     'A session-loaded ERC-7730 definition can add labels to values decoded from the transaction. '
     'The ordinary review follows. A separate authorized definition in Full 7.17 can replace '
     'covered raw fields when it matches the transaction.',
     [
         'These examples cover supported field formats, display text and embedded calls.',
         'A definition must match the chain, target and selector of the call it describes.',
         'EX18, EX20 and EX30 are historical examples for releases before 7.16.',
         'See SAFE for separate checks on authenticated inner calls.',
     ],
     [
         ('EX1', 'test_msg_ethereum_erc7730_runtime',
          'test_program_outside_capability_table_is_refused_at_preload',
          'Unexecutable programs are refused at preload',
          "A definition using a formatter, condition or path step outside the runtime's capability table is refused while it streams, before any screen. A review can never start and then fail part-way.",
          []),
         ('EX2', 'test_msg_ethereum_erc7730_runtime',
          'test_path_outside_abi_is_refused_at_preload',
          'Paths outside the ABI are refused at preload',
          "Every value path is walked against the function's ABI at preload: a tuple index out of range, a step into a scalar or a path ending on an array is refused before any screen.",
          []),
         ('EX3', 'test_msg_ethereum_erc7730_runtime',
          'test_raw_field_screens_show_exact_text',
          'Raw fields show the exact decoded value',
          "Each field is its own required confirmation under a device-owned title; the label is the signer's, the value is decoded from the signed calldata.",
          ['Signer field with decoded value']),
         ('EX4', 'test_msg_ethereum_erc7730_runtime',
          'test_token_amount_uses_the_firmware_token_table',
          'Token amounts use the firmware token table',
          "Ticker and decimals come only from the firmware's own table for the chain, rendered exactly as the ordinary Ethereum review renders them.",
          ['Amount with firmware ticker']),
         ('EX5', 'test_msg_ethereum_erc7730_runtime',
          'test_token_named_by_calldata_wins_over_the_hosts_claim',
          'The token is read from calldata, not the host',
          "The transaction goes to one contract; the calldata names another token. The device shows the calldata's token, and an unknown token as the exact integer plus its address.",
          ['Unknown token, exact integer and address']),
         ('EX6', 'test_msg_ethereum_erc7730_runtime',
          'test_signer_label_cannot_name_an_unknown_token',
          'A signer label cannot name a token',
          'A label saying "USDC amount" over an unknown token still shows the raw integer, "unknown token" and the address.',
          ['Signer label beside unknown token']),
         ('EX7', 'test_msg_ethereum_erc7730_runtime',
          'test_threshold_message_is_shown_beside_the_exact_amount',
          'Threshold messages sit beside the amount',
          'At or above the threshold the signer\'s message is shown, marked "Signer:", above the exact amount, never instead of it; below it no message appears.',
          ['Signer message above the exact amount']),
         ('EX8', 'test_msg_ethereum_erc7730_runtime',
          'test_native_alias_discloses_signer_mapping_and_token_address',
          'Native-currency aliases disclose the signer mapping and token address',
          "An address in the signer's alias set is marked as a signer native alias and shown in full before the native-unit amount; any other address stays an unknown token. The firmware token table wins over an alias.",
          ['Signer alias, token address and native-unit amount']),
         ('EX8b', 'test_msg_ethereum_erc7730_runtime',
          'test_native_placeholder_alias_reads_as_the_native_coin',
          'The zero address aliased native reads as the coin (7.17)',
          "When the signer's alias set names the zero address native (a Safe's gas token), the amount reads '10 ETH' with no signer-mapping note. Not aliased, the zero address stays an unknown token.",
          ['Zero-address alias shown as 10 ETH']),
         ('EX9', 'test_msg_ethereum_erc7730_runtime',
          'test_address_name_marks_only_the_signing_account',
          '"(this wallet)" marks only the signing account',
          'The signing address is derived on device; an address one byte away is shown without the mark. Addresses are EIP-55 and never truncated.',
          ['Address marked (this wallet)']),
         ('EX10', 'test_msg_ethereum_erc7730_runtime',
          'test_containers_and_signed_constants',
          'Transaction containers and signed constants',
          '@.to is read from the transaction being signed; a constant comes from the signed definition.',
          ['Container and constant fields']),
         ('EX11', 'test_msg_ethereum_erc7730_runtime',
          'test_interpolated_intent_parts_show_the_same_values_as_fields',
          'Interpolated intent as numbered parts',
          'The intent sentence is shown as numbered parts after the plain intent: "Intent text i of n" for the signer\'s fragments, "Intent value i of n" for values the device formats, identical to the matching field.',
          ['Intent text part', 'Intent value part', 'Matching field']),
         ('EX12', 'test_msg_ethereum_erc7730_runtime',
          'test_phase_c_formatters_show_exact_text',
          'Date, duration, unit and enum formatters',
          'Each value is formatted on device and always shown with its raw integer; a unit\'s base is preceded by "unit set by signer", so the mark is never on a later page than the value.',
          ['Unit value with raw integer']),
         ('EX13', 'test_msg_ethereum_erc7730_runtime',
          'test_enum_labels_are_the_signers_claim_beside_the_value',
          'Enum labels never replace the value',
          'A mapped value shows "label (value)" after "label set by signer"; an unmapped one shows "value (unmapped)".',
          ['Unmapped enum value']),
         ('EX14', 'test_msg_ethereum_erc7730_runtime',
          'test_nft_shows_the_collection_address',
          'NFTs show the token ID and collection address',
          'No collection name is claimed: the token ID and the full collection address.',
          ['Token ID and collection']),
         ('EX15', 'test_msg_ethereum_erc7730_runtime',
          'test_malformed_calldata_is_refused_before_a_constant_field',
          'Malformed calldata is refused before any field',
          'The up-front validation pass rejects calldata that does not match the ABI before the first field, even one showing a constant.',
          []),
         ('EX16', 'test_msg_ethereum_erc7730_runtime',
          'test_iteration_shows_every_element_numbered',
          'Dynamic and fixed arrays show every element, numbered',
          'Dynamic and fixed arrays title each element "Signer field i of N"; an empty dynamic array shows no element and still signs.',
          ['Dynamic element 1 of 2', 'Dynamic element 2 of 2',
           'Fixed element 1 of 2', 'Fixed element 2 of 2']),
         ('EX17', 'test_msg_ethereum_erc7730_runtime',
          'test_grouped_tuple_iteration_and_optional_fields',
          'Grouped tuple arrays and optional fields',
          'Groups only group; an "optional" field is always shown. Nothing given to the device is hidden.',
          ['Tuple element fields', 'Optional field shown']),
         ('EX18', 'test_msg_ethereum_erc7730_runtime',
          'test_embedded_call_is_shown_under_a_blind_sign_warning',
          'Historical embedded call warning',
          'This case checks an older blind-sign warning and summary for an unresolved embedded '
          'call. It runs only on firmware before 7.16.',
          ['Blind signature warning', 'Inner call summary']),
         ('EX19', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_call_is_clear_signed_with_its_own_definition',
          'Inner calls are clear-signed with their own definition',
          'The device requests the inner definition by chain, callee and selector read from the signed calldata, binds it before any inner screen, runs it under "Inner" titles, then resumes the outer definition.',
          ['Call summary', 'Inner action', 'Inner fields', 'Outer field after the inner call']),
         ('EX20', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_call_without_a_definition_is_blind_in_715',
          'Historical missing-definition warning',
          'This pre-7.16 test checks the warning when an inner call has no definition.',
          ['Blind signature warning']),
         ('EX21', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_definition_for_another_call_is_refused',
          'An inner definition for another selector is refused',
          'A hostile host substitutes the inner definition; the binding check refuses it before any inner screen.',
          []),
         ('EX22', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_bytes_changed_in_an_inner_pass_are_refused',
          'Changed inner bytes are refused',
          'Every inner pass replays the whole outer calldata against the reviewed digest; a change on a later pass is refused before any inner field.',
          []),
         ('EX23', 'test_msg_ethereum_erc7730_runtime',
          'test_only_a_raw_field_shows_a_signer_constant',
          'Only a raw field shows a signer constant',
          'A signer constant formatted as an amount (or any formatter but raw) would look like a decoded value, so preload refuses it; as a raw field it is shown as the signer\'s own field.',
          ['Constant as a raw field']),
         ('EX24', 'test_msg_ethereum_erc7730_runtime',
          'test_control_characters_in_a_value_are_escaped',
          'Control characters are escaped',
          'A newline or tab inside a value is shown as \\x0a / \\x09, so no value can fake a line break.',
          ['Escaped value']),
         ('EX25', 'test_msg_ethereum_erc7730_runtime',
          'test_a_raw_value_too_long_to_capture_is_shown_blind',
          'Over-long raw values are shown blind with their length',
          'A value longer than the device can hold gets a "Blind signature" screen and "Not shown: N bytes".',
          ['Blind signature warning', 'Length of the unshown value']),
         ('EX26', 'test_msg_ethereum_erc7730_runtime',
          'test_multiline_values_split_between_lines',
          'Long values split between lines',
          'A value too long for one confirmation is split into numbered confirmations at line boundaries. Within one confirmation the board pager still wraps by pixel width, so a long line can continue on the next OLED page.',
          ['Numbered part', 'Next part']),
         ('EX27', 'test_msg_ethereum_erc7730_runtime',
          'test_an_inner_definition_the_device_refuses_falls_back_to_blind',
          'A refused inner definition falls back to blind',
          'An inner definition the device cannot execute, or signed by an unknown key (also one refused on a later chunk of a multi-chunk stream), is dropped and the call is shown blind; the outer review then continues.',
          ['Blind signature warning', 'Outer review continues']),
         ('EX28', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_definition_for_another_callee_or_chain_is_refused',
          'Inner definitions are bound to callee and chain',
          'Substituting a definition for another contract or another chain is refused before any inner screen.',
          []),
         ('EX29', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_calls_read_their_own_containers',
          'Inner calls read their own context',
          'Inside the inner call @.value is the value it moves, @.from whose authority it runs with and @.to the callee.',
          ['Inner value, authority and callee']),
         ('EX30', 'test_msg_ethereum_erc7730_runtime',
          'test_embedded_calls_inside_an_iteration_are_shown_blind',
          'Historical warnings for calls in an array',
          'This pre-7.16 example checks for a blind-sign warning and summary for each element of a '
          'multicall.',
          ['Blind warning per element']),
         ('EX31', 'test_msg_ethereum_erc7730_runtime',
          'test_a_fixed_index_into_a_short_array_fails_closed',
          'A fixed index past a short array fails closed',
          "Preload cannot know a dynamic array's length; reaching path.[0] of an empty array aborts without a signature.",
          []),
         ('EX32', 'test_msg_ethereum_erc7730_runtime',
          'test_an_inner_value_the_calldata_does_not_carry_is_never_shown',
          'An inner value the calldata does not carry is never shown',
          'Without amountPath the calldata does not say what the inner call moves; an inner definition that shows @.value is refused and the call shown blind.',
          ['Blind signature warning']),
         ('EX33', 'test_msg_ethereum_erc7730_runtime',
          'test_parallel_arrays_are_refused_before_preload',
          'Parallel formatter arrays are refused',
          'A token path in a separate array is refused before preload; no signature or review screen is produced.',
          []),
         ('EX34', 'test_msg_ethereum_erc7730_runtime',
          'test_a_call_at_depth_two_is_shown_blind',
          'Depth is bounded at one',
          'A call inside an inner call is shown blind; the device never requests a depth-2 definition.',
          ['Blind warning inside the inner call']),
         ('EX35', 'test_msg_ethereum_erc7730_runtime',
          'test_a_wanchain_transaction_is_never_certified',
          'A Wanchain transaction is never certified',
          'A transaction carrying tx_type (Wanchain, valued in WAN) is refused on the certified path before any screen; the review would otherwise name its value ETH.',
          []),
         ('EX36', 'test_msg_ethereum_erc7730_runtime',
          'test_declining_any_certified_screen_returns_no_signature',
          'Declining any certified screen returns no signature',
          'Declining a blind-sign warning (long value, no inner definition, refused inner definition), a later part of a split value, or an inner field aborts with no signature.',
          []),
         ('EX37', 'test_msg_ethereum_erc7730_runtime',
          'test_a_long_typed_data_value_points_to_the_walk_not_blind',
          'A long typed-data value is not a blind sign',
          'The typed-data walk shows every leaf in full; a raw field too long to capture says "Shown above in full: N bytes" with no blind-sign warning, and the signature equals the ordinary one.',
          ['Shown above in full']),
         ('EX38', 'test_msg_ethereum_erc7730_runtime',
          'test_a_refused_inner_call_does_not_blind_the_next_one',
          'A refused inner call does not blind the next one',
          'With two embedded calls, the first inner definition is refused and shown blind; the second is still clear-signed with its own definition.',
          ['Blind first call', 'Second call clear-signed']),
         ('EX39', 'test_msg_ethereum_erc7730_runtime',
          'test_groups_and_optional_fields_are_always_visible',
          'Nested optional fields remain visible',
          'Groups preserve every field; zero and nonzero optional amounts and fees both appear with the decoded recipient.',
          ['Recipient', 'Amount', 'Fee']),
         ('EX40', 'test_msg_ethereum_erc7730_runtime',
          'test_large_inner_call_is_bound_across_transport_chunks',
          'Large inner calls bind across transport chunks',
          'A 1,200-byte memo is streamed in 31- and 1,024-byte replies; the inner amount is shown, the ordinary signature matches, and a changed inner replay is refused.',
          []),
         ('EX41', 'test_msg_ethereum_erc7730_runtime',
          'test_outer_bytes_changed_during_inner_review_are_refused',
          'Inner review binds the entire outer transaction',
          'Changing only the outer operation word during inner validation is refused before any inner field.',
          []),
         ('EX42', 'test_msg_ethereum_erc7730_runtime',
          'test_restoring_outer_definition_rejects_another_valid_definition',
          'Restored parent definition keeps its identity',
          'A separately accepted signed definition for the same outer selector cannot replace the parent after inner review.',
          ['Inner review before parent restore refusal']),
         ('EX43', 'test_msg_ethereum_erc7730_runtime',
          'test_inner_definition_identity_cannot_change_between_chunks',
          'Inner definition identity is stable across chunks',
          'Changing the definition ID after the first 31-byte reply is refused before inner action review.',
          []),
         ('EX44', 'test_msg_ethereum_erc7730_runtime',
          'test_cancelled_inner_review_clears_preload_in_the_same_session',
          'Inner cancellation clears the preload',
          'Declining inner signer, action or field returns no signature; an immediate ordinary retry without Initialize has no certified screens or definition requests.',
          []),
     ]),

    # Two-character id because all 26 letters were taken. The catalog keys on a
    # string, not a char, so this costs nothing.
    ('TD', 'Structured EIP-712 - The Device Reads The Document', '7.15.0',
     'The streaming EIP-712 protocol asks for type definitions and values as needed. The device '
     'uses the same data to review and hash the document. A separate endpoint accepts precomputed '
     'hashes under its own policy. J10 covers the retired one-shot JSON request.',
     ['THE HASHES COME FROM OUTSIDE THIS REPOSITORY. TD1 asserts the values published by',
      'assets/eip-712/Example.js in ethereum/EIPs -- the reference implementation the spec',
      'links to -- and independently republished by Example.sol, by eth-sig-util\'s V3 and V4',
      'snapshots, and by Mrtenz/eip-712.',
      '',
      'That matters more than it looks. The firmware C, the hdwallet TypeScript and the python',
      'client were written by one hand against one reading of the spec. Three of them agreeing',
      'proves the reading is SELF-CONSISTENT and nothing more; a shared misreading would produce',
      'three consistent wrong answers. It cannot produce these two numbers.',
      '',
      'HARDWARE, 2026-08-21, K1-14AM, unsigned build of the 7.15 line:',
      '  9 screens, one per leaf; all rendered correctly per operator review',
      '  42-character addresses displayed IN FULL -- the truncation class that shipped as a',
      '  bug at >42 chars does not reproduce',
      '  domainSeparator and messageHash matched the published values on silicon',
      '  device address 0x73d0385F4d8E00C5e6504C6030F47BF6212736A8, same as the emulator',
      '',
      'Device-driven typed-data review is available with AdvancedMode off. Blind typed-hash',
      'signing and runtime-provider annotation have separate policy gates.',
      'The dated hardware observation above is historical, not acceptance of this candidate.'],
     [('TD1', 'test_msg_eip712_streaming', 'test_spec_example_matches_the_published_hashes',
       'The device\'s own hashes equal the EIP-712 reference implementation\'s',
       'The canonical Mail/Person document. Mail references Person TWICE, so the walk pushes a '
       'child frame, derives Person\'s typeHash through its own dependency closure, folds it to 32 '
       'bytes and hands it back to the parent -- the nested-struct machinery, exercised rather '
       'than reasoned about. Forty round trips. domainSeparator '
       'f2cee375...912090f and messageHash c52c0ee5...4b371e, both published, both matched on '
       'hardware and in the emulator.',
       ['Domain name', 'Domain version', 'chainId', 'verifyingContract (42 chars, in full)',
        'From name: Cow', 'From wallet', 'To name: Bob', 'To wallet', 'contents']),
      ('TD2', 'test_msg_eip712_streaming', 'test_array_of_structs_walks',
       'An array of structs walks and signs',
       'Arrays hash WITHOUT a typeHash prefix -- enc(array) is the keccak of the concatenated '
       'element encodings and nothing else -- so getting this wrong yields a digest no verifier '
       'reproduces rather than an error anyone would notice. Arrays were refused entirely until a '
       'kilobyte was reclaimed from MAX_DECODE_SIZE: at 13 KB the ARM image missed the linker\'s '
       '16,384 B runtime-reserve gate by 204 bytes, at 12 KB it clears it by 812.',
       []),
      ('TD3', 'test_msg_eip712_streaming',
       'test_fixed_array_length_must_match_the_declared_size',
       'A fixed dimension must match the document',
       'address[2] carrying three elements is refused. The dimension is part of the type string '
       'and therefore part of typeHash, and the COUNT is the only thing the device is ever told -- '
       'accept a different one and it signs a document whose type declares another, with nothing '
       'downstream able to notice.',
       []),
      ('TD4', 'test_msg_eip712_streaming', 'test_advanced_mode_is_not_required_for_structured_review',
       'Structured review works with AdvancedMode off',
       'Disables AdvancedMode, walks the canonical Mail document, and requires a typed-data '
       'signature with the independently published domain and message hashes. This exercises '
       'device-driven review; it does not enable the separate blind typed-hash endpoint.',
       []),
      ('TD5', 'test_msg_eip712_streaming', 'test_real_safe_multisend_approve_names_weth',
       'A real Safe MultiSend\'s unlimited WETH approve names WETH',
       'The real Safe batch (approve(max) of WETH, then a CoW order) signs with the reference '
       'hashes, and its warning reads "spend ALL your WETH", as on 7.16.0. A 7.17 alpha token '
       'table had dropped WETH and showed only its contract address.',
       ['UNLIMITED approval: spend ALL your WETH'])]),

]

# A section may span adjacent release lines even when individual native tests
# landed later. Filter those rows before validation so a 7.14.3 report cannot
# demand 7.15-only binaries, while 7.15 still requires the coverage.
_TEST_MIN_VERSION = {
    ('Storage', 'PinKdfRewrapsToActiveVersionAfterCorrectPin'): '7.15.0',
    ('Storage', 'PinUnlocksAfterRebootUnderV17'): '7.15.0',
    ('Storage', 'PinKdfV2FlagIsVersionedInV19'): '7.15.0',
    ('test_msg_solana_schema_v2',
     'test_certified_soltoshi_join_reviews_every_screen'): '7.16.0',
    ('test_msg_solana_schema_v2',
     'test_certified_soltoshi_join_priority_fee_names_fee_payer'): '7.16.0',
    ('test_msg_solana_schema_v2',
     'test_certified_soltoshi_join_untrusted_definition_shows_base_units'): '7.16.0',
    ('test_msg_solana_schema_v2',
     'test_certified_soltoshi_join_ignores_blind_sign_policy'): '7.16.0',
    ('test_msg_solana_two_step', 'test_legacy_transfer'): '7.17.0',
    ('test_msg_solana_two_step', 'test_v0_transfer'): '7.17.0',
    ('test_msg_solana_two_step', 'test_certified_relay_deposit'): '7.17.0',
    ('test_msg_solana_two_step', 'test_decline_then_review_again'): '7.17.0',
    ('test_msg_solana_two_step', 'test_unchanged_blockhash_consumes_review'): '7.17.0',
    ('test_msg_solana_two_step', 'test_changed_amount_consumes_review'): '7.17.0',
    ('test_msg_solana_two_step', 'test_feature_poll_cancels_review'): '7.17.0',
    ('test_msg_solana_two_step', 'test_near_sol_order_refuses_certified_review'): '7.17.0',
    ('test_msg_tron_signtx',
     'test_tron_usdt_unlimited_approve_names_spender'): '7.17.0',
    ('test_msg_tron_signtx', 'test_tron_usdt_approve_shows_amount'): '7.17.0',
    ('test_msg_tron_signtx', 'test_tron_freeze_v2'): '7.17.0',
    ('test_msg_tron_signtx', 'test_tron_vote_witness'): '7.17.0',
    ('test_msg_ethereum_message',
     'test_ethereum_sign_safe_tx_hash_shows_hex'): '7.17.0',
    ('test_msg_ethereum_signtx', 'test_ethereum_unichain_amounts_read_eth'): '7.17.0',
    ('test_msg_ethereum_erc7730_runtime',
     'test_native_placeholder_alias_reads_as_the_native_coin'): '7.17.0',
    ('test_msg_eip712_streaming',
     'test_real_safe_multisend_approve_names_weth'): '7.16.0',
    ('test_msg_setpinfailurelimit', 'test_needs_a_pin'): '7.17.0',
    ('test_msg_setpinfailurelimit', 'test_rejects_limit_above_max'): '7.17.0',
    ('test_msg_setpinfailurelimit',
     'test_limit_reached_wipes_and_last_try_needs_the_button'): '7.17.0',
    ('test_msg_setpinfailurelimit', 'test_declined_change_keeps_the_policy'): '7.17.0',
    ('test_msg_setpinfailurelimit', 'test_turned_off_never_wipes'): '7.17.0',
    ('test_msg_wipecode_setup',
     'test_wipe_code_needs_initialized_device'): '7.17.0',
    ('test_msg_wipecode_setup',
     'test_setup_pin_equal_to_pre_setup_wipe_code_unlocks'): '7.17.0',
    ('test_msg_features_pin_failures', 'test_absent_without_pin'): '7.17.0',
    ('test_msg_features_pin_failures',
     'test_counts_wrong_pins_and_resets_on_correct_pin'): '7.17.0',
}

# Intermediate release-stack trees deliberately omit controls that land in a
# later adjacent slice.  The firmware reports the behaviours it implements
# (Features.capabilities); a capability-gated test skips with
# CAPABILITY_SKIP_PREFIX + name when the device does not report it, and
# parse_junit collects those names. Only these exact catalog rows are exempt
# while their capability is absent; a complete release reports every
# capability and remains strict.
_TEST_CAPABILITY = {
    ('Storage', 'PinKdfRewrapsToActiveVersionAfterCorrectPin'):
        'storage-v19-kdf',
    ('Storage', 'PinUnlocksAfterRebootUnderV17'): 'storage-v19-kdf',
    ('Storage', 'PinKdfV2FlagIsVersionedInV19'): 'storage-v19-kdf',
    ('test_msg_solana_lut_attestation',
     'test_attested_accounts_are_shown_and_blind_sign_still_follows'):
        'solana-lut-attestation',
    ('test_msg_solana_lut_attestation',
     'test_bad_signature_degrades_to_todays_flow'):
        'solana-lut-attestation',
    ('test_msg_solana_lut_attestation',
     'test_attestation_does_not_replay_onto_another_transaction'):
        'solana-lut-attestation',
    ('test_msg_solana_lut_attestation',
     'test_no_signer_loaded_means_no_extra_screens'):
        'solana-lut-attestation',
}

# Modules whose every row is gated in setUp on one staged capability.
_MODULE_CAPABILITY = {
    'test_msg_solana_two_step': 'solana-two-step-signing',
    'test_msg_ethereum_erc7730_safe': 'safe-typed-calls',
    'test_msg_monero_getaddress': 'monero-signing',
    'test_msg_monero_getwatchkey': 'monero-signing',
    'test_msg_monero_key_image': 'monero-signing',
    'test_msg_monero_sign_stream': 'monero-signing',
    'test_msg_ethereum_erc7730_runtime': 'erc7730-runtime-review',
    'test_msg_ethereum_certified_contacts': 'certified-contacts',
    'test_msg_native_certified_contacts': 'certified-contacts-all-chains',
}


CAPABILITY_SKIP_PREFIX = 'Staged release tree does not yet provide capability: '
# Capabilities the firmware under test did not report, from the skip reasons
# parse_junit read (never from the environment: the device decides).
JUNIT_MISSING_CAPABILITIES = set()


# Each row belongs to an existing section. The minimum applies to the
# evidence requirement, including tests which also run on older releases.
_DEVICE_ROWS = (
    ('E25', 'test_msg_near_swap', 'test_reviews',
     'Review signed 1Click orders',
     'Show the deposit first, then the minimum, payout and refund on every route.'),
    ('E26', 'test_msg_near_swap', 'test_deposits',
     'Match the signed deposit',
     'A payment equal to the signed deposit replaces its output page; each proof is used once.'),
    ('E27', 'test_msg_near_swap', 'test_wrong_recipient',
     'Change the recipient', 'A different recipient must never get the deposit label.'),
    ('E28', 'test_msg_near_swap', 'test_different_amount',
     'Change the deposit amount',
     'A different amount to the deposit is refused before signing, and the device says why.'),
    ('E29', 'test_msg_near_swap', 'test_different_asset',
     'Change the deposit asset',
     'Another coin or token to the deposit is refused before signing, and the device says why.'),
    ('E30', 'test_msg_near_swap', 'test_respelled_deposit',
     'Respell the deposit address',
     'Another letter case or an added destination tag is refused, not signed as another address.'),
    ('E31', 'test_msg_near_swap', 'test_other_moves',
     'Send data to the deposit',
     'A request with data sent to the deposit is refused before signing.'),
    ('L12', 'test_msg_bitcoin_only_variant', 'test_near_swap_has_no_capability_or_handler',
     'Keep 1Click out of Bitcoin-only firmware',
     'The device omits the capability and rejects the operation as unknown.'),
    ('B34', 'test_msg_getaddress_digidollar', 'test_vector',
     'Derive a DigiDollar address',
     "m/86'/20'/0'/0/0 on the all seed gives DD2U8s5LVSRvkrvtwhDknHnSEYdrYYGfdc1CKG2w6Lwk1f69rU1P; without the flag the same key gives its dgb1p address."),
    ('B35', 'test_msg_getaddress_digidollar', 'test_matches_the_taproot_output_key',
     'Encode the taproot output key',
     'For receive and change indices 0-4, the DD address encodes the witness program of the device\'s own dgb1p address.'),
    ('B36', 'test_msg_getaddress_digidollar', 'test_show_display',
     'Show a DigiDollar address',
     'The device shows the path as DigiDollar m/86\'/20\'/0\'/0/0, then the whole address, then its QR.'),
    ('B37', 'test_msg_getaddress_digidollar', 'test_refusals',
     'Refuse other DigiDollar address requests',
     'Another coin, script type, purpose, coin type, chain, depth, hardening or a multisig request is refused before any address screen.'),
    ('B38', 'test_msg_signtx_digidollar', 'test_digidollar_version_is_refused',
     'Refuse DigiDollar transactions',
     'A version with 0x0770 in its low 16 bits is refused under Bitcoin, and under DigiByte unless it is a transfer (0x02000770) and the firmware signs transfers; nothing continues it.'),
    ('B39', 'test_msg_signtx_digidollar', 'test_zero_value_taproot_input_is_refused',
     'Refuse zero-value taproot inputs outside a reviewed DigiDollar transfer',
     'Spending one outside a reviewed DigiDollar transfer could burn the DigiDollar it carries; it is refused under DigiByte and Bitcoin, and nothing continues it.'),
    ('B40', 'test_msg_signtx_digidollar', 'test_one_satoshi_taproot_input_is_accepted',
     'Accept a one-satoshi Taproot input',
     'Control for B39: a nonzero taproot input continues to the outputs.'),
    ('B41', 'test_msg_signtx_digidollar', 'test_transfer_with_change',
     'Send DigiDollar with change',
     'Sends $3.00 of a $10.00 carrier to a DD address with $7.00 back; the device shows the whole address, both changes and the fee, and signs the transaction regtest DigiByte Core v9.26.5 mined. Declining the last screen cancels first and ends the signer.'),
    ('B42', 'test_msg_signtx_digidollar', 'test_exact_transfer',
     'Send a whole DigiDollar carrier',
     'Sends all $10.00 with no DigiDollar change, byte for byte the transaction DigiByte Core accepted.'),
    ('B43', 'test_msg_signtx_digidollar', 'test_change_before_payee',
     'Put the DigiDollar change first',
     'The record follows the carriers in output order, so change before the payee signs the transaction DigiByte Core accepted.'),
    ('B44', 'test_msg_signtx_digidollar', 'test_spends_keepkey_change',
     "Spend the device's DigiDollar change",
     "The $7.00 change carrier is proven from its transaction's record and spent: $2.00 to a DD address, $5.00 back, mined on regtest."),
    ('B45', 'test_msg_signtx_digidollar', 'test_refuses_unproven_inputs',
     'Refuse unproven DigiDollar inputs',
     'Mint, redeem and plain sources, a record before its carrier, a changed record, a DigiByte output spent as a carrier and a lone input are refused before signing.'),
    ('B46', 'test_msg_signtx_digidollar', 'test_refuses_other_outputs',
     'Refuse other DigiDollar outputs',
     'Unbalanced or miscounted records, amounts under $1.00 or over $100,000, a record not last, a second payee, a DigiByte payee and change to another account are refused.'),
    ('B47', 'test_msg_signtx_digidollar', 'test_refuses_duplicate_payment',
     'Warn on a repeated DigiDollar payment',
     'The same DigiDollar payment from other inputs shows the duplicate-payment warning and is cancelled.'),
    ('B48', 'test_msg_signtx_digidollar', 'test_fee_over_threshold',
     'Warn on a high DigiDollar fee',
     "A fee above 60000 sat/byte, a rate that covers what DigiByte Core's own builder pays, is warned about, naming that rate, after the change screens and before the last screen, and declining it cancels; outside a transfer a 0.01 DGB fee is still warned about, with DigiByte's usual rate."),
    ('B49', 'test_msg_signtx_digidollar', 'test_outputs_changed_after_review_are_refused',
     'Refuse outputs changed after review',
     'A record sent differently when the transaction is assembled, or a payee that no longer compiles, is refused right after that output and before any signature; the reviewed outputs sign the mined transaction.'),
    ('B50', 'test_msg_signtx_digidollar', 'test_fee_threshold_counts_digidollar_outputs',
     'Count DigiDollar outputs in the fee check',
     'The DD payee and the record count at their real size (estimated weight 1,104): on variants of the mined transfer with less DGB change, a 0.1656 DGB fee is not warned about, one satoshi more is.'),
    ('B51', 'test_msg_getaddress_digidollar', 'test_reference_decoder_refuses_bad_addresses',
     'Check the reference decoder',
     'The test decoder the address vectors rest on refuses a changed checksum or prefix, and, with valid checksums, witness version 2, nonzero padding and a 31-byte program, also under python -O.'),
    ('B52', 'test_msg_getaddress_digidollar', 'test_client_requires_the_capability',
     'Ask only firmware that has DigiDollar addresses',
     'Without capability 40 the client refuses to send the flag, sending nothing, since older firmware would ignore it and answer with the dgb1p address. Capabilities 40 and 41 and the flag (GetAddress field 6) are pinned.'),
    ('L13', 'test_msg_bitcoin_only_variant', 'test_digidollar_has_no_capability_and_is_refused',
     'Keep DigiDollar out of Bitcoin-only firmware',
     'The device omits both DigiDollar capabilities, refuses the address flag, and refuses DigiDollar versions and zero-value taproot inputs.'),
    ('C41', 'test_msg_changepin', 'test_set_failed',
     'Mismatched entries leave the PIN unset',
     'The first PIN setup fails when the two entries differ. A protected ping still succeeds without a PIN.'),
    ('C42', 'test_msg_changepin', 'test_set_failed_2',
     'A failed PIN change keeps the original PIN',
     'Two different replacement entries fail after the current PIN is accepted. The original PIN remains active.'),
    ('C43', 'test_msg_recoverydevice_cipher', 'test_unknown_word_count_failure_aborts_recovery',
     'An invalid word count ends recovery',
     'After the device rejects the word count, the host cannot continue entering recovery characters.'),
    ('C44', 'test_msg_recoverydevice_cipher', 'test_vuln1971',
     'A stray recovery message preserves the wallet',
     'The wallet keeps the same Testnet address after a recovery completion message arrives outside recovery.'),

    ('U9', 'test_storage_version_gate', 'test_unframed_v16_blob_upgrades_without_wiping',
     'An older V16 wallet survives the upgrade',
     'The emulator migrates a V16 record without the optional CRC envelope and checks the wallet address.'),
    ('U10', 'test_storage_version_gate', 'test_every_ladder_version_is_dispatched',
     'Every declared format has a load rule',
     'The source check matches each declared storage version to a branch in the firmware loader.'),
    ('U11', 'test_storage_version_gate', 'test_every_dispatched_version_either_reads_or_refuses',
     'Each format has one outcome',
     'Every loader branch must either read a record or explicitly refuse it. A missing decision fails the check.'),
    ('U12', 'test_storage_version_gate', 'test_the_version_this_firmware_writes_can_be_read_back',
     'The loader recognizes the current write format',
     'The source check verifies that the current storage version has a reader in this build.'),
    ('U13', 'test_storage_version_gate', 'test_burned_versions_agree_between_the_ladder_and_the_dispatch',
     'Retired format numbers match the loader',
     'The declared list of burned version numbers must agree with the loader branches that reject those records.'),
    ('U14', 'test_storage_version_gate', 'test_no_shipped_version_is_burned',
     'Shipped storage formats stay outside the burned set',
     'The source check compares burned format numbers with the last shipped storage version.'),
    ('U15', 'test_storage_version_gate', 'test_an_unrecognised_version_reaches_the_wipe_path',
     'An invalid storage record can trigger a reset',
     'The source check covers the StorageVersion_NONE reset path. A newer normal format returns SUS_TooNew before this switch.'),

    ('N8', 'test_msg_ton_signtx', 'test_ton_clear_sign_desktop_transfer',
     'Review a verified TON transfer with Advanced Mode off',
     'Four confirmations cover the recipient and amount, memo, fee warning and transaction settings. '
     'The test verifies the signature against the transfer hash and wallet key.'),
    ('N9', 'test_msg_ton_signtx', 'test_ton_clear_sign_refuses_host_amount_lie',
     'An amount mismatch stops the transfer',
     'A difference of one nanoton from the hashed transfer causes rejection before any confirmation appears.'),
    ('N10', 'test_msg_ton_signtx', 'test_ton_clear_sign_refuses_host_recipient_lie',
     'A substituted recipient stops the transfer',
     'The device refuses a valid replacement address that disagrees with the transfer hash.'),
    ('N11', 'test_msg_ton_signtx', 'test_ton_clear_sign_refuses_missing_seqno',
     'A verified transfer needs its sequence number',
     'Omitting the sequence number prevents the device from reconstructing the transaction and it refuses to sign.'),
    ('N12', 'test_msg_ton_signtx', 'test_ton_get_address',
     'Request a TON address',
     'The host requests an address for the test wallet and checks that the device returns one.'),
    ('N13', 'test_msg_ton_signtx', 'test_ton_sign_deterministic',
     'Repeat a verified transfer',
     'The same account and WalletV4R2 transfer produce the same signature twice.'),
    ('N14', 'test_msg_ton_signtx', 'test_ton_sign_different_accounts',
     'Different accounts sign independently',
     'Two account paths sign the same transfer hash. The resulting signatures differ.'),
    ('N15', 'test_msg_ton_signtx', 'test_ton_sign_with_empty_memo',
     'Sign a transfer with an empty comment',
     'A verified transfer with no comment bytes matches the independently computed signing hash.'),
    ('N16', 'test_msg_ton_signtx', 'test_ton_sign_with_long_memo',
     'Sign a transfer with a long comment',
     'A 120-byte comment exercises a referenced cell in the independently computed signing hash.'),
    ('N17', 'test_msg_ton_signtx', 'test_ton_sign_workchain_zero',
     'Specify the TON basechain explicitly',
     'A transfer to workchain zero produces a nonzero 64-byte signature.'),
    ('N18', 'test_msg_ton_signtx', 'test_ton_sign_workchain_default',
     'Omit the optional workchain',
     'The signature matches the same transaction with its workchain supplied explicitly.'),
    ('N19', 'test_msg_ton_signtx', 'test_ton_sign_empty_raw_tx',
     'Reject an empty TON payload',
     'An empty transaction is refused with Advanced Mode enabled.'),
    ('N20', 'test_msg_ton_signtx', 'test_ton_sign_oversized_raw_tx',
     'Reject an oversized TON payload',
     'A 1,025-byte transaction exceeds the 1,024-byte protocol limit. The request cannot complete.'),
)
for _id, _mod, _method, _title, _context in _DEVICE_ROWS:
    _tests = next(section[-1] for section in SECTIONS if section[0] == _id[0])
    _tests.append((_id, _mod, _method, _title, _context, []))
    _TEST_MIN_VERSION[_mod, _method] = '7.17.0'

# These controls are independent of staged feature flags. Both products
# require the shared controls, even when an unrelated capability is absent.
_DEVICE_PRODUCTS = {
    'test_msg_setpinfailurelimit': 'both',
    'test_msg_features_pin_failures': 'both',
    'test_msg_wipecode_setup': 'both',
    'test_msg_changepin': 'both',
    'test_msg_wipedevice': 'both',
    'test_storage_version_gate': 'both',
    'test_msg_recoverydevice_cipher': 'both',
    'test_msg_recoverydevice_cipher_dryrun': 'both',
    'test_msg_ton_signtx': 'full',
    'test_msg_near_swap': 'full',
    'test_msg_getaddress_digidollar': 'full',
    'test_msg_signtx_digidollar': 'full',
    'test_msg_bitcoin_only_variant': 'bitcoin-only',
}


def _gtest_disabled(classname, name):
    # GoogleTest disables a test or suite by a DISABLED_ name prefix. Match only
    # that prefix, so parameter text such as test_x[DISABLED_Y] stays a pass.
    return any(part.startswith('DISABLED_')
               for part in re.split(r'[./]', classname) + [name])


def _junit_status(tc):
    if tc.find('failure') is not None:
        return 'fail'
    if tc.find('error') is not None:
        return 'error'
    skipped = tc.find('skipped')
    if skipped is not None:
        # Only the matching census test can attest to a missing capability.
        reason = skipped.get('message', '')
        if reason.startswith(CAPABILITY_SKIP_PREFIX):
            capability = reason[len(CAPABILITY_SKIP_PREFIX):].strip()
            if (('.' + tc.get('classname', '')).endswith(
                    '.test_firmware_capabilities.TestFirmwareCapabilities')
                    and tc.get('name') == 'test_' + capability.replace('-', '_')):
                JUNIT_MISSING_CAPABILITIES.add(capability)
        return 'skip'
    if (tc.get('status', 'run') != 'run' or tc.get('result', 'completed') != 'completed'
            or tc.get('disabled', 'false') not in ('false', '0')
            or _gtest_disabled(tc.get('classname', ''), tc.get('name', ''))):
        return 'skip'
    return 'pass'


def _active_sections(fw_version):
    active = []
    for letter, title, minimum, background, flow, tests in SECTIONS:
        if not ver_ge(fw_version, minimum):
            continue
        filtered = [
            test for test in tests
            if ver_ge(fw_version,
                      _TEST_MIN_VERSION.get((test[1], test[2]), minimum))
        ]
        active.append((letter, title, minimum, background, flow, filtered))
    return active

# ---------------------------------------------------------------
# Render
# ---------------------------------------------------------------
def _audit_catalog():
    """Structural check on SECTIONS, run on every render.

    A catalog entry with a blank context renders as a bare test name, which is
    exactly the row a human auditor cannot evaluate -- VG4 shipped that way and
    nothing complained. Duplicate ids or letters silently overwrite each other
    in cross-references. Cheap to assert, and the report is evidence.
    """
    letters, ids = set(), set()
    for letter, title, mf, bg, notes, tests in SECTIONS:
        assert letter not in letters, 'duplicate section letter %s' % letter
        letters.add(letter)
        assert (bg or '').strip(), 'section %s has no background' % letter
        for t in tests:
            assert len(t) == 6, 'malformed entry in section %s: %r' % (letter, t)
            tid, mod, meth, ttl, ctx, scr = t
            assert tid not in ids, 'duplicate test id %s' % tid
            ids.add(tid)
            assert (ttl or '').strip(), '%s has no title' % tid
            for text in (ctx.values() if isinstance(ctx, dict) else (ctx,)):
                assert (text or '').strip(), '%s has no context -- it would render as a bare name' % tid


_INK = (0.06, 0.15, 0.23)
_TEAL = (0.01, 0.40, 0.38)
_SLATE = (0.27, 0.35, 0.41)
_RULE = (0.82, 0.87, 0.88)
_PALE = (0.93, 0.97, 0.96)
_WARN = (0.61, 0.30, 0.03)
_CHAPTERS = ('Executive summary', 'Upgrade compatibility', 'Device security',
             'Supported features', 'Device walkthroughs', 'Evidence gaps',
             'Technical appendix')


class _Book:
    """Keep each test's description and first pair of frames together."""
    def __init__(self, version, label):
        self.pdf = PDF()
        self.lines = []
        self.footer = 'KeepKey    /    ' + version + '    /    ' + label[:52]
        self.section = ''

    def put(self, y, size, text, style=False, color=_INK, x=40):
        self.lines.append((y, size, text, style, color, x))

    def bar(self, y, h=1, color=_RULE):
        self.lines.append(('BOX', 40, y, 532, h, color))

    def finish(self):
        if self.lines:
            self.pdf.add_page(self.lines)
            self.lines = []

    def page(self, chapter=None, section=''):
        self.finish()
        if chapter:
            self.chapter = chapter
            self.section = section
            title = section or _CHAPTERS[chapter-1]
            self.pdf.bookmarks.append(('%02d   %s' % (chapter, title), len(self.pdf.pages)))
        self.put(750, 9, 'KEEPKEY    /    FIRMWARE REVIEW', True, _TEAL)
        self.put(750, 9, '%02d    %s' % (self.chapter, _CHAPTERS[self.chapter-1]), True, _SLATE, 432)
        self.bar(736, 1.5, _TEAL)
        self.bar(42)
        self.put(25, 8, self.footer, False, _SLATE)
        self.y = 717
        if not chapter and self.section:
            self.text(self.section + '   /   continued', 11, True, _TEAL)
            self.y -= 5

    def need(self, height):
        if self.y - height < 49:
            self.page()

    def text(self, text, size=10, style=False, color=_INK, gap=0):
        for line in _fit_text(text, size, bool(style)):
            self.need(size + 4)
            self.y -= size
            self.put(self.y, size, line, style, color)
            self.y -= 4
        self.y -= gap

    def title(self, title):
        self.text(title, 25, 'display', gap=10)

    def sub(self, title):
        self.need(58)
        self.y -= 8
        self.text(title, 12, True, _TEAL, 3)

    def table(self, headings, rows, xs):
        def line(values, header):
            cells = [_fit_text(str(value), 9, header, end-start-12)
                     for value, start, end in zip(values, xs, xs[1:] + [572])]
            h = 11 * max(map(len, cells)) + 9
            if not header and self.y - h < 49:
                self.page()
                line(headings, True)
            if header:
                self.bar(self.y-h, h, _PALE)
            for x, cell in zip(xs, cells):
                for j, part in enumerate(cell):
                    self.put(self.y-13-11*j, 9, part, header, _TEAL if header else _INK, x+6)
            self.y -= h
            self.bar(self.y, 0.6)
        self.need(60)
        line(headings, True)
        for values in rows:
            line(values, False)
        self.y -= 10

    def case(self, row, status, paths, context, missing, product):
        tid, mod, method, title, _, _ = row
        label = ('--  ' if status == 'skip' else '') + tid + '  ' + method
        color = {'pass': _TEAL, 'skip': _WARN, '': _WARN}.get(status, RED)
        info = '(%s.py)' % mod if mod.startswith('test_') else 'Native suite  ' + mod
        if missing:
            context += '  No capture provided for this review.'
        estimate = (45 + len(_fit_text(title, 12, True))*16
                    + len(_fit_text(context, 10))*14 + (88 if paths else 0))
        self.need(estimate)
        self.bar(self.y, 0.8)
        self.y -= 7
        self.text(title, 12, True)
        self.text(context, 10, False, _SLATE, 1)
        badge = product + '   /   ' + (status or 'missing').upper()
        if _text_width(label, 9) > 532 - _text_width(badge, 8, True) - 10:
            self.text(badge, 8, True, color)
        else:
            self.put(self.y-9, 8, badge, True, color, 572-_text_width(badge, 8, True))
        self.text(label, 9)
        self.text(info, 7, False, _SLATE, 4)
        for start in range(0, len(paths), 2):
            if self.y < 137:
                self.page()
                self.text(tid + '    /    ' + title, 12, True)
                self.text(context, 10, False, _SLATE, 5)
            for j, path in enumerate(paths[start:start+2]):
                x, top = 40+274*j, self.y-0.25*j
                self.put(top-8, 8, '%02d / %02d     %s' % (start+j+1, len(paths), path.name),
                         True, _TEAL, x)
                name = self.pdf.register_image(str(path))
                self.lines.append(('IMG', x, top-77, 256, 64, name))
            self.y -= 87
        self.y -= 8


def _frames(root, module, method):
    if not root:
        return []
    directory = Path(root) / module.replace('test_', '', 1) / method
    indexed = {}
    if directory.is_dir():
        for path in directory.iterdir():
            match = re.fullmatch(r'btn([0-9]+)\.png', path.name)
            if match:
                n = int(match[1])
                if n in indexed:
                    raise ValueError('Duplicate capture number in %s' % directory)
                indexed[n] = path
    return [indexed[n] for n in sorted(indexed)]


def _records(path):
    if not path:
        return []
    records = []
    for tc in ET.parse(path).iter('testcase'):
        cls = tc.get('classname', '')
        module = next((p for p in cls.split('.') if p.startswith('test_')), cls)
        skipped = tc.find('skipped')
        reason = skipped.get('message', '') if skipped is not None else ''
        records.append((module, tc.get('name', ''), _junit_status(tc), ' '.join(reason.split())))
    return records


def _counts(records):
    outcomes = collections.Counter(row[2] for row in records)
    return (len(records), outcomes['pass'], outcomes['skip'], outcomes['fail'] + outcomes['error'])


_REVIEW_MODULES = (('Solana', 'test_msg_solana_schema_v4'),
                   ('Safe', 'test_msg_ethereum_erc7730_safe_nested'),
                   ('Bridges', 'test_msg_ethereum_erc7730_bridges'))


def _review_gaps(records, separate):
    """Credit only a unique successful check of the same identity, in its own column."""
    isolated = collections.defaultdict(list)
    for mod, name, status, _ in separate:
        isolated[mod, name].append(status)
    rows = []
    for label, module in _REVIEW_MODULES:
        gaps = [(mod, name) for mod, name, status, _ in records if mod == module and status == 'skip']
        if gaps:
            passed = sum(isolated[key] == ['pass'] for key in gaps)
            rows.append((label, len(gaps), passed, len(gaps)-passed))
    return rows


def _control_rows(products):
    groups = [('Set a PIN retry limit', ('PinFailureLimit',)),
              ('Recover the wallet', ('Recovery', 'RecoveryCipher')),
              ('Change a passphrase', ('PassphraseTransition', 'StoragePassphrase')),
              ('Use a security key', ('U2F', 'U2FWait')),
              ('Manage passkeys', ('CTAP2', 'CTAP2CBOR')),
              ('Lock after inactivity', ('AutoLockProgress',)),
              ('Read and migrate storage', ('Storage',))]
    for label, suites in groups:
        row = [label, ', '.join(suites)]
        for _, records in products:
            total, passed, _, _ = _counts([r for r in records if r[0] in suites])
            row.append('%d / %d' % (passed, total) if total else '-')
        yield row


def _products(junit_path, variant):
    if not junit_path:
        return []
    products = [('Full' if variant == 'full' else 'Bitcoin-only', _records(junit_path))]
    other = Path(junit_path).with_name('junit-merged-bitcoin-only.xml')
    if variant == 'full' and other.is_file() and other.resolve() != Path(junit_path).resolve():
        products.append(('Bitcoin-only', _records(other)))
    return products
def render(output_path, fw_version, results, screenshot_dir=None, variant='full',
           junit_path=None, isolated_junit=None, safe_junit=None):
    _audit_catalog()
    sections = _active_sections(fw_version)
    label = os.environ.get('KK_BUILD_LABEL', '').strip()
    identity = dict(item.split('=', 1) for item in label.split(' | ') if '=' in item)
    product = 'Full' if variant == 'full' else 'Bitcoin-only'
    products = _products(junit_path, variant)
    skip_reasons = {(product_name, mod, name): reason
                    for product_name, records in products
                    for mod, name, state, reason in records if state == 'skip'}
    supplemental = [(title, _records(path)) for title, path in
                    [('Review checks', isolated_junit), ('Safe regressions', safe_junit)] if path]
    gaps = _review_gaps(products[0][1], dict(supplemental).get('Review checks', [])) \
        if products and product == 'Full' else []
    ids, unique = {}, {}
    for *_, tests in sections:
        for tid, mod, name, *_ in tests:
            ids.setdefault((mod, name), []).append(tid)
            unique[mod, name] = _lookup(results, mod, name)
    files = {key: ([] if len(products) > 1 and key[0] == 'test_msg_bitcoin_only_variant'
                   else _frames(screenshot_dir, *key)) for key in unique}
    summary = collections.Counter(unique.values())
    v717 = ver_t(fw_version)[:2] == (7, 17)
    book = _Book(fw_version, identity.get('firmware', label)[:12] or product)
    book.page(1)
    book.title('KeepKey ' + fw_version)
    book.text('Product: ' + ('Full firmware' if variant == 'full' else product) +
              ('    /    Bitcoin-only companion results' if len(products) > 1 else ''), 11, True)
    if 'firmware' in identity:
        book.text('Firmware   ' + identity['firmware'], 9, False, _SLATE)
    if 'python' in identity:
        book.text('Test client   ' + identity['python'], 9, False, _SLATE)
    if 'run' in identity:
        book.text('Source   ' + identity['run'], 9, False, _SLATE)
    if 'report' in identity:
        book.text(identity['report'], 10, True, _WARN)
    columns = ['Evidence', 'Records', 'Passed', 'Skipped', 'Failed or error']
    xs = [40, 211, 285, 370, 448]
    if products:
        book.sub('Automated checks by product')
        book.table(columns, [[title, *_counts(rows)] for title, rows in products], xs)
        book.text('Every merged JUnit record counts once. A skip means the check did not run. '
                  'Separate runs do not change these totals.', 10, False, _SLATE)
    if gaps:
        skipped = sum(row[1] for row in gaps)
        book.sub('%d full-product skips need a dedicated test root' % skipped)
        book.table(['Review family', 'Broad skips', 'Passed separately', 'Unverified here'],
                   gaps, [40, 195, 295, 443])
        book.text('Only matching tests from the dedicated review run earn separate credit. '
                  'The Safe incident suite is a different set of checks.', 10, False, _SLATE)
    book.sub('Coverage in this report')
    book.text('%d distinct catalog tests    /    %d passed    /    %d skipped    /    %d failed or errored    /    %d missing' %
              (len(unique), summary['pass'], summary['skip'], summary['fail'] + summary['error'], summary['']),
              10, True)
    book.text('%d emulator captures across %d test sequences. Each sequence runs left to right, '
              'then down, in button capture order. The catalog is a subset of all recorded checks.' %
              (sum(map(len, files.values())), sum(bool(p) for p in files.values())))
    if v717:
        book.sub('Before upgrading')
        book.text('Full firmware writes storage V21. Firmware 7.16 cannot reopen that wallet. '
                  'Review the format and rollback limits on the next page before changing products or versions.')
    book.sub('Hardware verification remains open')
    book.text('This evidence covers source checks, native tests and emulators. Verify the signed upgrade, '
              'wallet identity, PIN protections, authenticator state and display on each physical product.')

    if v717:
        book.page(2)
        book.title('Which wallets can reopen?')
        book.text('The storage version is the format on flash. It changes independently of the firmware number.', 11)
        book.sub('Storage transitions in 7.17')
        book.table(['Wallet history', 'What the reader does'], [
            ('Full, V17 or V20', 'Migrates the wallet to V21. Older readers cannot safely interpret the updated PIN policies.'),
            ('Created on Bitcoin-only', 'The Bitcoin-only reader upgrades 10017 to 10021. Full refuses to open a Bitcoin-only record and preserves it.'),
            ('Full wallet on Bitcoin-only', 'Keeps the normal version range. Installing Bitcoin-only does not reclassify the wallet as created on that product.'),
            ('Retired alpha V18 or V19', 'These invalid records follow a reset and rewrite path. They do not get the newer-format preservation behavior.'),
        ], [40, 202])
        book.sub('Rollback can make a wallet inaccessible')
        book.text('The 7.16 reader treats V21 as too new and leaves the record intact. Other older readers '
                  'may reset unknown formats. A preserved record does not guarantee that an older release can use it.')
        book.sub('Asset support changes')
        book.text('Native EOS and Groestlcoin are retired on Full 7.17. Historical cases remain visible in the '
                  'results. Read the current refusal checks separately from older signing tests.')
        book.sub('Evidence to collect on each physical product')
        for step in ('1    Record the test wallet identity and enabled protections before the upgrade.',
                     '2    After the signed upgrade and reboot, compare addresses and authenticator credentials.',
                     '3    Check PIN enforcement and inactivity locking with a disposable test wallet.',
                     '4    Record the actual firmware digest, device revision and outcome of each step.'):
            book.text(step, 10, False, _SLATE, 3)
        book.text('See section U for the migration fixtures, source checks and evidence boundaries.', 10, True, _TEAL)

    book.page(3)
    book.title('What protects the wallet?')
    if v717:
        book.sub('Removing the PIN also turns off two erase protections')
        book.text('A successful PIN removal disables the duress PIN (wipe code) and the failed PIN limit. '
                  'Check that the confirmation discloses both consequences before approval. A successful '
                  'protocol exchange alone cannot establish what a person saw.')
        book.text('Verify the retry delay on real hardware. Emulator timing cannot establish the physical delay.', 10, True, _WARN)
        book.sub('Consent and privacy')
        book.text('Signing keys and viewing keys have different roles. Monero can export a private view '
                  'key with consent. It can reveal transaction information. The spend key is separate. '
                  'For private setup steps, a missing screen can be intentional. Read the test description.')
    if products:
        book.sub('Native tests by control')
        book.table(['User action', 'Native suites'] + [p for p, _ in products],
                   _control_rows(products), [40, 192, 414, 489][:2+len(products)])
        book.text('Each value shows passes / collected records. A dash means this file has no matching '
                  'records. These counts are already included in the product totals.', 10, False, _SLATE)
    book.sub('Where to find the evidence')
    book.text('Use the PDF bookmarks to open the relevant catalog section. The test identifier, method '
              'and suite identify its source. Native tests measure firmware behavior. Emulator screenshots '
              'record the rendered review, including repeated screens and requests for confirmation.')

    book.page(4)
    book.title('Find a review by action')
    book.text('Each cell shows passed / skipped / failed or errored / missing catalog entries in that '
              'product file. A missing record alone cannot establish support. Sections can share tests.', gap=8)
    order = [('Set up and protect', 'C K AU I U D L'),
             ('Check a recipient or request', 'J Q AB AN F SAFE TD EX V'),
             ('Transfer, sign or exchange', 'B E R A P H M W G S T N Y Z XMR O')]
    groups = {s[0]: s for s in sections}
    extra = [k for k in groups if k != 'X' and not any(k in keys.split() for _, keys in order)]
    if extra:
        order.append(('Additional coverage', ' '.join(extra)))
    sources = [(p, {(m, n): st for m, n, st, _ in records}) for p, records in products]
    sources = sources or [(product, unique)]
    for group, keys in order:
        rows = []
        for k in keys.split():
            if k not in groups:
                continue
            _, title, _, _, _, tests = groups[k]
            row = [k, title]
            for p, outcomes in sources:
                c = collections.Counter(outcomes.get((mod, name), '') for _, mod, name, *_ in tests)
                row.append('%d / %d / %d / %d' % (c['pass'], c['skip'], c['fail']+c['error'], c['']))
            rows.append(row)
        if rows:
            book.need(95)
            book.sub(group)
            book.table(['ID', 'Section'] + [p for p, _ in sources], rows, [40, 89, 360, 464][:2+len(sources)])

    def section_detail(section, chapter):
        k, title, _, background, flow, tests = section
        book.page(chapter, k + '    ' + title)
        book.title(k + '    ' + title)
        book.text(background, 10, gap=6)
        if k == 'XMR' and any(n == 'test_core_verifies_fresh_streamed_transactions'
                              for _, _, n in skip_reasons):
            book.text('The merged run skipped fresh transaction verification by Monero Core. '
                      'Passing fixtures do not establish that Core accepted newly signed transactions.',
                      10, True, _WARN, 5)
        for line in flow:
            if line.strip():
                book.text(line, 9, False, _SLATE)
            else:
                book.y -= 4
        book.y -= 10
        for test in tests:
            tid, mod, name, _, context, screens = test
            key = mod, name
            shown = files[key]
            source = product
            if mod == 'test_msg_bitcoin_only_variant' and len(products) > 1:
                source = 'Bitcoin-only'
                shown = []
            text = _ctx_for(fw_version, context)
            if len(ids[key]) > 1:
                text += '  Also indexed as ' + ', '.join(t for t in ids[key] if t != tid) + '.'
            if tid in ('EX25', 'EX27', 'EX34', 'EX38') and ver_ge(fw_version, '7.16.0'):
                test = (tid, mod, name, 'Before 7.16  /  ' + test[3], context, screens)
                text = 'Historical behavior only. ' + text
            if unique[key] == 'skip':
                reason = skip_reasons.get((source, mod, name))
                text += '  Skipped. ' + (reason or 'No reason recorded for this entry.')
            missing = unique[key] != 'skip' and not shown and _screens_for(fw_version, mod, name, screens)
            book.case(test, unique[key], shown, text, missing, source)

    for _, keys in order:
        for k in keys.split():
            if k in groups:
                section_detail(groups[k], 5)
    book.page(6)
    book.title('What remains unverified?')
    book.text('A skip can reflect a retired feature, a product difference, a missing test fixture or a '
              'coverage gap. The reasons below come from the product files. A skipped check contributes '
              'no evidence that the behavior works.')
    if supplemental:
        book.sub('Separate full-firmware runs')
        book.table(columns, [[name, *_counts(rows)] for name, rows in supplemental], xs)
    for p, records in products:
        reasons = collections.Counter(r or 'Reason unavailable' for _, _, s, r in records if s == 'skip')
        if reasons:
            book.need(85)
            book.sub('%s    /    %d skipped' % (p, sum(reasons.values())))
            book.table(['Checks', 'Reported reason'], [(n, reason) for reason, n in reasons.most_common()], [40, 111])
    book.sub('Evidence boundaries')
    book.text('An emulator capture does not prove physical OLED readability, hardware timing or persistence '
              'across a real power failure. A passing vector does not certify the cryptographic implementation. '
              'Keep the device qualification record and specialist review with the release decision.')
    book.page(7)
    book.title('Trace a result to its source')
    book.text('The PDF indexes selected controls and historical regressions by test ID. '
              'Open test-evidence.html offline to search all merged records by product, suite, status or test name. '
              'Use the original XML files to reproduce the counts.' if products else
              'No source XML was supplied. Only the catalog and available results appear here.')
    if label:
        book.sub('Build and generator identity')
        for part in label.split(' | '):
            book.text(part, 9, False, _SLATE, 3)
    paths = [Path(junit_path)] if junit_path else []
    if len(products) > 1:
        paths.append(paths[0].with_name('junit-merged-bitcoin-only.xml'))
    paths.extend(Path(path) for path in (isolated_junit, safe_junit) if path)
    if paths:
        book.sub('Input checksums    /    SHA-256')
        for path in paths:
            book.text(path.name, 9, True)
            book.text(hashlib.sha256(path.read_bytes()).hexdigest(), 9, False, _SLATE, 4)
    book.sub('Reading the walkthroughs')
    book.text('Pass, skip, fail and error reflect the selected test record. Missing indicates no matching '
              'result. Numbered images use the original numeric button index, including identical consecutive '
              'frames. A test listed in two sections is counted once in the distinct catalog total.')
    if len(products) > 1:
        book.text('Section L uses Bitcoin-only results. Captures elsewhere are from Full firmware. '
                  'No Full image substitutes for a missing Bitcoin-only capture.')
    if 'X' in groups:
        section_detail(groups['X'], 7)
    book.finish()
    book.pdf.write(output_path)


def screenshot_filter(fw_version):
    """Return pytest -k expression for tests with non-empty screenshot expectations.

    This is the SINGLE SOURCE OF TRUTH for which tests need OLED capture.
    The shell script calls this instead of maintaining a hardcoded filter.
    Adding screenshots to a test in SECTIONS automatically includes it in CI Phase 1.
    """
    active = _active_sections(fw_version)
    terms = []
    for letter, title, mf, bg, fl, tests in active:
        for tid, mod, meth, ttl, ctx, scr in tests:
            if _screens_for(fw_version, mod, meth, scr):
                # Use (method and module) for unambiguous pytest -k matching
                terms.append(f'({meth} and {mod})')
    return ' or '.join(terms)


def screenshot_test_list(fw_version):
    """Return exact module::method selectors consumed by conftest.py."""
    active = _active_sections(fw_version)
    pairs = set()
    for _letter, _title, _mf, _bg, _fl, tests in active:
        for _tid, mod, meth, _ttl, _ctx, screens in tests:
            if _screens_for(fw_version, mod, meth, screens):
                pairs.add('%s::%s' % (mod, meth))
    return '\n'.join(sorted(pairs))


# Modules whose tests must actually RUN once the firmware is new enough to be
# catalogued for them -- a skip is a failure, not a waiver.
#
# The general rule below treats 'skip' as a design waiver, which is right for
# build-flag-gated features (bitcoin-only, zcash-privacy). It is wrong for a
# capability the build claims to have: every taproot test opens with
# requires_taproot(), so if that capability regressed, all six would skip and
# the report would still read green -- the report would be certifying coverage
# it never obtained. Listing a module here converts that silence into a failure.
# Mapped to the firmware version from which a skip becomes a failure. A
# version-blind set would fail every older-firmware run for a module that
# legitimately cannot exist yet.
MUST_RUN_MODULES = {
    'test_msg_ethereum_erc7730_safe': '7.17.0',
    'test_msg_monero_getaddress': '7.15.0',
    'test_msg_monero_getwatchkey': '7.15.0',
    'test_msg_monero_key_image': '7.15.0',
    'test_msg_monero_sign_stream': '7.15.0',
    'test_msg_authenticator_boundaries': '7.15.0',
    # Taproot did not exist at 7.0.0. That floor only ever held because this
    # table was applied to products that happen to carry taproot: 7.14.2
    # reports no supports_taproot and has no P2TR path in signing.c at all, so
    # requiring its six taproot cases to run demanded coverage the product
    # cannot have. The floor is the release taproot actually ships in, which
    # keeps the requirement binding on 7.14.3 and 7.15, both of which carry it.
    'test_msg_signtx_taproot': '7.14.3',
    'test_msg_getaddress_taproot': '7.14.3',
    # GH #516: all three Uniswap liquidity tests used to skip together on the
    # emulator, leaving a daily-driver signing path completely unexercised.
    'test_msg_ethereum_erc20_uniswap_liquidity': '7.16.0',
    # R-4.1. Gated on requires_message('LoadClearsignSigner'), so if provider
    # loading regressed, all four would skip and the report would certify a
    # feature it never exercised.
    'test_msg_solana_lut_attestation': '7.15.0',
    'test_msg_solana_two_step': '7.17.0',
    # Block 7b: every ERC-7730 runtime row in section EX is part of 7.15.
    'test_msg_ethereum_erc7730_runtime': '7.15.0',
    # Certified contacts: every row in section AB.
    'test_msg_ethereum_certified_contacts': '7.15.0',
    # Certified names: every row in section AN.
    'test_msg_ethereum_approve_names': '7.17.0',
}

# A module can be mandatory for the regular product while being intentionally
# absent from KK_BITCOIN_ONLY. Keep this narrower than MUST_RUN_MODULES: Taproot
# remains mandatory in both products, and the expected build variant comes from
# CI rather than the firmware identity being tested.
FULL_FEATURE_ONLY_MUST_RUN_MODULES = {
    'test_msg_tron_signtx',
    'test_msg_ethereum_erc7730_safe',
    'test_msg_monero_getaddress',
    'test_msg_monero_getwatchkey',
    'test_msg_monero_key_image',
    'test_msg_monero_sign_stream',
    'test_msg_ethereum_erc20_uniswap_liquidity',
    'test_msg_solana_two_step',
    'test_msg_solana_lut_attestation',
    'test_msg_ethereum_erc7730_runtime',
    'test_msg_ethereum_certified_contacts',
    'test_msg_ethereum_approve_names',
}


def screenshot_audit(fw_version, screenshot_root, junit_path=None):
    """Which SECTIONS tests captured fewer frames than they declared?

    The CI gate was `total PNG count > 0`, which a single captured suite
    satisfies. That cannot distinguish "captured everything" from "captured
    something": in the 7.14.2 round, 345 PNGs were produced while every suite
    the release actually changed captured zero, and the phase reported healthy.

    Returns (ok, missing) where missing contains
    (module, method, expected_count, captured_count). Skipped tests are not
    missing -- a version-gated test cannot draw.
    """
    import os as _os
    skipped = set()
    if junit_path and _os.path.exists(junit_path):
        import xml.etree.ElementTree as _ET
        root = _ET.parse(junit_path).getroot()
        suites = [root] if root.tag == 'testsuite' else root.findall('testsuite')
        for su in suites:
            for tc in su.findall('testcase'):
                if tc.find('skipped') is not None:
                    cn = tc.get('classname', '')
                    mod = next((p for p in cn.split('.') if p.startswith('test_')), '')
                    skipped.add((mod, tc.get('name')))

    active = _active_sections(fw_version)
    missing = []
    for letter, title, mf, bg, fl, tests in active:
        for tid, mod, meth, ttl, ctx, scr in tests:
            if not _screens_for(fw_version, mod, meth, scr):
                continue
            if (mod, meth) in skipped:
                continue
            d = _os.path.join(screenshot_root, mod.replace('test_', '', 1), meth)
            pngs = ([f for f in _os.listdir(d) if re.fullmatch(r'btn[0-9]+\.png', f)]
                    if _os.path.isdir(d) else [])
            if len(pngs) < len(scr):
                missing.append((mod, meth, len(scr), len(pngs)))
    return (len(missing) == 0, missing)


# Tests of behaviour a release deliberately removes, by the first firmware
# version without it. They skip there (requires_firmware_below), which is not
# a failure even in a must-run module.
RETIRED_FROM = {
    ('test_msg_ethereum_erc7730_runtime', m): '7.16.0' for m in (
        'test_embedded_call_is_shown_under_a_blind_sign_warning',
        'test_inner_call_without_a_definition_is_blind_in_715',
        'test_a_raw_value_too_long_to_capture_is_shown_blind',
        'test_an_inner_definition_the_device_refuses_falls_back_to_blind',
        'test_embedded_calls_inside_an_iteration_are_shown_blind',
        'test_a_call_at_depth_two_is_shown_blind',
        'test_a_refused_inner_call_does_not_blind_the_next_one',
    )
}
# From 7.15 an unlimited LP approval signs after a warning; the refusal test
# stops at 7.16 while its module becomes must-run there.
RETIRED_FROM[('test_msg_ethereum_erc20_uniswap_liquidity',
              'test_sign_uni_approve_liquidity_ETH_refused')] = '7.16.0'


# These four rows share a module with older TRON tests that have their own gates.
MUST_RUN_TESTS = {
    ('test_msg_tron_signtx', 'test_tron_usdt_unlimited_approve_names_spender'): '7.17.0',
    ('test_msg_tron_signtx', 'test_tron_usdt_approve_shows_amount'): '7.17.0',
    ('test_msg_tron_signtx', 'test_tron_freeze_v2'): '7.17.0',
    ('test_msg_tron_signtx', 'test_tron_vote_witness'): '7.17.0',
}


def validate_junit(fw_version, results, variant='full',
                   missing_capabilities=None):
    """Check SECTIONS tests against JUnit results. Returns (passed, failed_list).

    A test is considered failed if it appears in SECTIONS for this firmware version
    and the JUnit result is 'fail' or 'error' (not 'skip' or 'pass').
    Tests with no JUnit entry are treated as missing (also a failure).
    Tests that were skipped (gated by requires_message/requires_firmware) are OK,
    unless their module is in MUST_RUN_MODULES.
    """
    active = _active_sections(fw_version)
    if missing_capabilities is None:
        missing_capabilities = JUNIT_MISSING_CAPABILITIES
    failures = []
    for letter, title, mf, bg, fl, tests in active:
        for tid, mod, meth, ttl, ctx, scr in tests:
            status = _lookup(results, mod, meth)
            if status in ('fail', 'error'):
                failures.append((tid, mod, meth, status))
                continue
            if mod in _DEVICE_PRODUCTS and ver_ge(fw_version, '7.17.0'):
                if _DEVICE_PRODUCTS[mod] in ('both', variant) and status != 'pass':
                    reason = 'skipped-but-required' if status == 'skip' else 'missing'
                    failures.append((tid, mod, meth, reason))
                continue
            capability = (_TEST_CAPABILITY.get((mod, meth)) or
                          _MODULE_CAPABILITY.get(mod))
            if capability in missing_capabilities:
                continue
            if (status == 'skip' and
                    ver_ge(fw_version, RETIRED_FROM.get((mod, meth), '99.0.0'))):
                continue
            must_run = not (
                variant == 'bitcoin-only' and
                mod in FULL_FEATURE_ONLY_MUST_RUN_MODULES
            )
            required_from = MUST_RUN_TESTS.get((mod, meth),
                                               MUST_RUN_MODULES.get(mod, '99.0.0'))
            if status == 'skip' and must_run and ver_ge(fw_version, required_from):
                failures.append((tid, mod, meth, 'skipped-but-required'))
            elif not status:
                failures.append((tid, mod, meth, 'missing'))
    return (len(failures) == 0, failures)


def write_explorer(path, junit_path, isolated_junit=None, safe_junit=None, build_label='', variant='full'):
    """Write standalone HTML. Keep every JUnit record, including repeated tests."""
    import json
    import xml.etree.ElementTree as ET
    from collections import Counter
    from html import escape
    from pathlib import Path

    main = Path(junit_path)
    btc = main.with_name('junit-merged-bitcoin-only.xml')
    full = main.with_name('junit-merged.xml') if main == btc else main
    if variant == 'bitcoin-only':
        full, btc = None, main
    if not main.is_file():
        raise FileNotFoundError(main)
    records, summary = [], []
    for source, product, run in (
            (full, 'Full', 'Merged'),
            (btc, 'Bitcoin-only', 'Merged'),
            (isolated_junit, 'Full', 'Isolated reviews'),
            (safe_junit, 'Full', 'Safe recheck')):
        if not source or not Path(source).is_file():
            if run == 'Merged':
                summary.append(f'<tr><th scope="row">{product}</th><td colspan="5">No XML supplied</td></tr>')
            continue
        counts, suites = Counter(), []
        for event, item in ET.iterparse(source, events=('start', 'end')):
            tag = item.tag.rsplit('}', 1)[-1]
            if tag == 'testsuite':
                if event == 'start':
                    suites.append(item.get('name', ''))
                else:
                    suites.pop()
            elif tag == 'testcase' and event == 'end':
                cls, name = item.get('classname', ''), item.get('name', '')
                suite = next((s for s in cls.split('.') if s.startswith('test_')),
                             (suites and suites[-1]) or cls or 'Unnamed')
                result, note = 'Passed', ''
                for kind, label in [('failure', 'Failed'), ('error', 'Error'), ('skipped', 'Skipped')]:
                    reason = next((c for c in item if c.tag.rsplit('}', 1)[-1] == kind), None)
                    if reason is not None:
                        result = label
                        note = '\n'.join(dict.fromkeys(filter(None, (
                            reason.get('message', ''), ''.join(reason.itertext()).strip()))))
                        break
                if result == 'Passed' and (
                        item.get('status', 'run') != 'run' or item.get('result', 'completed') != 'completed'
                        or item.get('disabled', 'false') not in ('false', '0') or _gtest_disabled(cls, name)):
                    result, note = 'Skipped', 'Disabled or incomplete in JUnit'
                counts[result] += 1
                records.append([run, product, result, suite, cls, name, note, item.get('time', ''),
                                ' / '.join(suites)])
                item.clear()
        title = product if run == 'Merged' else f'{product} · {run}'
        summary.append(f'<tr><th scope="row">{title}<small>{escape(Path(source).name)}</small></th>'
                       f'<td>{sum(counts.values()):,}</td>' + ''.join(
                           f'<td>{counts[s]:,}</td>' for s in ('Passed', 'Skipped', 'Failed', 'Error')) + '</tr>')

    # Never interpolate source strings into executable script or parse them as HTML.
    payload = json.dumps(records, separators=(',', ':')).replace('<', r'\u003c')
    payload = payload.replace('>', r'\u003e').replace('&', r'\u0026')
    page = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>KeepKey firmware test evidence</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6f8;color:#112e47;font:16px/1.5 system-ui,sans-serif}
main{max-width:1140px;margin:auto;background:white;padding:clamp(16px,4vw,52px);border-top:6px solid #00746b}
header{display:flex;flex-wrap:wrap;justify-content:space-between;color:#00665e;font-size:14px;font-weight:650;gap:8px}
h1{font-size:clamp(26px,4vw,40px);margin:16px 0 4px}p{margin:0 0 18px;max-width:78ch;color:#40596d}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:11px 9px;border-bottom:1px solid #d5dfe5;vertical-align:top}
thead{background:#112e47;color:white}.scroll{overflow:auto}.totals{min-width:560px;font-variant-numeric:tabular-nums}
.totals td,.totals thead th:not(:first-child){text-align:right}small{display:block;color:#415e70;font-size:13px;font-weight:400}
form{display:grid;grid-template-columns:2fr repeat(4,1fr) auto;align-items:end;gap:12px;margin:30px 0 14px}
label{display:block;font-weight:600;font-size:14px;min-width:0}button,select,input{font:inherit;color:inherit;border:1px solid #758b9b;border-radius:5px;padding:9px;background:white;min-height:44px}
select,input{width:100%;font-size:16px;font-weight:400;margin-top:4px}button{cursor:pointer;font-weight:600;color:#00665e}
button:disabled{color:#566a78;background:#eff3f6;cursor:default}button:hover:enabled{background:#e3f6f3}
:focus-visible{outline:3px solid #00746b;outline-offset:3px}nav{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:16px 0}
output{margin-right:auto;font-weight:600}main{overflow-wrap:anywhere}.results{table-layout:fixed}.results th:nth-child(1){width:12%}
.results th:nth-child(2){width:18%}.results th:nth-child(4){width:10%}.results td:last-child,.results th:last-child{text-align:right}
code{font:600 14px/1.5 ui-monospace,monospace}.Passed{color:#00665e}.Skipped{color:#855000}.Error,.Failed{color:#a2263d}
details{margin-top:5px;white-space:pre-wrap}summary{cursor:pointer;color:#00665e;font-weight:600}
@media(max-width:900px){form{grid-template-columns:repeat(2,minmax(0,1fr))}.results{min-width:670px}output{width:100%}}
</style></head>
<body><main><header><span>KEEPKEY &nbsp; / &nbsp; FIRMWARE</span><span>""" + escape(str(build_label)) + """</span></header>
<h1>Test evidence</h1>
<p>Each row represents one JUnit record. Repeated tests count each time they appear.
Isolated reviews and Safe rechecks are separate runs. Their results leave the merged counts unchanged.</p>
<div class="scroll" role="region" aria-label="Source totals" tabindex="0"><table class="totals" aria-label="Records by source">
<thead><tr><th>Product and source</th><th>Records</th><th>Passed</th><th>Skipped</th><th>Failed</th><th>Error</th></tr></thead>
<tbody>""" + ''.join(summary) + """</tbody></table></div>
<noscript>Enable JavaScript to search the records in this file. The totals above are available offline.</noscript>
<form id="filters" role="search" autocomplete="off">
<label>Search<input id="query" type="search" placeholder="Test, suite or reason"></label>
<label>Run<select id="run"><option>Merged</option></select></label>
<label>Product<select id="product"><option value="">All products</option></select></label>
<label>Status<select id="status"><option value="">All statuses</option>
<option>Passed</option><option>Skipped</option><option>Failed</option><option>Error</option></select></label>
<label>Suite<select id="suite"><option value="">All suites</option></select></label>
<button type="reset">Reset</button></form>
<nav aria-label="Results pages"><output id="count" aria-live="polite"></output>
<button id="prev">Previous</button><button id="next">Next</button></nav>
<div class="scroll" role="region" aria-label="Test records" tabindex="0"><table class="results" aria-label="Filtered JUnit records">
<thead><tr><th>Status</th><th>Product</th><th>Test and suite</th><th>Seconds</th></tr></thead>
<tbody id="cases"></tbody></table></div>
<script type="application/json" id="records">""" + payload + """</script>
<script>
'use strict';
const get = id => document.getElementById(id), records = JSON.parse(get('records').textContent);
const filters = ['run','product','status','suite'].map(get), size = 50;
for (const i of [0,1,3]) {
  for (const value of [...new Set(records.map(r => r[i]))].sort()) {
    if (i !== 0 || value !== 'Merged') filters[i].add(new Option(value,value));
  }
}
function add(parent,tag,text) {
  const element = document.createElement(tag);
  element.textContent = text; parent.appendChild(element); return element;
}
let start = 0, matches = [];
function draw() {
  const cases = get('cases'), total = matches.length, end = Math.min(start+size,total);
  cases.textContent = '';
  get('prev').disabled = !start; get('next').disabled = end >= total;
  get('count').textContent = !total ? 'No matching records' : total === 1 ? '1 record' :
    (start+1)+'–'+end+' of '+total.toLocaleString('en-US')+' records';
  for (const [run,product,result,suite,cls,name,note,time,group] of matches.slice(start,end)) {
    const row = cases.insertRow();
    add(row.insertCell(),'strong',result).className = result;
    add(add(row,'td',product),'small',run);
    const cell = row.insertCell();
    add(cell,'code',name || 'Unnamed test');
    add(cell,'small',[group,cls].filter(Boolean).join(' · ') || suite);
    if (note) {
      const details = add(cell,'details','');
      add(details,'summary','Reason').setAttribute('aria-label','Reason for '+name);
      add(details,'span',note);
    }
    add(row,'td',time || '—');
  }
}
function filter() {
  const needle = get('query').value.trim().toLowerCase(), values = filters.map(f => f.value);
  matches = records.filter(r => values.every((v,i) => !v || r[i] === v) &&
    (!needle || r.join(' ').toLowerCase().includes(needle)));
  start = 0; draw();
}
get('filters').oninput = filter;
get('filters').onsubmit = event => { event.preventDefault(); filter(); };
get('filters').onreset = () => setTimeout(filter,0);
get('prev').onclick = () => { start -= size; draw(); };
get('next').onclick = () => { start += size; draw(); };
filter();
</script></main></body></html>"""
    Path(path).write_text(page, encoding='utf-8')


def main():
    global SECTIONS
    p = argparse.ArgumentParser(description='KeepKey Firmware Test Report')
    p.add_argument('--output', default='test-report.pdf')
    p.add_argument('--fw-version', default=None)
    p.add_argument('--junit', default=None, help='JUnit XML for pass/fail results')
    p.add_argument('--isolated-junit', help='Separate full-product review checks')
    p.add_argument('--safe-junit', help='Separate Safe regression checks')
    p.add_argument('--screenshots', default=None, help='Directory with per-test OLED screenshots')
    p.add_argument('--screenshot-audit', metavar='SCREENSHOT_DIR',
                   help='exit 1 if any SECTIONS test that declared screens captured none')
    p.add_argument('--audit-junit', metavar='XML', default=None,
                   help='JUnit XML for --screenshot-audit, so skipped tests are not counted missing')
    p.add_argument('--screenshot-filter', action='store_true',
                   help='Print pytest -k expression for tests needing screenshots, then exit')
    p.add_argument('--screenshot-test-list', action='store_true',
                   help='Print exact module::method screenshot selectors, then exit')
    p.add_argument('--validate-junit', action='store_true',
                   help='Validate JUnit results against SECTIONS, exit non-zero on failures')
    # --build-variant is the spelling firmware CI (python-keepkey-tests.sh)
    # passes; keep it as an alias so either repo can move first.
    p.add_argument('--variant', '--build-variant', dest='variant',
                   choices=('full', 'bitcoin-only'),
                   default=os.environ.get('KK_FIRMWARE_VARIANT', 'full'),
                   help='Product variant whose required report coverage is validated')
    p.add_argument('--section', action='append', default=[],
                   help='Render only the named section id (repeatable)')
    p.add_argument('--firmware-sha', default=None,
                   help='Exact firmware commit represented by this report')
    p.add_argument('--python-sha', default=None,
                   help='Exact python-keepkey commit represented by this report')
    p.add_argument('--run-url', default=None,
                   help='Exact CI run that produced the evidence')
    p.add_argument('--generator-sha256', default=None,
                   help='Combined wrapper/renderer digest')
    p.add_argument('--arm-manifest-sha256', default=None,
                   help='Digest binding the complete ARM manifest set')
    args = p.parse_args()

    if args.section:
        wanted = set(args.section)
        SECTIONS = [section for section in SECTIONS if section[0] in wanted]
        missing = wanted.difference(section[0] for section in SECTIONS)
        if missing:
            p.error('unknown section(s): %s' % ', '.join(sorted(missing)))

    fw = args.fw_version
    if not fw:
        print('Detecting firmware from emulator...', file=sys.stderr)
        fw = detect_fw()
        if fw: print(f'Detected: {fw}', file=sys.stderr)
        else: print('No emulator, defaulting to 7.10.0', file=sys.stderr); fw = '7.10.0'

    if args.screenshot_audit:
        ok, missing = screenshot_audit(fw, args.screenshot_audit, args.audit_junit)
        if ok:
            print('screenshot audit: every declared screen was captured')
            sys.exit(0)
        print('screenshot audit FAILED -- fewer captures than declared screens:')
        for mod, meth, expected, captured in missing:
            print('  %s::%s (declared %d, captured %d)' %
                  (mod, meth, expected, captured))
        sys.exit(1)
    if args.screenshot_filter:
        print(screenshot_filter(fw))
        sys.exit(0)
    if args.screenshot_test_list:
        print(screenshot_test_list(fw))
        sys.exit(0)

    if args.validate_junit:
        if not args.junit:
            print('ERROR: --validate-junit requires --junit=<path>', file=sys.stderr)
            sys.exit(2)
        results = parse_report_junit(args.junit)
        ok, failures = validate_junit(fw, results, args.variant)
        if ok:
            print(f'SECTIONS validation passed: all tests for fw {fw} are pass or skip')
            sys.exit(0)
        else:
            print(f'SECTIONS validation FAILED: {len(failures)} test(s) not green for fw {fw}:')
            for tid, mod, meth, status in failures:
                print(f'  {tid} {mod}::{meth} -> {status}')
            sys.exit(1)

    provenance = [
        ('firmware', args.firmware_sha),
        ('python', args.python_sha),
        ('run', args.run_url),
        ('generator', args.generator_sha256),
        ('arm-manifests', args.arm_manifest_sha256),
    ]
    supplied = ['%s=%s' % item for item in provenance if item[1]]
    if supplied:
        os.environ['KK_BUILD_LABEL'] = ' | '.join(supplied)

    results = parse_report_junit(args.junit) if args.junit else {}
    # A staged control has no row of its own in a tree whose firmware reports
    # its capability missing; show it withheld rather than pending. Rendering
    # only: validate_junit applies the same exemption itself.
    for (mod, meth), cap in _TEST_CAPABILITY.items():
        if cap in JUNIT_MISSING_CAPABILITIES:
            results.setdefault('%s::%s' % (mod, meth), 'skip')
    render(args.output, fw, results, args.screenshots, variant=args.variant,
           junit_path=args.junit, isolated_junit=args.isolated_junit, safe_junit=args.safe_junit)
    if args.junit:
        write_explorer(Path(args.output).with_name('test-evidence.html'), args.junit,
                       args.isolated_junit, args.safe_junit, os.environ.get('KK_BUILD_LABEL', ''), args.variant)

if __name__ == '__main__':
    main()
