# This file is part of the TREZOR project.
#
# Copyright (C) 2012-2016 Marek Palatinus <slush@satoshilabs.com>
# Copyright (C) 2012-2016 Pavol Rusnak <stick@satoshilabs.com>
# Copyright (C) 2016      Jochen Hoenicke <hoenicke@gmail.com>
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this library.  If not, see <http://www.gnu.org/licenses/>.
#
# The script has been modified for KeepKey Device.

from __future__ import print_function, absolute_import

import os
import sys
import time
import binascii
import hashlib
import unicodedata
import json
import getpass
import copy
from contextlib import ExitStack

from mnemonic import Mnemonic

from . import tools
from . import mapping
from . import messages_pb2 as proto
from . import messages_ethereum_pb2 as eth_proto
from . import messages_eos_pb2 as eos_proto
from . import messages_nano_pb2 as nano_proto
from . import messages_cosmos_pb2 as cosmos_proto
from . import messages_osmosis_pb2 as osmosis_proto
from . import messages_ripple_pb2 as ripple_proto
from . import messages_tendermint_pb2 as tendermint_proto
from . import messages_thorchain_pb2 as thorchain_proto
from . import messages_mayachain_pb2 as mayachain_proto
from . import messages_solana_pb2 as solana_proto
from . import messages_tron_pb2 as tron_proto
from . import messages_ton_pb2 as ton_proto
from . import messages_zcash_pb2 as zcash_proto
from . import messages_hive_pb2 as hive_proto
from . import messages_monero_pb2 as monero_proto
from .transport_udp import UDPTransport
from . import types_pb2 as types
from . import eos
from . import nano
from .debuglink import DebugLink


import struct as _struct
import zlib as _zlib

SCREENSHOT = os.environ.get('KEEPKEY_SCREENSHOT', '') == '1'


def _write_png(path, width, height, pixels):
    """Write a minimal grayscale PNG. No Pillow needed."""
    def _chunk(tag, data):
        raw = tag + data
        return _struct.pack('>I', len(data)) + raw + _struct.pack('>I', _zlib.crc32(raw) & 0xffffffff)
    ihdr = _struct.pack('>IIBBBBB', width, height, 8, 0, 0, 0, 0)
    raw_data = b''.join(b'\x00' + row for row in pixels)
    return b'\x89PNG\r\n\x1a\n' + _chunk(b'IHDR', ihdr) + _chunk(b'IDAT', _zlib.compress(raw_data)) + _chunk(b'IEND', b'')

DEFAULT_CURVE = 'secp256k1'

# Match hdwallet's ceiling for repeated definition lookups and calldata passes.
ERC7730_MAX_ROUND_TRIPS = 1 << 20

# monkeypatching: text formatting of protobuf messages
tools.monkeypatch_google_protobuf_text_format()

def get_buttonrequest_value(code):
    # Converts integer code to its string representation of ButtonRequestType
    return [ k for k, v in types.ButtonRequestType.items() if v == code][0]

# Replies whose body holds a secret that must not reach a log: private view
# keys, the payment-proof keys, the key that opens exported key images, a
# decrypted value and the words firmware before 7.14.0 returned.
SECRET_REPLIES = (monero_proto.MoneroWatchKey, monero_proto.MoneroTxFinalAck,
                  monero_proto.MoneroKeyImageSyncFinalAck,
                  zcash_proto.ZcashOrchardFVK, proto.CipheredKeyValue,
                  proto.Bip85Mnemonic)

def pprint(msg):
    msg_class = msg.__class__.__name__
    msg_size = msg.ByteSize()
    """
    msg_ser = msg.SerializeToString()
    msg_id = mapping.get_type(msg)
    msg_json = json.dumps(protobuf_json.pb2json(msg))
    """
    if isinstance(msg, proto.FirmwareUpload):
        return "<%s> (%d bytes):\n" % (msg_class, msg_size)
    elif isinstance(msg, SECRET_REPLIES):
        return "<%s> (%d bytes):\n<redacted>" % (msg_class, msg_size)
    else:
        return "<%s> (%d bytes):\n%s" % (msg_class, msg_size, msg)

def log(msg):
    sys.stderr.write(msg + '\n')
    sys.stderr.flush()

def log_cr(msg):
    sys.stdout.write('\r' + msg)
    sys.stdout.flush()

def format_mnemonic(word_pos, character_pos):
    return "WORD %d: %s" % (word_pos, character_pos * '*')

def getch():
    try:
        import termios
    except ImportError:
        # Non-POSIX. Return msvcrt's (Windows') getch.
        import msvcrt
        return msvcrt.getch()

    # POSIX system. Create and return a getch that manipulates the tty.
    import sys, tty
    def _getch():
        fd = sys.stdin.fileno()
        old_settings = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            ch = sys.stdin.read(1)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        return ch

    return _getch()

class CallException(Exception):
    def __init__(self, code, message):
        super(CallException, self).__init__()
        self.args = [code, message]

class PinException(CallException):
    pass

class field(object):
    # Decorator extracts single value from
    # protobuf object. If the field is not
    # present, raises an exception.
    def __init__(self, field):
        self.field = field

    def __call__(self, f):
        def wrapped_f(*args, **kwargs):
            ret = f(*args, **kwargs)
            ret.HasField(self.field)
            return getattr(ret, self.field)
        return wrapped_f

class expect(object):
    # Decorator checks if the method
    # returned one of expected protobuf messages
    # or raises an exception
    def __init__(self, *expected):
        self.expected = expected

    def __call__(self, f):
        def wrapped_f(*args, **kwargs):
            ret = f(*args, **kwargs)
            if not isinstance(ret, self.expected):
                raise Exception("Got %s, expected %s" % (ret.__class__, self.expected))
            return ret
        return wrapped_f

def session(f):
    # Decorator wraps a BaseClient method
    # with session activation / deactivation
    def wrapped_f(*args, **kwargs):
        client = args[0]
        try:
            client.transport.session_begin()
            return f(*args, **kwargs)
        finally:
            client.transport.session_end()
    return wrapped_f

def normalize_nfc(txt):
    if sys.version_info[0] < 3:
        if isinstance(txt, unicode):
            return unicodedata.normalize('NFC', txt)
        if isinstance(txt, str):
            return unicodedata.normalize('NFC', txt.decode('utf-8'))
    else:
        if isinstance(txt, bytes):
            return unicodedata.normalize('NFC', txt.decode('utf-8'))
        if isinstance(txt, str):
            return unicodedata.normalize('NFC', txt)

    raise Exception('unicode/str or bytes/str expected')

class BaseClient(object):
    # Implements very basic layer of sending raw protobuf
    # messages to device and getting its response back.
    def __init__(self, transport, **kwargs):
        self.transport = transport
        self.verbose = False
        super(BaseClient, self).__init__()  # *args, **kwargs)

    def cancel(self):
        self.transport.write(proto.Cancel())

    @session
    def call_raw(self, msg):
        self.transport.write(msg)
        return self.transport.read_blocking()

    @session
    def call_bridge(self, msg):
        self.transport.bridgeWrite(msg)
        return

    @session
    def call_bridge_read(self):
        return self.transport.bridge_read_blocking()

    @session
    def call(self, msg):
        resp = self.call_raw(msg)
        handler_name = "callback_%s" % resp.__class__.__name__
        handler = getattr(self, handler_name, None)

        if handler != None:
            msg = handler(resp)
            if msg == None:
                raise Exception("Callback %s must return protobuf message, not None" % handler)
            resp = self.call(msg)

        return resp

    def callback_Failure(self, msg):
        if msg.code in (types.Failure_PinInvalid,
            types.Failure_PinCancelled, types.Failure_PinExpected):
            raise PinException(msg.code, msg.message)

        raise CallException(msg.code, msg.message)

    def close(self):
        self.transport.close()

class DebugWireMixin(object):
    def call_raw(self, msg):
        log("SENDING " + pprint(msg))
        resp = super(DebugWireMixin, self).call_raw(msg)
        log("RECEIVED " + pprint(resp))
        return resp

class TextUIMixin(object):
    # This class demonstrates easy test-based UI
    # integration between the device and wallet.
    # You can implement similar functionality
    # by implementing your own GuiMixin with
    # graphical widgets for every type of these callbacks.

    def __init__(self, *args, **kwargs):
        super(TextUIMixin, self).__init__(*args, **kwargs)
        self.character_request_first_pass = True

    def callback_ButtonRequest(self, msg):
        # log("Sending ButtonAck for %s " % get_buttonrequest_value(msg.code))
        return proto.ButtonAck()

    def callback_RecoveryMatrix(self, msg):
        if self.recovery_matrix_first_pass:
            self.recovery_matrix_first_pass = False
            log("Use the numeric keypad to describe positions.  For the word list use only left and right keys. The layout is:")
            log("    7 8 9     7 | 9")
            log("    4 5 6     4 | 6")
            log("    1 2 3     1 | 3")
        while True:
            character = getch()
            if character in ('\x03', '\x04'):
                return proto.Cancel()

            if character in ('\x08', '\x7f'):
                return proto.WordAck(word='\x08')

            # ignore middle column if only 6 keys requested.
            if (msg.type == types.WordRequestType_Matrix6 and
                character in ('2', '5', '8')):
                continue

            if (ord(character) >= ord('1') and ord(character) <= ord('9')):
                return proto.WordAck(word=character)

    def callback_PinMatrixRequest(self, msg):
        if msg.type == 1:
            desc = 'current PIN'
        elif msg.type == 2:
            desc = 'new PIN'
        elif msg.type == 3:
            desc = 'new PIN again'
        else:
            desc = 'PIN'

        log("Use the numeric keypad to describe number positions. The layout is:")
        log("    7 8 9")
        log("    4 5 6")
        log("    1 2 3")
        log("Please enter %s: " % desc)
        pin = getpass.getpass('')
        return proto.PinMatrixAck(pin=pin)

    def callback_PassphraseRequest(self, msg):
        log("Passphrase required: ")
        passphrase = getpass.getpass('')
        log("Confirm your Passphrase: ")
        if passphrase == getpass.getpass(''):
            passphrase = normalize_nfc(passphrase)
            return proto.PassphraseAck(passphrase=passphrase)
        else:
            log("Passphrase did not match! ")
            exit()

    def callback_CharacterRequest(self, msg):
        if self.character_request_first_pass:
            self.character_request_first_pass = False
            log("Use recovery cipher on device to input mnemonic. Words are autocompleted at 3 or 4 characters.")
            log("(use spacebar to progress to next word after match, use backspace to correct bad character or word entries)")

        # format mnemonic for console
        formatted_console = format_mnemonic(msg.word_pos + 1, msg.character_pos)

        # clear the runway before we display formatted mnemonic
        log_cr(' ' * 14)
        log_cr(formatted_console)

        while True:
            character = getch().lower()

            # capture escape
            if character in ('\x03', '\x04'):
                return proto.Cancel()

            character_ascii = ord(character)

            if character_ascii >= 97 and character_ascii <= 122 \
            and msg.character_pos != 4:
                # capture characters a-z
                return proto.CharacterAck(character=character)

            elif character_ascii == 32 and msg.word_pos < 23 \
            and msg.character_pos >= 3:
                # capture spaces
                return proto.CharacterAck(character=' ')

            elif character_ascii == 8 or character_ascii == 127 \
            and (msg.word_pos > 0 or msg.character_pos > 0):
                # capture backspaces
                return proto.CharacterAck(delete=True)

            elif character_ascii == 13 and msg.word_pos in (11, 17, 23):
                # capture returns
                log("")
                return proto.CharacterAck(done=True)

class DebugLinkMixin(object):
    # This class implements automatic responses
    # and other functionality for unit tests
    # for various callbacks, created in order
    # to automatically pass unit tests.
    #
    # This mixing should be used only for purposes
    # of unit testing, because it will fail to work
    # without special DebugLink interface provided
    # by the device.

    def __init__(self, *args, **kwargs):
        super(DebugLinkMixin, self).__init__(*args, **kwargs)
        self.debug = None
        self.in_with_statement = 0
        self.button_wait = 0
        self.screenshot_id = 0

        # Always press Yes and provide correct pin
        self.setup_debuglink(True, True)
        self.auto_button = True
        # self.auto_button = False

        # Do not expect any specific response from device
        self.expected_responses = None

        # Use blank passphrase
        self.set_passphrase('')

    def close(self):
        super(DebugLinkMixin, self).close()
        if self.debug:
            self.debug.close()

    def set_debuglink(self, debug_transport):
        self.debug = DebugLink(debug_transport)

    def set_buttonwait(self, secs):
        self.button_wait = secs

    def __enter__(self):
        # For usage in with/expected_responses
        self.in_with_statement += 1
        return self

    def __exit__(self, _type, value, traceback):
        self.in_with_statement -= 1

        if _type != None:
            # Another exception raised
            return False

        # return isinstance(value, TypeError)
        # Evaluate missed responses in 'with' statement
        if self.expected_responses != None and len(self.expected_responses):
            raise Exception("Some of expected responses didn't come from device: %s" % \
                    [ pprint(x) for x in self.expected_responses ])

        # Cleanup
        self.expected_responses = None
        return False

    def set_expected_responses(self, expected):
        if not self.in_with_statement:
            raise Exception("Must be called inside 'with' statement")
        self.expected_responses = expected

    def setup_debuglink(self, button, pin_correct):
        self.button = button  # True -> YES button, False -> NO button
        self.pin_correct = pin_correct

    def set_passphrase(self, passphrase):
        self.passphrase = normalize_nfc(passphrase)

    def set_mnemonic(self, mnemonic):
        self.mnemonic = normalize_nfc(mnemonic).split(' ')

    def call_raw(self, msg):

        # Screenshot capture is disabled in call_raw: a wire Failure is often
        # emitted after the UI has already returned to the lock/home screen.
        # Treating that framebuffer as operation evidence created convincing
        # but unrelated blank/lock frames. Tests that claim a visible rejection
        # capture it explicitly at the point the firmware renders it.

        resp = super(DebugLinkMixin, self).call_raw(msg)
        self._check_request(resp)
        return resp

    def _check_request(self, msg):
        if self.expected_responses != None:
            try:
                expected = self.expected_responses.pop(0)
            except IndexError:
                raise CallException(types.Failure_Other,
                        "Got %s, but no message has been expected" % pprint(msg))

            if msg.__class__ != expected.__class__:
                raise CallException(types.Failure_Other,
                            "Expected %s, got %s" % (pprint(expected), pprint(msg)))

            fields = expected.ListFields()  # only filled (including extensions)
            for field, value in fields:
                if not msg.HasField(field.name) or getattr(msg, field.name) != value:
                    raise CallException(types.Failure_Other,
                            "Expected %s, got %s" % (pprint(expected), pprint(msg)))

    def reset_screenshots(self):
        """Drop screenshots captured so far this test and restart numbering.

        Called at the end of the setup_mnemonic_* helpers so the wipe/load
        "setUp noise" frames never get picked as a test's representative OLED
        image. Lifecycle tests (wipe/reset/recovery) do not use those helpers,
        so their setup screens — which ARE the content under test — are kept.
        """
        if not SCREENSHOT:
            return
        screenshot_dir = getattr(self, 'screenshot_dir', None)
        if screenshot_dir and os.path.isdir(screenshot_dir):
            import glob
            for f in glob.glob(os.path.join(screenshot_dir, 'btn*.png')):
                try:
                    os.remove(f)
                except OSError:
                    pass
        self.screenshot_id = 0

    def _capture_oled(self, layout=None):
        """Capture current OLED layout to screenshot directory."""
        if not SCREENSHOT:
            return
        if not self.debug:
            raise RuntimeError("screenshot capture requested without debug link")
        try:
            if layout is None:
                layout = self.debug.read_layout()
            if not layout:
                # Firmware answers DebugLinkGetState with an empty state while
                # a private ceremony (dice entropy, BIP-85 child mnemonic) is
                # on screen, so no capture can carry the secret. That is the
                # designed boundary, not a capture fault. Any NON-empty layout
                # that is too short still raises below.
                import sys
                print("[SCREENSHOT] SKIPPED: empty layout (private display)",
                      file=sys.stderr)
                return
            if len(layout) < 1024:
                raise RuntimeError(
                    "layout too small (%d bytes)" % len(layout))
            layout_bytes = len(layout)
            height = 64 if layout_bytes >= 2048 else 32
            rows = []
            for y in range(height):
                row = bytearray(256)
                for x in range(256):
                    byte_idx = x + (y // 8) * 256
                    if byte_idx < layout_bytes:
                        b = layout[byte_idx] if isinstance(layout[byte_idx], int) else ord(layout[byte_idx])
                        if (b >> (y % 8)) & 1:
                            row[x] = 255
                rows.append(bytes(row))
            while len(rows) < 64:
                rows.append(bytes(256))
            screenshot_dir = getattr(self, 'screenshot_dir', os.environ.get('SCREENSHOT_DIR', '.'))
            os.makedirs(screenshot_dir, exist_ok=True)
            png_path = os.path.join(screenshot_dir, 'btn%05d.png' % self.screenshot_id)
            with open(png_path, 'wb') as f:
                f.write(_write_png(png_path, 256, 64, rows))
            self.screenshot_id += 1
            import sys
            print("[SCREENSHOT] OK: %s (%d bytes layout)" % (png_path, layout_bytes), file=sys.stderr)
        except Exception as e:
            import sys, traceback
            print("[SCREENSHOT] ERROR: %s" % e, file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            raise

    def _capture_oled_after_animation(self, seconds, required_region=None):
        """Capture the completed PIN/cipher frame, not its initial blank state."""
        if not SCREENSHOT:
            return
        # The emulator's PIN/recovery loop blocks while waiting for host
        # input. Wall-clock sleep alone therefore does not repaint: each
        # DebugLink request wakes the loop for one 20 ms animation tick.
        # Drive every required tick and retain the layout from the final poll.
        layout = None
        for _tick in range(int(seconds / 0.020) + 2):
            time.sleep(0.025)
            layout = self.debug.read_layout()
        if required_region:
            x0, x1, y0, y1 = required_region
            lit = 0
            for y in range(y0, y1):
                for x in range(x0, x1):
                    byte_index = x + (y // 8) * 256
                    value = layout[byte_index]
                    if not isinstance(value, int):
                        value = ord(value)
                    lit += (value >> (y % 8)) & 1
            area = (x1 - x0) * (y1 - y0)
            if lit < 32 or area - lit < 32:
                raise RuntimeError(
                    "animated OLED evidence lacks grid contrast "
                    "(%d lit of %d pixels)" % (lit, area))
        self._capture_oled(layout)

    def _read_oled_after_settle(self, allow_private=False):
        """Wait for three identical, nonblank reads of a confirmation screen.

        confirm_screen() can answer the first DebugLinkGetState before
        swap_layout(). It draws the whole request before polling again.
        Compare within this request because successive prompts can be identical.
        PIN/cipher animations and the home logo have different timing.
        """
        if not self.debug:
            raise RuntimeError("OLED confirmation requires a debug link")
        timeout = 2.0
        deadline = time.monotonic() + timeout
        candidate = None
        stable_reads = 0
        with ExitStack() as stack:
            # A single lost UDP packet must not block past the settle timeout.
            transport = getattr(self.debug, 'transport', None)
            if isinstance(transport, UDPTransport):
                stack.enter_context(transport.limit_io_until(deadline))
            while time.monotonic() < deadline:
                layout = bytes(self.debug.read_layout())
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                stable_reads = stable_reads + 1 if layout == candidate else 1
                candidate = layout
                # Private ceremonies omit the layout entirely. Only screenshot
                # callers may pass that through to _capture_oled() for skipping.
                if stable_reads >= 3 and (any(layout) or
                                          (allow_private and not layout)):
                    return layout
                time.sleep(min(0.001, remaining))
        raise RuntimeError(
            'OLED confirmation did not settle within %gs '
            '(expected three identical nonblank frames)' % timeout)

    def capture_oled(self, layout=None):
        """Save a settled confirmation, reusing the caller's frame if supplied."""
        if not SCREENSHOT:
            return
        if layout is None:
            layout = self._read_oled_after_settle(allow_private=True)
        self._capture_oled(layout)

    def callback_ButtonRequest(self, msg, layout=None):
        if self.verbose:
            log("ButtonRequest code: " + get_buttonrequest_value(msg.code))

        # Capture the completed OLED frame BEFORE pressing the button.
        self.capture_oled(layout)

        if self.auto_button:
            if self.verbose:
                log("Pressing button " + str(self.button))
            if self.button_wait:
                if self.verbose:
                    log("Waiting %d seconds " % self.button_wait)
                time.sleep(self.button_wait)
            self.debug.press_button(self.button)

        return proto.ButtonAck()

    def callback_PinMatrixRequest(self, msg):
        # Firmware animates the randomized grid for PIN_MAX_ANIMATION_MS
        # (1000 ms). Sampling immediately captures only the prompt/blank mask.
        self._capture_oled_after_animation(1.05, (192, 256, 0, 64))
        if self.pin_correct:
            pin = self.debug.read_pin_encoded()
        else:
            pin = '444222'
        return proto.PinMatrixAck(pin=pin)

    def callback_PassphraseRequest(self, msg):
        if self.verbose:
            log("Provided passphrase: '%s'" % self.passphrase)
        return proto.PassphraseAck(passphrase=self.passphrase)


class ProtocolMixin(object):
    PRIME_DERIVATION_FLAG = 0x80000000
    VENDORS = ('keepkey.com',)

    def __init__(self, *args, **kwargs):
        super(ProtocolMixin, self).__init__(*args, **kwargs)
        self.init_device()
        self.tx_api = None

    def set_tx_api(self, tx_api):
        self.tx_api = tx_api

    def get_tx_api(self):
        return self.tx_api

    def init_device(self):
        self.features = expect(proto.Features)(self.call)(proto.Initialize())
        if str(self.features.vendor) not in self.VENDORS:
            raise Exception("Unsupported device")

    def _get_local_entropy(self):
        return os.urandom(32)

    def _convert_prime(self, n):
        # Convert minus signs to uint32 with flag
        return [ int(abs(x) | self.PRIME_DERIVATION_FLAG) if x < 0 else x for x in n ]

    @staticmethod
    def expand_path(n):
        # Convert string of bip32 path to list of uint32 integers with prime flags
        # 0/-1/1' -> [0, 0x80000001, 0x80000001]
        if not n:
            return []

        n = n.split('/')

        # m/a/b/c => a/b/c
        if n[0] == 'm':
            n = n[1:]

        # coin_name/a/b/c => 44'/SLIP44_constant'/a/b/c
        # https://github.com/satoshilabs/slips/blob/master/slip-0044.md
        coins = {
            "Bitcoin": 0,
            "Testnet": 1,
            "Litecoin": 2,
            "Dogecoin": 3,
            "Dash": 5,
            "Namecoin": 7,
            "Digibyte": 20,
            "Bitsend": 91,
            "Groestlcoin": 17,
            "Zcash": 133,
            "BitcoinCash": 145,
            "Bitcore": 160,
            "Megacoin": 217,
            "Bitcloud": 218,
            "Axe": 4242,
        }

        if n[0] in coins:
            n = ["44'", "%d'" % coins[n[0]] ] + n[1:]

        path = []
        for x in n:
            prime = False
            if x.endswith("'"):
                x = x.replace('\'', '')
                prime = True
            if x.startswith('-'):
                prime = True

            x = abs(int(x))

            if prime:
                x |= ProtocolMixin.PRIME_DERIVATION_FLAG

            path.append(x)

        return path

    @expect(proto.PublicKey)
    def get_public_node(self, n, ecdsa_curve_name=DEFAULT_CURVE, show_display=False, coin_name=None, script_type=types.SPENDADDRESS):
        n = self._convert_prime(n)
        if not ecdsa_curve_name:
            ecdsa_curve_name=DEFAULT_CURVE
        return self.call(proto.GetPublicKey(address_n=n, ecdsa_curve_name=ecdsa_curve_name, show_display=show_display, coin_name=coin_name, script_type=script_type))

    @field('address')
    @expect(proto.Address)
    def get_address(self, coin_name, n, show_display=False, multisig=None, script_type=types.SPENDADDRESS, digidollar=False):
        n = self._convert_prime(n)
        if multisig:
            msg = proto.GetAddress(address_n=n, coin_name=coin_name, show_display=show_display, multisig=multisig, script_type=script_type)
        else:
            msg = proto.GetAddress(address_n=n, coin_name=coin_name, show_display=show_display, script_type=script_type)
        if digidollar:
            # Older firmware skips the unknown field and would answer with
            # the ordinary address of the same path.
            if proto.Features.CAPABILITY_DIGIDOLLAR_ADDRESS not in self.features.capabilities:
                raise RuntimeError("Firmware does not support DigiDollar addresses")
            msg.digidollar = True
        return self.call(msg)

    @field('address')
    @expect(eth_proto.EthereumAddress)
    def ethereum_get_address(self, n, show_display=False, multisig=None):
        n = self._convert_prime(n)
        return self.call(eth_proto.EthereumGetAddress(address_n=n, show_display=show_display))

    @expect(eth_proto.EthereumTypedDataSignature)
    def ethereum_sign_typed_data_hash(self, n, ds_hash, m_hash=None):
        n = self._convert_prime(n)
        msg = eth_proto.EthereumSignTypedHash(
            address_n=n,
            domain_separator_hash=ds_hash
            )
        if m_hash:
            msg.message_hash = m_hash

        response = self.call(msg)
        return response
    
    @expect(eth_proto.EthereumTypedDataSignature)
    def e712_types_values(self, n, types_prop, ptype_prop, value_prop, typevals):
        msg = eth_proto.Ethereum712TypesValues(
            address_n = self._convert_prime(n),
            eip712types = types_prop,
            eip712primetype = ptype_prop,     
            eip712data = value_prop,
            eip712typevals = typevals       
            )

        response = self.call(msg)
        return response

    def ethereum_sign_typed_data(self, n, typed_data):
        """Clear-sign structured EIP-712 data on the device.

        The firmware hashes the domain and message itself and displays every
        typed value before signing. This is the safe path for EIP-3009 x402
        payments; ``ethereum_sign_typed_data_hash`` remains the explicit
        AdvancedMode-only fallback for callers that only have precomputed
        hashes.
        """
        required = ('types', 'primaryType', 'domain')
        missing = [name for name in required if name not in typed_data]
        if missing:
            raise ValueError('Missing EIP-712 property: %s' % ', '.join(missing))

        # The legacy structured firmware endpoint expects the standard EIP-712
        # root property names to remain present in each streamed JSON fragment.
        types_prop = json.dumps(
            {'types': typed_data['types']}, separators=(',', ':'))
        ptype_prop = json.dumps(
            {'primaryType': typed_data['primaryType']}, separators=(',', ':'))

        # Firmware receives domain and message separately, and retains the
        # independently-computed domain separator only until message signing.
        self.e712_types_values(
            n, types_prop, ptype_prop,
            json.dumps({'domain': typed_data['domain']}, separators=(',', ':')),
            1)
        return self.e712_types_values(
            n, types_prop, ptype_prop,
            json.dumps(
                {'message': typed_data.get('message', {})},
                separators=(',', ':')), 2)

    @expect(eth_proto.EthereumMessageSignature)
    def ethereum_sign_message(self, n, message):
        n = self._convert_prime(n)
        msg = eth_proto.EthereumSignMessage(
            address_n=n,
            message=message
            )
        response = self.call(msg)
        return response

    def ethereum_verify_message(self, addr, signature, message):
        msg = eth_proto.EthereumVerifyMessage(
            address=addr,
            signature=signature,
            message=message
            )
        response = self.call(msg)
        return response

    @expect(eth_proto.EthereumMetadataAck)
    def ethereum_send_tx_metadata(self, signed_payload, metadata_version, key_id):
        msg = eth_proto.EthereumTxMetadata(
            signed_payload=signed_payload,
            metadata_version=metadata_version,
            key_id=key_id,
        )
        return self.call(msg)

    @expect(proto.Success)
    def load_clearsign_signer(self, key_id, pubkey, alias, icon=None,
                              icon_width=None, icon_height=None, persist=None):
        """Load a clearsign signer (compressed pubkey + alias) into a key slot.
        Triggers a mandatory on-device confirmation. Metadata verified by a
        loaded signer shows a warning screen naming the alias before every
        clearsign page.

        icon (optional, <= 384 bytes) is an identity logo shown on the trust
        screen. It is RUN-LENGTH ENCODED with byte-valued pixels, NOT a packed
        bitmap: draw_bitmap_mono_rle() in keepkey-firmware lib/board/draw.c is
        the decoder of record, and it is what every bundled image already uses.

        Grammar -- read n = int8(data[i++]):
          n in [1, 127]    RUN     : one value byte follows; emit it n times.
          n in [-127, -1]  LITERAL : (-n) value bytes follow; emit each once.
          n == 0                   : invalid.
          n == -128 (0x80)         : INVALID -- the device's run counter is
                                     int8_t and cannot represent 128. Split a
                                     128-byte literal into two packets.
        The stream must decode EXACTLY: no run may straddle the end of the
        image, exactly icon_width*icon_height pixels are emitted (row-major),
        and the whole input must be consumed -- trailing packets are rejected.
        The device validates this before showing or storing the icon. See
        LoadClearsignSigner.icon in messages-ethereum.proto for the grammar and
        a golden vector.

        icon_width and icon_height are required with icon.
          icon_width  : 1..40  -- the confirm screen's icon column
                        (LEFT_MARGIN_WITH_ICON). Text begins at x=40 and the
                        icon is drawn after it, so a wider icon would paint over
                        the alias, fingerprint and the "NOT verified by KeepKey"
                        warning. Capped, not clipped.
          icon_height : 1..64  -- the icon column is 64px tall.
        Omit all three for a text-only identity.

        Signers are session-only and are cleared on reboot. ``persist`` remains
        in the wire format for compatibility, but firmware 7.15 rejects true
        until authenticated persistent storage is available."""
        if persist:
            raise ValueError(
                "Persistent clearsign signers are disabled until authenticated "
                "storage is available"
            )
        msg = eth_proto.LoadClearsignSigner(
            key_id=key_id,
            pubkey=pubkey,
            alias=alias,
        )
        if icon is not None:
            msg.icon = icon
        if icon_width is not None:
            msg.icon_width = icon_width
        if icon_height is not None:
            msg.icon_height = icon_height
        if persist is not None:
            msg.persist = persist
        return self.call(msg)

    @session
    def ethereum_sign_tx(self, n, nonce, gas_limit,  value, gas_price=None, max_fee_per_gas=None, max_priority_fee_per_gas=None, to=None, to_n=None, address_type=None, data=None, chain_id=None, erc7730_definition=None, erc7730_catalog=None):
        from keepkeylib.tools import int_to_big_endian
        from keepkeylib import erc7730

        if gas_price is None and max_fee_per_gas is None:
            raise Exception("Either gas_price or max_fee_per_gas must be provided")

        n = self._convert_prime(n)
        if address_type == types.TRANSFER:   #Ethereum transfer transaction
            msg = eth_proto.EthereumSignTx(
                address_n=n,
                nonce=int_to_big_endian(nonce),
                gas_price=int_to_big_endian(gas_price) if gas_price else None,
                gas_limit=int_to_big_endian(gas_limit),
                max_fee_per_gas=int_to_big_endian(max_fee_per_gas) if max_fee_per_gas else None ,
                max_priority_fee_per_gas=int_to_big_endian(max_priority_fee_per_gas) if max_priority_fee_per_gas else None,
                value=int_to_big_endian(value),
                to_address_n=to_n,
                address_type=address_type,
                type=2 if max_fee_per_gas else None
                )
        else:
            msg = eth_proto.EthereumSignTx(
                address_n=n,
                nonce=int_to_big_endian(nonce),
                gas_price=int_to_big_endian(gas_price) if gas_price else None,
                gas_limit=int_to_big_endian(gas_limit),
                max_fee_per_gas=int_to_big_endian(max_fee_per_gas) if max_fee_per_gas else None,
                max_priority_fee_per_gas=int_to_big_endian(max_priority_fee_per_gas) if max_priority_fee_per_gas else None,
                value=int_to_big_endian(value),
                type=2 if max_fee_per_gas else None
                )

        if to:
            msg.to = to

        clear_sign = erc7730_definition is not None
        if clear_sign:
            if not isinstance(erc7730_definition, erc7730.Definition):
                raise TypeError("erc7730_definition must be a Definition")
            if data is None or len(data) < 4:
                raise ValueError("ERC-7730 calldata requires a four-byte selector")
            # Snapshot the call before the first transport callback. Review and
            # signing request the same arguments, sometimes in different chunks.
            data = bytes(data)
            msg.data_length = len(data)
            msg.data_initial_chunk = data[:4]
            arguments = data[4:]
            cursor = 0
        elif data:
            msg.data_length = len(data)
            data, chunk = data[1024:], data[:1024]
            msg.data_initial_chunk = chunk

        # `is not None`, not truthiness: chain_id=0 is a value a caller may
        # legitimately want to put on the wire to see it refused, and dropping
        # it here turns that into an omitted field -- a different case, which
        # firmware before 7.14.2 handled differently.
        if chain_id is not None:
            msg.chain_id = chain_id

        if clear_sign:
            if erc7730_catalog is None:
                erc7730_catalog = erc7730.Catalog((erc7730_definition,))
            else:
                erc7730_catalog.add(erc7730_definition)
            erc7730.preload(self, erc7730_definition)

        response = self.call(msg)
        if clear_sign:
            # A lost preload must never silently fall back to blind signing.
            if not isinstance(response,
                              eth_proto.EthereumClearSignDefinitionRequest):
                raise RuntimeError("device did not use the ERC-7730 definition")
            rounds_left = ERC7730_MAX_ROUND_TRIPS

        while not (isinstance(response, eth_proto.EthereumTxRequest) and
                   response.HasField('signature_v')):
            if clear_sign:
                if not rounds_left:
                    raise RuntimeError("ERC-7730 signing did not terminate")
                rounds_left -= 1
            if isinstance(response,
                          eth_proto.EthereumClearSignDefinitionRequest):
                if erc7730_catalog is None:
                    raise RuntimeError("device requested an ERC-7730 definition without a catalog")
                response = self.call(erc7730_catalog.chunk(response))
            elif isinstance(response, eth_proto.EthereumTxRequest) and response.HasField('data_length'):
                data_length = response.data_length
                if clear_sign:
                    if cursor == len(arguments):
                        cursor = 0
                    remaining = len(arguments) - cursor
                    if not 0 < data_length <= min(erc7730.MAX_CHUNK, remaining):
                        raise ValueError("invalid ERC-7730 calldata request length")
                    chunk = arguments[cursor:cursor + data_length]
                    cursor += data_length
                else:
                    data, chunk = data[data_length:], data[:data_length]
                response = self.call(eth_proto.EthereumTxAck(data_chunk=chunk))
            else:
                raise RuntimeError("unexpected Ethereum signing response: %s" %
                                   type(response).__name__)

        if clear_sign:
            if response.HasField('data_length'):
                raise ValueError("unexpected calldata length with ERC-7730 signature")
            if cursor != len(arguments):
                raise RuntimeError("incomplete ERC-7730 calldata pass")

        if address_type:
            return response.signature_v, response.signature_r, response.signature_s, response.hash, response.signature_der
        else:
            return response.signature_v, response.signature_r, response.signature_s

    @session
    def near_swap_order(self, quote_projection, manager_signature,
                        payout_address_n=(), payout_script_type=None,
                        refund_address_n=(), refund_script_type=None):
        """Review one signed order. Omit a path for an external address."""
        if proto.Features.CAPABILITY_NEAR_SWAP_ORDER not in self.features.capabilities:
            raise RuntimeError("Firmware does not support 1Click orders")
        if (not isinstance(quote_projection, bytes) or
                not 1 <= len(quote_projection) <= 1536 or
                not isinstance(manager_signature, bytes) or len(manager_signature) != 64 or
                len(payout_address_n) > 8 or len(refund_address_n) > 8):
            raise ValueError("Invalid 1Click proof or path")
        response = self.call(proto.NearSwapOrder(
            version=1, quote_projection=quote_projection, manager_signature=manager_signature,
            payout_address_n=self._convert_prime(payout_address_n), payout_script_type=payout_script_type,
            refund_address_n=self._convert_prime(refund_address_n), refund_script_type=refund_script_type))
        if not isinstance(response, proto.Success):
            raise RuntimeError("Unexpected 1Click response")
        return response

    @expect(eos_proto.EosPublicKey)
    def eos_get_public_key(self, address_n, show_display=True, legacy=True):
        msg = eos_proto.EosGetPublicKey(
            address_n=address_n,
            show_display=show_display,
            kind = eos_proto.EOS if legacy else eos_proto.EOS_K1
            )
        return self.call(msg)

    @session
    def eos_sign_tx_raw(self, msg, actions):
        response = self.call(msg)

        for common, action in actions:
            if isinstance(action, eos_proto.EosActionTransfer):
                msg = eos_proto.EosTxActionAck(common=common, transfer=action)
            elif isinstance(action, eos_proto.EosActionDelegate):
                msg = eos_proto.EosTxActionAck(common=common, delegate=action)
            elif isinstance(action, eos_proto.EosActionUndelegate):
                msg = eos_proto.EosTxActionAck(common=common, undelegate=action)
            elif isinstance(action, eos_proto.EosActionRefund):
                msg = eos_proto.EosTxActionAck(common=common, refund=action)
            elif isinstance(action, eos_proto.EosActionBuyRam):
                msg = eos_proto.EosTxActionAck(common=common, buy_ram=action)
            elif isinstance(action, eos_proto.EosActionBuyRamBytes):
                msg = eos_proto.EosTxActionAck(common=common, buy_ram_bytes=action)
            elif isinstance(action, eos_proto.EosActionSellRam):
                msg = eos_proto.EosTxActionAck(common=common, sell_ram=action)
            elif isinstance(action, eos_proto.EosActionVoteProducer):
                msg = eos_proto.EosTxActionAck(common=common, vote_producer=action)
            elif isinstance(action, eos_proto.EosActionUpdateAuth):
                msg = eos_proto.EosTxActionAck(common=common, update_auth=action)
            elif isinstance(action, eos_proto.EosActionDeleteAuth):
                msg = eos_proto.EosTxActionAck(common=common, delete_auth=action)
            elif isinstance(action, eos_proto.EosActionUnlinkAuth):
                msg = eos_proto.EosTxActionAck(common=common, unlink_auth=action)
            elif isinstance(action, eos_proto.EosActionLinkAuth):
                msg = eos_proto.EosTxActionAck(common=common, link_auth=action)
            elif isinstance(action, eos_proto.EosActionNewAccount):
                msg = eos_proto.EosTxActionAck(common=common, new_account=action)
            elif isinstance(action, eos_proto.EosActionUnknown):
                msg = eos_proto.EosTxActionAck(common=common, unknown=action)
            else:
                raise Exception("Unknown EOS Action")

            response = self.call(msg)

        if not isinstance(response, eos_proto.EosSignedTx):
            raise Exception("Unexpected EOS signing response")

        return response

    @session
    def eos_sign_tx(self, n, transaction):
        tx = eos.parse_transaction_json(copy.deepcopy(transaction))

        header = eos_proto.EosTxHeader(
            expiration=tx.expiration,
            ref_block_num=tx.ref_block_num,
            ref_block_prefix=tx.ref_block_prefix,
            max_net_usage_words=tx.net_usage_words,
            max_cpu_usage_ms=tx.max_cpu_usage_ms,
            delay_sec=tx.delay_sec)

        msg = eos_proto.EosSignTx(
            address_n=n,
            chain_id=tx.chain_id,
            header=header,
            num_actions=tx.num_actions)

        response = self.call(msg)

        try:
            while isinstance(response, eos_proto.EosTxActionRequest):
                a = eos.parse_action(tx.actions.pop(0))
                if isinstance(a, list):
                    while len(a) and isinstance(response, eos_proto.EosTxActionRequest):
                        response = self.call(a.pop(0))
                else:
                    response = self.call(a)
        except IndexError:
            # pop from empty list
            raise Exception("Unexpected EOS signing response")

        if not isinstance(response, eos_proto.EosSignedTx):
            raise Exception("Unexpected EOS signing response")

        return response


    @expect(nano_proto.NanoAddress)
    def nano_get_address(self, coin_name, address_n, show_display=False):
        msg = nano_proto.NanoGetAddress(
            coin_name=coin_name,
            address_n=address_n,
            show_display=show_display)
        return self.call(msg)


    @expect(nano_proto.NanoSignedTx)
    def nano_sign_tx(
        self, coin_name, address_n,
        grandparent_hash=None,
        parent_link=None,
        parent_representative=None,
        parent_balance=None,
        link_hash=None,
        link_recipient=None,
        link_recipient_n=None,
        representative=None,
        balance=None,
    ):
        parent_block = None
        if (grandparent_hash is not None or
               parent_link is not None or
               parent_representative is not None or
               parent_balance is not None):
            parent_block = nano_proto.NanoSignTx.ParentBlock(
                parent_hash=grandparent_hash,
                link=parent_link,
                representative=parent_representative,
                balance=nano.encode_balance(parent_balance),
            )

        msg = nano_proto.NanoSignTx(
            coin_name=coin_name,
            address_n=address_n,
            parent_block=parent_block,
            link_hash=link_hash,
            link_recipient=link_recipient,
            link_recipient_n=link_recipient_n,
            representative=representative,
            balance=nano.encode_balance(balance),
        )
        return self.call(msg)



    @field('address')
    @expect(osmosis_proto.OsmosisAddress)
    def osmosis_get_address(self, address_n, show_display=False):
        return self.call(
            osmosis_proto.OsmosisGetAddress(address_n=address_n, show_display=show_display)
        )

    @session
    def osmosis_sign_tx(
        self,
        address_n,
        account_number,
        chain_id,
        fee,
        gas,
        msgs,
        memo,
        sequence,
    ):
        resp = self.call(osmosis_proto.OsmosisSignTx(
            address_n=address_n,
            account_number=account_number,
            chain_id=chain_id,
            fee_amount=fee,
            gas=gas,
            memo=memo,
            sequence=sequence,
            msg_count=len(msgs)
        ))

        for msg in msgs:
            if not isinstance(resp, osmosis_proto.OsmosisMsgRequest):
                raise CallException(
                    "Osmosis.ExpectedMsgRequest",
                    "Message request expected but not received.",
                )

            if msg['type'] == "osmosis-sdk/MsgSend":
                if len(msg['value']['amount']) != 1:
                    raise CallException("Osmosis.MsgSend", "Multiple amounts per msg not supported")

                # This branch had never executed. It whitelisted 'uatom' — the
                # COSMOS denom, so a native OSMO send was impossible — dropped
                # the denom instead of forwarding it, and assigned an int to
                # OsmosisMsgSend.amount, which is a string field and would have
                # raised even for uatom.
                #
                # Version-gated exactly like thorchain_sign_tx above, and for
                # the same reason.
                #
                # Firmware does not reject a non-uosmo denom on the
                # OsmosisMsgAck path. Since 7.14.2 (firmware c9dccf68)
                # osmosis_signTxUpdateMsgSend escapes the host-supplied denom
                # straight into the signed Amino document -- which is what
                # test_osmosis_send_denom_is_committed_to_the_signature proves
                # over the raw wire -- and the only strcmp against "uosmo" left
                # in firmware picks the display exponent.
                #
                # BEFORE 7.14.2 the serializer hardcoded "uosmo": it would
                # ignore the denom sent here and sign a uosmo transfer the
                # caller never asked for. So fail closed there, and expose the
                # field on firmware that actually commits it. An unconditional
                # rejection made the supported IBC and factory-denom cases
                # unreachable through this helper.
                coin = msg['value']['amount'][0]
                firmware_version = (
                    self.features.major_version,
                    self.features.minor_version,
                    self.features.patch_version,
                )
                if coin['denom'] != 'uosmo' and firmware_version < (7, 14, 2):
                    raise CallException(
                        "Osmosis.MsgSend",
                        "Unsupported denomination before firmware 7.14.2: %s" %
                        coin['denom'])
                resp = self.call(osmosis_proto.OsmosisMsgAck(
                    send=osmosis_proto.OsmosisMsgSend(
                        from_address=msg['value']['from_address'],
                        to_address=msg['value']['to_address'],
                        denom=coin['denom'],
                        amount=str(coin['amount']),
                        address_type=types.SPEND,
                    )
                ))
            else:
                raise CallException(
                    "Osmosis.UnknownMsg",
                    "Osmosis message %s is not yet supported" % (msg['type'],)
                )

        if not isinstance(resp, osmosis_proto.OsmosisSignedTx):
            raise CallException(
                "Osmosis.UnexpectedEndOfOperations",
                "Reached end of operations without a signature.",
            )

        return resp







    @field('address')
    @expect(cosmos_proto.CosmosAddress)
    def cosmos_get_address(self, address_n, show_display=False):
        return self.call(
            cosmos_proto.CosmosGetAddress(address_n=address_n, show_display=show_display)
        )

    @session
    def cosmos_sign_tx(
        self,
        address_n,
        account_number,
        chain_id,
        fee,
        gas,
        msgs,
        memo,
        sequence,
    ):
        resp = self.call(cosmos_proto.CosmosSignTx(
            address_n=address_n,
            account_number=account_number,
            chain_id=chain_id,
            fee_amount=fee,
            gas=gas,
            memo=memo,
            sequence=sequence,
            msg_count=len(msgs)
        ))

        for msg in msgs:
            if not isinstance(resp, cosmos_proto.CosmosMsgRequest):
                raise CallException(
                    "Cosmos.ExpectedMsgRequest",
                    "Message request expected but not received.",
                )

            if msg['type'] == "cosmos-sdk/MsgSend":
                if len(msg['value']['amount']) != 1:
                    raise CallException("Cosmos.MsgSend", "Multiple amounts per msg not supported")

                denom = msg['value']['amount'][0]['denom']
                if denom != 'uatom':
                    raise CallException("Cosmos.MsgSend", "Unsupported denomination: " + denom)

                resp = self.call(cosmos_proto.CosmosMsgAck(
                    send=cosmos_proto.CosmosMsgSend(
                        from_address=msg['value']['from_address'],
                        to_address=msg['value']['to_address'],
                        amount=int(msg['value']['amount'][0]['amount']),
                        address_type=types.SPEND,
                    )
                ))
            else:
                raise CallException(
                    "Cosmos.UnknownMsg",
                    "Cosmos message %s is not yet supported" % (msg['type'],)
                )

        if not isinstance(resp, cosmos_proto.CosmosSignedTx):
            raise CallException(
                "Cosmos.UnexpectedEndOfOperations",
                "Reached end of operations without a signature.",
            )

        return resp

    @field('address')
    @expect(thorchain_proto.ThorchainAddress)
    def thorchain_get_address(self, address_n, show_display=False, testnet=False):
        return self.call(
            thorchain_proto.ThorchainGetAddress(address_n=address_n, show_display=show_display, testnet=testnet)
        )

    @session
    def thorchain_sign_tx(
        self,
        address_n,
        account_number,
        chain_id,
        fee,
        gas,
        msgs,
        memo,
        sequence,
        testnet=None
    ):
        resp = self.call(thorchain_proto.ThorchainSignTx(
            address_n=address_n,
            account_number=account_number,
            chain_id=chain_id,
            fee_amount=fee,
            gas=gas,
            memo=memo,
            sequence=sequence,
            msg_count=len(msgs),
            testnet=testnet
        ))

        for msg in msgs:
            if not isinstance(resp, thorchain_proto.ThorchainMsgRequest):
                raise CallException(
                    "Thorchain.ExpectedMsgRequest",
                    "Message request expected but not received.",
                )

            if msg['type'] == "thorchain/MsgSend":
                if len(msg['value']['amount']) != 1:
                    raise CallException("Thorchain.MsgSend", "Multiple amounts per send msg not supported")

                denom = msg['value']['amount'][0]['denom']
                firmware_version = (
                    self.features.major_version,
                    self.features.minor_version,
                    self.features.patch_version,
                )
                supports_denom = firmware_version >= (7, 15, 0)

                # Older firmware hardcodes "rune" in its amino sign-doc and
                # nanopb skips the unknown denom field. Sending a non-RUNE denom
                # there would therefore make the host and device disagree about
                # what was signed. Preserve the fail-closed legacy behaviour,
                # while exposing the protocol field on firmware that validates,
                # displays and commits it to the signature.
                if denom != 'rune' and not supports_denom:
                    raise CallException(
                        "Thorchain.MsgSend",
                        "Unsupported denomination before firmware 7.15.0: " + denom,
                    )

                send = thorchain_proto.ThorchainMsgSend(
                    from_address=msg['value']['from_address'],
                    to_address=msg['value']['to_address'],
                    amount=int(msg['value']['amount'][0]['amount']),
                    address_type=types.SPEND,
                )
                if supports_denom:
                    send.denom = denom

                resp = self.call(thorchain_proto.ThorchainMsgAck(
                    send=send
                ))

            elif msg['type'] == "thorchain/MsgDeposit":
                if len(msg['value']['coins']) != 1:
                    raise CallException("Thorchain.MsgDeposit", "Multiple coins per deposit msg not supported")

                asset = msg['value']['coins'][0]['asset']
                if asset != 'THOR.RUNE':
                    raise CallException("Thorchain.MsgDeposit", "Unsupported asset: " + asset)

                resp = self.call(thorchain_proto.ThorchainMsgAck(
                    deposit=thorchain_proto.ThorchainMsgDeposit(
                        asset=asset,
                        amount=int(msg['value']['coins'][0]['amount']),
                        memo=msg['value']['memo'],
                        signer=msg['value']['signer']
                    )
                ))

            else:
                raise CallException(
                    "Thorchain.UnknownMsg",
                    "Thorchain message %s is not yet supported" % (msg['type'],)
                )

        if not isinstance(resp, thorchain_proto.ThorchainSignedTx):
            raise CallException(
                "Thorchain.UnexpectedEndOfOperations",
                "Reached end of operations without a signature.",
            )

        return resp

    @field('address')
    @expect(mayachain_proto.MayachainAddress)
    def mayachain_get_address(self, address_n, show_display=False, testnet=False):
        return self.call(
            mayachain_proto.MayachainGetAddress(address_n=address_n, show_display=show_display, testnet=testnet)
        )

    @session
    def mayachain_sign_tx(
        self,
        address_n,
        account_number,
        chain_id,
        fee,
        gas,
        msgs,
        memo,
        sequence,
        testnet=None
    ):
        resp = self.call(mayachain_proto.MayachainSignTx(
            address_n=address_n,
            account_number=account_number,
            chain_id=chain_id,
            fee_amount=fee,
            gas=gas,
            memo=memo,
            sequence=sequence,
            msg_count=len(msgs),
            testnet=testnet
        ))

        for msg in msgs:
            if not isinstance(resp, mayachain_proto.MayachainMsgRequest):
                raise CallException(
                    "Mayachain.ExpectedMsgRequest",
                    "Message request expected but not received.",
                )

            if msg['type'] == "mayachain/MsgSend":
                if len(msg['value']['amount']) != 1:
                    raise CallException("Mayachain.MsgSend", "Multiple amounts per send msg not supported")

                denom = msg['value']['amount'][0]['denom']

                resp = self.call(mayachain_proto.MayachainMsgAck(
                    send=mayachain_proto.MayachainMsgSend(
                        from_address=msg['value']['from_address'],
                        to_address=msg['value']['to_address'],
                        amount=int(msg['value']['amount'][0]['amount']),
                        denom=denom,
                        address_type=types.SPEND,
                    )
                ))

            elif msg['type'] == "mayachain/MsgDeposit":
                if len(msg['value']['coins']) != 1:
                    raise CallException("Mayachain.MsgDeposit", "Multiple coins per deposit msg not supported")

                asset = msg['value']['coins'][0]['asset']
                if asset != 'MAYA.CACAO':
                    raise CallException("Mayachain.MsgDeposit", "Unsupported asset: " + asset)

                resp = self.call(mayachain_proto.MayachainMsgAck(
                    deposit=mayachain_proto.MayachainMsgDeposit(
                        asset=asset,
                        amount=int(msg['value']['coins'][0]['amount']),
                        memo=msg['value']['memo'],
                        signer=msg['value']['signer']
                    )
                ))

            else:
                raise CallException(
                    "Mayachain.UnknownMsg",
                    "Mayachain message %s is not yet supported" % (msg['type'],)
                )

        if not isinstance(resp, mayachain_proto.MayachainSignedTx):
            raise CallException(
                "Mayachain.UnexpectedEndOfOperations",
                "Reached end of operations without a signature.",
            )

        return resp

    @field('address')
    @expect(ripple_proto.RippleAddress)
    def ripple_get_address(self, address_n, show_display=False):
        return self.call(
            ripple_proto.RippleGetAddress(address_n=address_n, show_display=show_display)
        )

    @session
    @expect(ripple_proto.RippleSignedTx)
    def ripple_sign_tx(self, address_n, msg):
        msg.address_n = address_n
        return self.call(msg)

    @field('entropy')
    @expect(proto.Entropy)
    def get_entropy(self, size):
        return self.call(proto.GetEntropy(size=size))

    @field('message')
    @expect(proto.Success)
    def ping(self, msg, button_protection=False, pin_protection=False, passphrase_protection=False):
        msg = proto.Ping(message=msg,
                         button_protection=button_protection,
                         pin_protection=pin_protection,
                         passphrase_protection=passphrase_protection)
        return self.call(msg)

    def get_device_id(self):
        return self.features.device_id

    @field('message')
    @expect(proto.Success)
    def apply_settings(self, label=None, language=None, use_passphrase=None, homescreen=None):
        settings = proto.ApplySettings()
        if label != None:
            settings.label = label
        if language:
            settings.language = language
        if use_passphrase != None:
            settings.use_passphrase = use_passphrase

        out = self.call(settings)
        self.init_device()  # Reload Features
        return out

    @field('message')
    @expect(proto.Success)
    def apply_policy(self, policy_name, enabled):
        policy = types.PolicyType(policy_name=policy_name, enabled=enabled)
        apply_policies = proto.ApplyPolicies(policy=[policy])

        out = self.call(apply_policies)
        # Refresh the cached Features with GetFeatures, which leaves session
        # state alone (AdvancedMode survives Initialize but not ClearSession).
        self.features = expect(proto.Features)(self.call)(proto.GetFeatures())
        return out

    @field('message')
    @expect(proto.Success)
    def clear_session(self):
        return self.call(proto.ClearSession())

    @field('message')
    @expect(proto.Success)
    def change_pin(self, remove=False):
        ret = self.call(proto.ChangePin(remove=remove))
        self.init_device()  # Re-read features
        return ret

    @field('message')
    @expect(proto.Success)
    def set_pin_failure_limit(self, attempts):
        """Erase the wallet after `attempts` consecutive wrong PINs (0 = off)."""
        return self.call(proto.SetPinFailureLimit(attempts=attempts))

    @expect(proto.MessageSignature)
    def sign_message(self, coin_name, n, message, script_type=types.SPENDADDRESS):
        n = self._convert_prime(n)
        # Convert message to UTF8 NFC (seems to be a bitcoin-qt standard)
        message = normalize_nfc(message).encode("utf-8")
        return self.call(proto.SignMessage(coin_name=coin_name, address_n=n, message=message, script_type=script_type))

    @expect(proto.SignedIdentity)
    def sign_identity(self, identity, challenge_hidden, challenge_visual, ecdsa_curve_name=DEFAULT_CURVE):
        return self.call(proto.SignIdentity(identity=identity, challenge_hidden=challenge_hidden, challenge_visual=challenge_visual, ecdsa_curve_name=ecdsa_curve_name))


    def verify_message(self, coin_name, address, signature, message):
        # Convert message to UTF8 NFC (seems to be a bitcoin-qt standard)
        message = normalize_nfc(message).encode("utf-8")
        try:
            resp = self.call(proto.VerifyMessage(address=address, signature=signature, message=message, coin_name=coin_name))
        except CallException as e:
            resp = e
        if isinstance(resp, proto.Success):
            return True
        return False

    @field('value')
    @expect(proto.CipheredKeyValue)
    def encrypt_keyvalue(self, n, key, value, ask_on_encrypt=True, ask_on_decrypt=True, iv=b''):
        n = self._convert_prime(n)
        return self.call(proto.CipherKeyValue(address_n=n,
                                              key=key,
                                              value=value,
                                              encrypt=True,
                                              ask_on_encrypt=ask_on_encrypt,
                                              ask_on_decrypt=ask_on_decrypt,
                                              iv=iv))

    @field('value')
    @expect(proto.CipheredKeyValue)
    def decrypt_keyvalue(self, n, key, value, ask_on_encrypt=True, ask_on_decrypt=True, iv=b''):
        n = self._convert_prime(n)
        return self.call(proto.CipherKeyValue(address_n=n,
                                              key=key,
                                              value=value,
                                              encrypt=False,
                                              ask_on_encrypt=ask_on_encrypt,
                                              ask_on_decrypt=ask_on_decrypt,
                                              iv=iv))

    def _prepare_sign_tx(self, coin_name, inputs, outputs):
        tx = types.TransactionType()
        tx.inputs.extend(inputs)
        tx.outputs.extend(outputs)

        txes = {None: tx}
        txes[b''] = tx

        force_bip143 = ['BitcoinGold', 'BitcoinCash', 'BitcoinSV']
        if coin_name in force_bip143:
            return txes

        known_hashes = []
        for inp in inputs:
            if inp.prev_hash in txes:
                continue

            if inp.script_type in (types.SPENDP2SHWITNESS,
                                   types.SPENDWITNESS):
                continue

            if not self.tx_api:
                raise Exception('TX_API not defined')


            prev_tx = self.tx_api.get_tx(binascii.hexlify(inp.prev_hash).decode('utf-8'))
            txes[inp.prev_hash] = prev_tx

        return txes

    @session
    def sign_tx(self, coin_name, inputs, outputs, version=None, lock_time=None, debug_processor=None):

        start = time.time()
        txes = self._prepare_sign_tx(coin_name, inputs, outputs)
        # Prepare and send initial message
        tx = proto.SignTx()
        tx.inputs_count = len(inputs)
        tx.outputs_count = len(outputs)
        tx.coin_name = coin_name
        if version is not None:
            tx.version = version
        if lock_time is not None:
            tx.lock_time = lock_time
        res = self.call(tx)

        # Prepare structure for signatures
        signatures = [None] * len(inputs)
        serialized_tx = b''

        counter = 0
        while True:
            counter += 1

            if isinstance(res, proto.Failure):
                raise CallException("Signing failed")

            if not isinstance(res, proto.TxRequest):
                raise CallException("Unexpected message")

            # If there's some part of signed transaction, let's add it
            if res.HasField('serialized') and res.serialized.HasField('serialized_tx'):
                if self.verbose:
                    log("RECEIVED PART OF SERIALIZED TX (%d BYTES)" % len(res.serialized.serialized_tx))
                serialized_tx += res.serialized.serialized_tx

            if res.HasField('serialized') and res.serialized.HasField('signature_index'):
                if signatures[res.serialized.signature_index] != None:
                    raise Exception("Signature for index %d already filled" % res.serialized.signature_index)
                signatures[res.serialized.signature_index] = res.serialized.signature

            if res.request_type == types.TXFINISHED:
                # Device didn't ask for more information, finish workflow
                break

            # Device asked for one more information, let's process it.
            if not res.details.tx_hash:
                current_tx = txes[None]
            else:
                tx_hash = bytes(res.details.tx_hash)
                if tx_hash not in txes:
                    # Not prefetched: a SegWit or forced-BIP143 input. Firmware
                    # 7.17 streams these with two or more inputs to prove each
                    # amount; older firmware never asks.
                    if tx_hash not in [bytes(i.prev_hash) for i in inputs]:
                        raise Exception('Device requested a transaction that '
                                        'is not the parent of any input')
                    if not self.tx_api:
                        raise Exception('TX_API not defined')
                    txes[tx_hash] = self.tx_api.get_tx(
                        binascii.hexlify(tx_hash).decode('utf-8'))
                current_tx = txes[tx_hash]

            if res.request_type == types.TXMETA:
                msg = types.TransactionType()
                msg.version = current_tx.version
                msg.lock_time = current_tx.lock_time
                if current_tx.HasField('expiry'):
                    msg.expiry = current_tx.expiry
                msg.inputs_cnt = len(current_tx.inputs)
                if res.details.tx_hash:
                    msg.outputs_cnt = len(current_tx.bin_outputs)
                else:
                    msg.outputs_cnt = len(current_tx.outputs)
                msg.extra_data_len = len(current_tx.extra_data) if current_tx.extra_data else 0
                if debug_processor is not None:
                    from copy import deepcopy
                    msg = debug_processor(res, deepcopy(msg))
                res = self.call(proto.TxAck(tx=msg))
                continue

            elif res.request_type == types.TXINPUT:
                msg = types.TransactionType()
                msg.inputs.extend([current_tx.inputs[res.details.request_index], ])
                if debug_processor is not None:
                    # msg needs to be deep copied so when it's modified
                    # the other messages stay intact
                    from copy import deepcopy
                    msg = deepcopy(msg)
                    # If debug_processor function is provided,
                    # pass thru it the request and prepared response.
                    # This is useful for tests, see test_msg_signtx
                    msg = debug_processor(res, msg)
                res = self.call(proto.TxAck(tx=msg))
                continue

            elif res.request_type == types.TXOUTPUT:
                msg = types.TransactionType()
                if res.details.tx_hash:
                    msg.bin_outputs.extend([current_tx.bin_outputs[res.details.request_index], ])
                else:
                    msg.outputs.extend([current_tx.outputs[res.details.request_index], ])

                if debug_processor != None:
                    # msg needs to be deep copied so when it's modified
                    # the other messages stay intact
                    from copy import deepcopy
                    msg = deepcopy(msg)
                    # If debug_processor function is provided,
                    # pass thru it the request and prepared response.
                    # This is useful for tests, see test_msg_signtx
                    msg = debug_processor(res, msg)

                res = self.call(proto.TxAck(tx=msg))
                continue

            elif res.request_type == types.TXEXTRADATA:
                o, l = res.details.extra_data_offset, res.details.extra_data_len
                msg = types.TransactionType()
                msg.extra_data = current_tx.extra_data[o:o + l]
                if debug_processor is not None:
                    from copy import deepcopy
                    msg = debug_processor(res, deepcopy(msg))
                res = self.call(proto.TxAck(tx=msg))
                continue

        if None in signatures:
            raise Exception("Some signatures are missing!")

        if self.verbose:
            log("SIGNED IN %.03f SECONDS, CALLED %d MESSAGES, %d BYTES" % \
                (time.time() - start, counter, len(serialized_tx)))

        return (signatures, serialized_tx)

    @field('message')
    @expect(proto.Success)
    def wipe_device(self):
        ret = self.call(proto.WipeDevice())
        self.init_device()
        return ret

    @field('message')
    @expect(proto.Success)
    def recovery_device(self, use_trezor_method, word_count, passphrase_protection, pin_protection, label, language):
        if self.features.initialized:
            raise Exception("Device is initialized already. Call wipe_device() and try again.")
        if use_trezor_method:
            raise Exception("Trezor-style recovery is no longer supported")
        elif word_count not in (12, 18, 24):
            raise Exception("Invalid word count. Use 12/18/24")

        res = self.call(proto.RecoveryDevice(word_count=int(word_count),
                                    passphrase_protection=bool(passphrase_protection),
                                    pin_protection=bool(pin_protection),
                                    label=label,
                                    language=language,
                                    enforce_wordlist=True,
                                    use_character_cipher=True))

        self.init_device()
        return res

    @field('message')
    @expect(proto.Success)
    def test_recovery_seed(self, word_count, language):
        if not self.features.initialized:
            raise Exception("Device must already be initialized in order to perform test recovery")
        elif word_count not in (12, 18, 24):
            raise Exception("Invalid word count. Use 12/18/24")
        res = self.call(proto.RecoveryDevice(word_count=int(word_count),
                                    language=language,
                                    enforce_wordlist=True,
                                    use_character_cipher=True,
                                    dry_run=True))

        self.init_device()
        return res

    @field('message')
    @expect(proto.Success)
    @session
    def reset_device(self, display_random, strength, passphrase_protection, pin_protection, label, language):
        if self.features.initialized:
            raise Exception("Device is initialized already. Call wipe_device() and try again.")

        # Begin with device reset workflow
        msg = proto.ResetDevice(display_random=display_random,
                                strength=strength,
                                language=language,
                                passphrase_protection=bool(passphrase_protection),
                                pin_protection=bool(pin_protection),
                                label=label)

        resp = self.call(msg)
        if not isinstance(resp, proto.EntropyRequest):
            raise Exception("Invalid response, expected EntropyRequest")

        external_entropy = self._get_local_entropy()
        if self.verbose:
            log("Computer generated entropy: " + binascii.hexlify(external_entropy).decode('ascii'))
        ret = self.call(proto.EntropyAck(entropy=external_entropy))
        self.init_device()
        return ret

    @field('message')
    @expect(proto.Success)
    def load_device_by_mnemonic(self, mnemonic, pin, passphrase_protection, label, language, skip_checksum=False):
        m = Mnemonic('english')
        if not skip_checksum and not m.check(mnemonic):
            raise Exception("Invalid mnemonic checksum")

        # Convert mnemonic to UTF8 NKFD
        mnemonic = Mnemonic.normalize_string(mnemonic)

        # Convert mnemonic to ASCII stream
        mnemonic = normalize_nfc(mnemonic)

        if self.features.initialized:
            raise Exception("Device is initialized already. Call wipe_device() and try again.")

        resp = self.call(proto.LoadDevice(mnemonic=mnemonic, pin=pin,
                                          passphrase_protection=passphrase_protection,
                                          language=language,
                                          label=label,
                                          skip_checksum=skip_checksum))
        self.init_device()
        return resp

    @field('message')
    @expect(proto.Success)
    def load_device_by_xprv(self, xprv, pin, passphrase_protection, label, language):
        if self.features.initialized:
            raise Exception("Device is initialized already. Call wipe_device() and try again.")

        if xprv[0:4] not in ('xprv', 'tprv'):
            raise Exception("Unknown type of xprv")

        if len(xprv) < 100 and len(xprv) > 112:
            raise Exception("Invalid length of xprv")

        node = types.HDNodeType()
        data = binascii.hexlify(tools.b58decode(xprv, None))

        if data[90:92] != b'00':
            raise Exception("Contain invalid private key")

        checksum = binascii.hexlify(hashlib.sha256(hashlib.sha256(binascii.unhexlify(data[:156])).digest()).digest()[:4])
        if checksum != data[156:]:
            raise Exception("Checksum doesn't match")

        # version 0488ade4
        # depth 00
        # fingerprint 00000000
        # child_num 00000000
        # chaincode 873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508
        # privkey   00e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35
        # checksum e77e9d71

        node.depth = int(data[8:10], 16)
        node.fingerprint = int(data[10:18], 16)
        node.child_num = int(data[18:26], 16)
        node.chain_code = binascii.unhexlify(data[26:90])
        node.private_key = binascii.unhexlify(data[92:156])  # skip 0x00 indicating privkey

        resp = self.call(proto.LoadDevice(node=node,
                                          pin=pin,
                                          passphrase_protection=passphrase_protection,
                                          language=language,
                                          label=label))
        self.init_device()
        return resp

    def firmware_update(self, fp):
        if self.features.bootloader_mode == False:
            raise Exception("Device must be in bootloader mode")

        resp = self.call(proto.FirmwareErase())
        if isinstance(resp, proto.Failure) and resp.code == types.Failure_FirmwareError:
            return False

        data = fp.read()
        data_hash = hashlib.sha256(data).digest()

        resp = self.call(proto.FirmwareUpload(payload_hash=data_hash, payload=data))

        if isinstance(resp, proto.Success):
            return True

        elif isinstance(resp, proto.Failure) and resp.code == types.Failure_FirmwareError:
            return False

        raise Exception("Unexpected result %s" % resp)

    # ── Solana ──────────────────────────────────────────────────
    @expect(solana_proto.SolanaAddress)
    def solana_get_address(self, address_n, show_display=False):
        return self.call(
            solana_proto.SolanaGetAddress(address_n=address_n, show_display=show_display)
        )

    @expect(solana_proto.SolanaSignedTx)
    def solana_sign_tx(self, address_n, raw_tx, token_info=None,
                       token_recipient_owner=None):
        """Sign a Solana transaction with optional display metadata.

        ``token_recipient_owner`` contains candidate 32-byte wallet addresses
        (for example an x402 ``payTo`` address). In a verified TransferChecked
        review, firmware displays a wallet when its derived token account
        matches the signed destination. The send prompt includes that
        destination.
        """
        return self.call(solana_proto.SolanaSignTx(
            address_n=address_n,
            raw_tx=raw_tx,
            token_info=token_info or [],
            token_recipient_owner=token_recipient_owner or [],
        ))

    @expect(solana_proto.SolanaMessageSignature)
    def solana_sign_message(self, address_n, message, show_display=False):
        return self.call(
            solana_proto.SolanaSignMessage(
                address_n=address_n,
                message=message,
                show_display=show_display,
            )
        )

    @expect(solana_proto.SolanaOffchainMessageSignature)
    def solana_sign_offchain_message(self, address_n, message, message_format=None,
                                     version=0, show_display=False):
        kwargs = {
            "address_n": address_n,
            "version": version,
            "message": message,
            "show_display": show_display,
        }
        if message_format is not None:
            kwargs["message_format"] = message_format

        return self.call(solana_proto.SolanaSignOffchainMessage(**kwargs))

    # ── Tron ───────────────────────────────────────────────────
    @expect(tron_proto.TronAddress)
    def tron_get_address(self, address_n, show_display=False):
        return self.call(
            tron_proto.TronGetAddress(address_n=address_n, show_display=show_display)
        )

    @expect(tron_proto.TronSignedTx)
    def tron_sign_tx(self, address_n, raw_tx):
        return self.call(
            tron_proto.TronSignTx(address_n=address_n, raw_tx=raw_tx)
        )

    @expect(tron_proto.TronMessageSignature)
    def tron_sign_message(self, address_n, message, show_display=False):
        return self.call(
            tron_proto.TronSignMessage(
                address_n=address_n,
                message=message,
                show_display=show_display,
            )
        )

    @expect(proto.Success)
    def tron_verify_message(self, address, signature, message):
        return self.call(
            tron_proto.TronVerifyMessage(
                address=address,
                signature=signature,
                message=message,
            )
        )

    @expect(tron_proto.TronTypedDataSignature)
    def tron_sign_typed_hash(self, address_n, domain_separator_hash,
                             message_hash=None):
        kwargs = dict(
            address_n=address_n,
            domain_separator_hash=domain_separator_hash,
        )
        if message_hash is not None:
            kwargs['message_hash'] = message_hash
        return self.call(tron_proto.TronSignTypedHash(**kwargs))

    # ── TON ────────────────────────────────────────────────────
    @expect(ton_proto.TonAddress)
    def ton_get_address(self, address_n, show_display=False):
        return self.call(
            ton_proto.TonGetAddress(address_n=address_n, show_display=show_display)
        )

    @expect(ton_proto.TonSignedTx)
    def ton_sign_tx(self, address_n, raw_tx):
        return self.call(
            ton_proto.TonSignTx(address_n=address_n, raw_tx=raw_tx)
        )

    @expect(ton_proto.TonMessageSignature)
    def ton_sign_message(self, address_n, message, show_display=False):
        return self.call(
            ton_proto.TonSignMessage(
                address_n=address_n,
                message=message,
                show_display=show_display,
            )
        )

    # ── Zcash Address Display ─────────────────────────────────
    @expect(zcash_proto.ZcashAddress)
    def zcash_display_address(self, address_n=None, account=None,
                              expected_seed_fingerprint=None):
        """Display a Zcash unified address on the device for user confirmation.

        The device derives the unified address itself from its own seed — the
        host does NOT supply the address or FVK components (that host-comparison
        model was dropped; see messages-zcash.proto, where address/ak/nk/rivk
        are reserved on ZcashDisplayAddress).

        Args:
            address_n: ZIP-32 derivation path [32', 133', account'].
                Optional -- messages-zcash.proto marks it "required if account
                omitted", so either form is valid and exactly one is needed.
            account: account index (alternative to full path)
            expected_seed_fingerprint: optional 32-byte ZIP-32 §6.1 seed
                fingerprint. If provided, device verifies the match before
                deriving/displaying and rejects with Failure on mismatch.

        Returns:
            ZcashAddress with .address and .seed_fingerprint of the
            attesting device.
        """
        # The protocol accepts EITHER form. Sending address_n unconditionally
        # made the documented account-only call impossible: it failed in Python
        # before a request was built.
        if address_n is None and account is None:
            raise ValueError(
                "zcash_display_address needs address_n or account "
                "(messages-zcash.proto: each is required if the other is omitted)")
        kwargs = {}
        if address_n is not None:
            kwargs['address_n'] = address_n
        if account is not None:
            kwargs['account'] = account
        if expected_seed_fingerprint is not None:
            kwargs['expected_seed_fingerprint'] = expected_seed_fingerprint
        return self.call(zcash_proto.ZcashDisplayAddress(**kwargs))

    # ── Zcash Orchard ──────────────────────────────────────────
    @expect(zcash_proto.ZcashOrchardFVK)
    def zcash_get_orchard_fvk(self, address_n, account=None, show_display=False):
        kwargs = dict(address_n=address_n, show_display=show_display)
        if account is not None:
            kwargs['account'] = account
        return self.call(zcash_proto.ZcashGetOrchardFVK(**kwargs))

    @session
    def zcash_sign_pczt(self, address_n, actions, account=None,
                        total_amount=0, fee=0, branch_id=0x37519621,
                        header_digest=None, transparent_digest=None,
                        sapling_digest=None, orchard_digest=None,
                        shielded_pool=None, ironwood_digest=None,
                        orchard_flags=None, orchard_value_balance=None,
                        orchard_anchor=None, tx_version=None,
                        version_group_id=None, lock_time=None,
                        expiry_height=None, transparent_outputs=None,
                        transparent_inputs=None,
                        expected_seed_fingerprint=None,
                        return_transparent_signatures=False,
                        ironwood_actions=None, ironwood_flags=None,
                        ironwood_value_balance=None):
        """Sign a Zcash Orchard-family shielded transaction via PCZT protocol.

        Streams transparent outputs, then transparent inputs, then shielded
        actions in the exact order requested by firmware 7.15. Shielded
        signatures are compact: the response contains one signature for each
        action whose explicit ``is_spend`` value is true, in action order.

        Args:
            address_n: ZIP-32 derivation path [32', 133', account']
            actions: list of dicts, each with keys matching ZcashPCZTAction fields
            account: account index (default: derived from address_n[2])
            total_amount: total ZEC in zatoshis (for display)
            fee: fee in zatoshis (for display)
            branch_id: consensus branch ID (default NU5)
            header_digest: 32-byte header digest (enables on-device sighash)
            transparent_digest: 32-byte transparent digest
            sapling_digest: 32-byte sapling digest
            orchard_digest: 32-byte orchard digest
            shielded_pool: ZcashShieldedPool value (Orchard by default)
            ironwood_digest: 32-byte Ironwood digest for transaction v6
            ironwood_actions: for a ZIP 318 pool-crossing v6 transaction, the
                Ironwood actions, streamed after the Orchard `actions`, with
                ironwood_flags and ironwood_value_balance for their bundle
            orchard_flags: bundle flags byte (enables digest verification)
            orchard_value_balance: signed i64 value balance
            orchard_anchor: 32-byte anchor
            tx_version: transaction version used to verify header_digest
            version_group_id: transaction version group ID
            lock_time: transaction lock time
            expiry_height: transaction expiry height
            transparent_outputs: output dicts matching ZcashTransparentOutput;
                is_tex shows a P2PKH output as a ZIP 320 tex1 address, and
                address_n marks the account's own one-time address
            transparent_inputs: input dicts matching ZcashTransparentInput;
                host-provided per-input sighashes are rejected by RC18
            return_transparent_signatures: when true, return a tuple of
                (ZcashSignedPCZT, [DER transparent signatures])

        Returns:
            ZcashSignedPCZT with compact Orchard signatures and optional txid,
            or a tuple including transparent signatures when requested.
        """
        # No action is a transparent-only transaction (ZIP 320 TEX step 2),
        # which needs a transparent input to sign.
        if len(actions) == 0 and not transparent_inputs:
            raise ValueError("Must have at least one action or transparent input")
        # Orchard actions first, then any Ironwood ones; indices count on.
        stream = list(actions) + list(ironwood_actions or [])
        n_actions = len(stream)

        for idx, action in enumerate(stream):
            if 'is_spend' not in action or not isinstance(action['is_spend'], bool):
                raise ValueError(
                    "Orchard action %d must explicitly set boolean is_spend" % idx)

        transparent_outputs = transparent_outputs or []
        transparent_inputs = transparent_inputs or []
        for inp in transparent_inputs:
            if 'sighash' in inp:
                raise ValueError(
                    "Host-provided transparent sighash is rejected by firmware 7.15")

        # Build the initial signing request — only send address_n,
        # let firmware derive account from the path. Only set account
        # explicitly if the caller passed it.
        kwargs = dict(
            address_n=address_n,
            n_actions=len(actions),
            total_amount=total_amount,
            fee=fee,
            branch_id=branch_id,
        )
        if account is not None:
            kwargs['account'] = account
        if header_digest is not None:
            kwargs['header_digest'] = header_digest
        if transparent_digest is not None:
            kwargs['transparent_digest'] = transparent_digest
        if sapling_digest is not None:
            kwargs['sapling_digest'] = sapling_digest
        if orchard_digest is not None:
            kwargs['orchard_digest'] = orchard_digest
        if shielded_pool is not None:
            kwargs['shielded_pool'] = shielded_pool
        if ironwood_digest is not None:
            kwargs['ironwood_digest'] = ironwood_digest
        if orchard_flags is not None:
            kwargs['orchard_flags'] = orchard_flags
        if orchard_value_balance is not None:
            kwargs['orchard_value_balance'] = orchard_value_balance
        if orchard_anchor is not None:
            kwargs['orchard_anchor'] = orchard_anchor
        if tx_version is not None:
            kwargs['tx_version'] = tx_version
        if version_group_id is not None:
            kwargs['version_group_id'] = version_group_id
        if lock_time is not None:
            kwargs['lock_time'] = lock_time
        if expiry_height is not None:
            kwargs['expiry_height'] = expiry_height
        if transparent_outputs:
            kwargs['n_transparent_outputs'] = len(transparent_outputs)
        if transparent_inputs:
            kwargs['n_transparent_inputs'] = len(transparent_inputs)
        if expected_seed_fingerprint is not None:
            kwargs['expected_seed_fingerprint'] = expected_seed_fingerprint
        if ironwood_actions:
            kwargs['n_ironwood_actions'] = len(ironwood_actions)
            kwargs['ironwood_flags'] = ironwood_flags
            kwargs['ironwood_value_balance'] = ironwood_value_balance

        resp = self.call(zcash_proto.ZcashSignPCZT(**kwargs))

        # Transparent plaintext is streamed outputs-first. Firmware uses field
        # presence to distinguish output and input acknowledgments, so never
        # infer a missing index as zero.
        sent_outputs = 0
        while (sent_outputs < len(transparent_outputs) and
               isinstance(resp, zcash_proto.ZcashTransparentAck)):
            if not resp.HasField('next_output_index'):
                raise Exception("Device did not request the next transparent output")
            idx = resp.next_output_index
            if idx != sent_outputs:
                raise Exception(
                    "Device requested transparent output %d after %d outputs"
                    % (idx, sent_outputs))
            if idx >= len(transparent_outputs):
                raise Exception(
                    "Device requested transparent output %d but only %d provided"
                    % (idx, len(transparent_outputs)))
            output = dict(transparent_outputs[idx])
            output.pop('index', None)
            resp = self.call(zcash_proto.ZcashTransparentOutput(index=idx, **output))
            sent_outputs += 1

        sent_inputs = 0
        while (sent_inputs < len(transparent_inputs) and
               isinstance(resp, zcash_proto.ZcashTransparentAck)):
            if not resp.HasField('next_input_index'):
                raise Exception("Device did not request the next transparent input")
            idx = resp.next_input_index
            if idx != sent_inputs:
                raise Exception(
                    "Device requested transparent input %d after %d inputs"
                    % (idx, sent_inputs))
            if idx >= len(transparent_inputs):
                raise Exception(
                    "Device requested transparent input %d but only %d provided"
                    % (idx, len(transparent_inputs)))
            inp = dict(transparent_inputs[idx])
            inp.pop('index', None)
            resp = self.call(zcash_proto.ZcashTransparentInput(index=idx, **inp))
            sent_inputs += 1

        if sent_outputs != len(transparent_outputs):
            raise Exception("Device did not request every transparent output")
        if sent_inputs != len(transparent_inputs):
            raise Exception("Device did not request every transparent input")

        # Orchard action-ack loop: the device chooses the next action index.
        sent_actions = set()
        while isinstance(resp, zcash_proto.ZcashPCZTActionAck):
            if not resp.HasField('next_index'):
                raise Exception("Device did not identify the next Orchard action")
            idx = resp.next_index
            if idx >= n_actions:
                raise Exception(
                    "Device requested action index %d but only %d actions provided"
                    % (idx, n_actions))
            if idx in sent_actions:
                raise Exception("Device requested Orchard action %d twice" % idx)
            # The public action shape mirrors ZcashPCZTAction and may therefore
            # include an index.  The device controls stream order, just as it
            # does for transparent inputs and outputs above, so discard any
            # caller copy before supplying the requested index.
            action = dict(stream[idx])
            action.pop('index', None)
            resp = self.call(zcash_proto.ZcashPCZTAction(index=idx, **action))
            sent_actions.add(idx)

        if sent_actions != set(range(n_actions)):
            raise Exception("Device did not request every Orchard action")

        # RC18 defers transparent signatures until every Orchard action, digest,
        # and fee has passed. They are emitted immediately before SignedPCZT.
        transparent_sigs = []
        if isinstance(resp, zcash_proto.ZcashTransparentSigned):
            transparent_sigs = list(resp.signatures)
            resp = self.transport.read_blocking()

        if isinstance(resp, proto.Failure):
            raise Exception("Zcash signing failed: %s" % resp.message)

        if not isinstance(resp, zcash_proto.ZcashSignedPCZT):
            raise Exception("Unexpected response type: %s" % type(resp))

        # Count the transparent signatures the same way the Orchard signatures
        # are counted below. Without this, a device that skips
        # ZcashTransparentSigned entirely, or returns a short list, reaches the
        # caller as success and hands back a transaction whose transparent
        # inputs can never be spent. Checked after the Failure and response-type
        # arms above so a device-reported error still surfaces its own message.
        if len(transparent_sigs) != len(transparent_inputs):
            raise Exception(
                "Device returned %d transparent signatures for %d transparent inputs"
                % (len(transparent_sigs), len(transparent_inputs)))
        # Transparent signatures are DER ECDSA, so their length is not fixed the
        # way a 64-byte RedPallas signature is; an empty entry is still a missing
        # signature dressed up as a present one.
        for signature in transparent_sigs:
            if not signature:
                raise Exception("Device returned an empty transparent signature")

        expected_signatures = sum(1 for action in stream if action['is_spend'])
        if len(resp.signatures) != expected_signatures:
            raise Exception(
                "Device returned %d Orchard signatures for %d real spends"
                % (len(resp.signatures), expected_signatures))
        for signature in resp.signatures:
            if len(signature) != 64:
                raise Exception("Device returned an invalid RedPallas signature")

        if return_transparent_signatures:
            return resp, transparent_sigs
        return resp

    # ── Hive ────────────────────────────────────────────────────
    @expect(hive_proto.HivePublicKey)
    def hive_get_public_key(self, address_n, show_display=False, role=None):
        kwargs = dict(address_n=address_n, show_display=show_display)
        if role is not None:
            kwargs['role'] = role
        return self.call(hive_proto.HiveGetPublicKey(**kwargs))

    @expect(hive_proto.HivePublicKeys)
    def hive_get_public_keys(self, account_index=0, show_display=False):
        return self.call(
            hive_proto.HiveGetPublicKeys(account_index=account_index, show_display=show_display)
        )

    @expect(hive_proto.HiveSignedTx)
    def hive_sign_tx(self, address_n, chain_id, ref_block_num, ref_block_prefix,
                     expiration, sender, recipient, amount, decimals, asset_symbol, memo=''):
        return self.call(hive_proto.HiveSignTx(**{
            'address_n': address_n,
            'chain_id': chain_id,
            'ref_block_num': ref_block_num,
            'ref_block_prefix': ref_block_prefix,
            'expiration': expiration,
            'from': sender,
            'to': recipient,
            'amount': amount,
            'decimals': decimals,
            'asset_symbol': asset_symbol,
            'memo': memo,
        }))

    @expect(hive_proto.HiveSignedAccountCreate)
    def hive_sign_account_create(self, address_n, chain_id, ref_block_num, ref_block_prefix,
                                 expiration, creator, new_account_name, fee_amount=3000,
                                 owner_key='', active_key='', posting_key='', memo_key=''):
        return self.call(hive_proto.HiveSignAccountCreate(
            address_n=address_n,
            chain_id=chain_id,
            ref_block_num=ref_block_num,
            ref_block_prefix=ref_block_prefix,
            expiration=expiration,
            creator=creator,
            new_account_name=new_account_name,
            fee_amount=fee_amount,
            owner_key=owner_key,
            active_key=active_key,
            posting_key=posting_key,
            memo_key=memo_key,
        ))

    @expect(hive_proto.HiveSignedAccountUpdate)
    def hive_sign_account_update(self, address_n, chain_id, ref_block_num, ref_block_prefix,
                                 expiration, account,
                                 new_owner_key='', new_active_key='',
                                 new_posting_key='', new_memo_key=''):
        return self.call(hive_proto.HiveSignAccountUpdate(
            address_n=address_n,
            chain_id=chain_id,
            ref_block_num=ref_block_num,
            ref_block_prefix=ref_block_prefix,
            expiration=expiration,
            account=account,
            new_owner_key=new_owner_key,
            new_active_key=new_active_key,
            new_posting_key=new_posting_key,
            new_memo_key=new_memo_key,
        ))

    # ── Monero ──────────────────────────────────────────────────
    # address_n is m/44'/128'/account'; account and minor are subaddress
    # indices. network is a MoneroNetworkType value. Fields left as None are
    # not sent, so the firmware's defaults apply.

    def _require_monero_signing(self):
        if proto.Features.CAPABILITY_MONERO_SIGNING not in self.features.capabilities:
            raise CallException(types.Failure_UnexpectedMessage,
                                "Firmware does not advertise Monero signing")

    @field('address')
    @expect(monero_proto.MoneroAddress)
    def monero_get_address(self, address_n, network=None, account=None,
                           minor=None, show_display=False, payment_id=None):
        self._require_monero_signing()
        msg = monero_proto.MoneroGetAddress(address_n=address_n,
                                            show_display=show_display)
        if network is not None:
            msg.network_type = network
        if account is not None:
            msg.account = account
        if minor is not None:
            msg.minor = minor
        if payment_id is not None:
            msg.payment_id = payment_id
        return self.call(msg)

    @expect(monero_proto.MoneroWatchKey)
    def monero_get_watch_key(self, address_n, network=None, account=None):
        self._require_monero_signing()
        msg = monero_proto.MoneroGetWatchKey(address_n=address_n)
        if network is not None:
            msg.network_type = network
        if account is not None:
            msg.account = account
        return self.call(msg)

    # Key-image sync and transaction signing are multi-step flows; these
    # send one step each and return the device's reply unchecked, so a test
    # drives the order (and its violations) itself.

    def monero_key_image_export_init(self, **kwargs):
        self._require_monero_signing()
        return self.call(monero_proto.MoneroKeyImageExportInitRequest(**kwargs))

    def monero_key_image_sync_step(self, tdis):
        return self.call(monero_proto.MoneroKeyImageSyncStepRequest(tdis=tdis))

    def monero_key_image_sync_final(self):
        return self.call(monero_proto.MoneroKeyImageSyncFinalRequest())

    def monero_tx_init(self, address_n, tsx_data, network=None):
        self._require_monero_signing()
        msg = monero_proto.MoneroTxInitRequest(address_n=address_n,
                                               tsx_data=tsx_data)
        if network is not None:
            msg.network_type = network
        return self.call(msg)

    def monero_tx_set_input(self, src):
        return self.call(monero_proto.MoneroTxSetInputRequest(src=src))

    def monero_tx_input_vini(self, vini, vini_hmac, orig_idx):
        return self.call(monero_proto.MoneroTxInputViniRequest(
            vini=vini, vini_hmac=vini_hmac, orig_idx=orig_idx))

    def monero_tx_all_inputs_set(self):
        return self.call(monero_proto.MoneroTxAllInputsSetRequest())

    def monero_tx_set_output(self, dst, dst_hmac):
        request = monero_proto.MoneroTxSetOutputRequest(dst=dst, dst_hmac=dst_hmac)
        # The final output generates a Bulletproof+ on the device. The
        # one-step API receives no output index, so allow for it on either.
        if isinstance(self.transport, UDPTransport):
            # Leave margin above the protocol minimum of 120 seconds.
            with self.transport.minimum_read_timeout(180):
                return self.call(request)
        return self.call(request)

    def monero_tx_all_out_set(self):
        return self.call(monero_proto.MoneroTxAllOutSetRequest())

    def monero_tx_sign_input(self, src, vini, vini_hmac, pseudo_out,
                             pseudo_out_hmac, orig_idx):
        return self.call(monero_proto.MoneroTxSignInputRequest(
            src=src, vini=vini, vini_hmac=vini_hmac, pseudo_out=pseudo_out,
            pseudo_out_hmac=pseudo_out_hmac, orig_idx=orig_idx))

    def monero_tx_final(self):
        return self.call(monero_proto.MoneroTxFinalRequest())

class KeepKeyClient(ProtocolMixin, TextUIMixin, BaseClient):
    pass

class KeepKeyClientVerbose(ProtocolMixin, TextUIMixin, DebugWireMixin, BaseClient):
    pass

class KeepKeyDebuglinkClient(ProtocolMixin, DebugLinkMixin, BaseClient):
    pass

class KeepKeyDebuglinkClientVerbose(ProtocolMixin, DebugLinkMixin, DebugWireMixin, BaseClient):
    pass
