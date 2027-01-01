# This file is part of the TREZOR project.
#
# Copyright (C) 2022 markrypto
# Copyright (C) 2012-2016 Marek Palatinus <slush@satoshilabs.com>
# Copyright (C) 2012-2016 Pavol Rusnak <stick@satoshilabs.com>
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

from __future__ import print_function

import contextlib
import unittest
import config
import time
import os
import semver

import oled_text

from google.protobuf.message import EncodeError
from keepkeylib.client import KeepKeyClient, KeepKeyDebuglinkClient, KeepKeyDebuglinkClientVerbose
from keepkeylib.transport_udp import EmulatorNotResponding
from keepkeylib import messages_pb2
from keepkeylib import tx_api

TX_FIXTURE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              'txcache')
tx_api.configure_offline_fixtures(TX_FIXTURE_DIR)
VERBOSE = False


def reset_screenshot_capture(client):
    """Start a fresh evidence sequence after fixture-only device setup.

    KeepKeyTest.setUp() wipes the device and the setup_mnemonic_* helpers load
    a public test seed. Those confirmations are prerequisites, not evidence
    for the test that follows. Leaving them in the per-test directory allowed
    a Wipe/import/lock frame to satisfy an unrelated OLED requirement.
    """
    if os.environ.get('KEEPKEY_SCREENSHOT') != '1':
        return
    screenshot_dir = getattr(client, 'screenshot_dir', None)
    if not screenshot_dir:
        raise RuntimeError('screenshot capture has no per-test directory')
    os.makedirs(screenshot_dir, exist_ok=True)
    for name in os.listdir(screenshot_dir):
        if (name.startswith('btn') and name.endswith('.png') and
                len(name) == len('btn00000.png')) or name == 'frames.json':
            os.unlink(os.path.join(screenshot_dir, name))
    client.screenshot_id = 0

# Firmware before this release does not report Features.capabilities; there,
# version gates alone decide.
CAPABILITIES_SINCE = "7.15.0"


def capability_names(features):
    """Features.capabilities as names such as 'permit2-review', or None for
    firmware that predates the list."""
    version = semver.VersionInfo.parse("%s.%s.%s" % (
        features.major_version, features.minor_version, features.patch_version))
    if version < semver.VersionInfo.parse(CAPABILITIES_SINCE):
        return None
    enum = messages_pb2.Features.Capability
    return set(enum.Name(value)[len("CAPABILITY_"):].lower().replace("_", "-")
               for value in features.capabilities)


_DEVICE_CAPABILITIES = []


def _device_features():
    """(capabilities, version) of the connected firmware, read once; either
    is None when unknown."""
    if not _DEVICE_CAPABILITIES:
        names = version = None
        try:
            client = KeepKeyClient(config.TRANSPORT(
                *config.TRANSPORT_ARGS, **config.TRANSPORT_KWARGS))
            try:
                client.init_device()
                features = client.features
                names = capability_names(features)
                version = semver.VersionInfo.parse("%s.%s.%s" % (
                    features.major_version, features.minor_version,
                    features.patch_version))
            finally:
                client.close()
        except EmulatorNotResponding:
            raise  # a crashed emulator is an error, not "no device"
        except Exception:
            names = version = None  # no device: nothing to gate on
        _DEVICE_CAPABILITIES.append((names, version))
    return _DEVICE_CAPABILITIES[0]


def device_capabilities():
    """For host-side tests: the connected firmware's capabilities, read once,
    or None when the firmware predates the list or no device is attached."""
    return _device_features()[0]


def device_firmware_version():
    """For host-side tests: the connected firmware's version, or None when no
    device is attached."""
    return _device_features()[1]


class KeepKeyTest(unittest.TestCase):
    def setUp(self):
        transport = config.TRANSPORT(*config.TRANSPORT_ARGS, **config.TRANSPORT_KWARGS)
        if hasattr(config, 'DEBUG_TRANSPORT'):
            debug_transport = config.DEBUG_TRANSPORT(*config.DEBUG_TRANSPORT_ARGS, **config.DEBUG_TRANSPORT_KWARGS)
            if VERBOSE:
                self.client = KeepKeyDebuglinkClientVerbose(transport)
            else:
                self.client = KeepKeyDebuglinkClient(transport)
            self.client.set_debuglink(debug_transport)
        else:
            self.client = KeepKeyClient(transport)
        # A cleanup, not tearDown: it also runs when setUp skips or fails,
        # which otherwise leaks both UDP sockets (select() breaks past 1024).
        self.addCleanup(lambda: self.client.close())
        self.client.set_tx_api(tx_api.TxApiBitcoin)

        # Per-test screenshot directory (unittest runner — conftest.py handles pytest)
        if os.environ.get('KEEPKEY_SCREENSHOT') == '1':
            test_id = self.id()
            parts = test_id.split('.')
            test_name = parts[-1] if parts else 'unknown'
            mod = 'unknown'
            for p in parts:
                if p.startswith('test_msg_') or p.startswith('test_sign_') or p.startswith('test_verify_'):
                    mod = p.replace('test_', '', 1)
                    break
            sdir = os.path.join(os.environ.get('SCREENSHOT_DIR', 'screenshots'), mod, test_name)
            os.makedirs(sdir, exist_ok=True)
            self.client.screenshot_dir = sdir
            self.client.screenshot_id = 0

        #                     1      2     3    4      5      6      7     8      9    10    11    12
        self.mnemonic12 = 'alcohol woman abuse must during monitor noble actual mixed trade anger aisle'
        self.mnemonic18 = 'owner little vague addict embark decide pink prosper true fork panda embody mixture exchange choose canoe electric jewel'
        self.mnemonic24 = 'dignity pass list indicate nasty swamp pool script soccer toe leaf photo multiply desk host tomato cradle drill spread actor shine dismiss champion exotic'
        self.mnemonic20007 = 'fix spot clown mobile oven eagle pond arrest opera buyer muffin myself'
        self.mnemonic_all = ' '.join(['all'] * 12)
        self.mnemonic_abandon = ' '.join(['abandon'] * 11) + ' about'

        self.pin4 = '1234'
        self.pin6 = '789456'
        self.pin8 = '45678978'

        self.client.wipe_device()
        reset_screenshot_capture(self.client)

        if VERBOSE:
            print("Setup finished")
            print("--------------")

    def _drop_setup_screenshots(self):
        # Discard wipe/load "setUp noise" frames so they can't be picked as a
        # test's representative OLED image. No-op without a debuglink client.
        fn = getattr(self.client, 'reset_screenshots', None)
        if fn:
            fn()

    def setup_mnemonic_allallall(self):
        self.client.load_device_by_mnemonic(mnemonic=self.mnemonic_all, pin='', passphrase_protection=False, label='test', language='english')
        reset_screenshot_capture(self.client)

    def setup_mnemonic_abandon(self):
        self.client.load_device_by_mnemonic(mnemonic=self.mnemonic_abandon, pin='', passphrase_protection=False, label='test', language='english')
        reset_screenshot_capture(self.client)

    def setup_mnemonic_nopin_nopassphrase(self):
        self.client.load_device_by_mnemonic(mnemonic=self.mnemonic12, pin='', passphrase_protection=False, label='test', language='english')
        reset_screenshot_capture(self.client)

    def setup_mnemonic_vuln20007(self):
        self.client.load_device_by_mnemonic(mnemonic=self.mnemonic20007, pin='', passphrase_protection=False, label='test', language='english')
        reset_screenshot_capture(self.client)

    def setup_mnemonic_pin_nopassphrase(self):
        self.client.load_device_by_mnemonic(mnemonic=self.mnemonic12, pin=self.pin4, passphrase_protection=False, label='test', language='english')
        reset_screenshot_capture(self.client)

    def setup_mnemonic_pin_passphrase(self):
        self.client.load_device_by_mnemonic(mnemonic=self.mnemonic12, pin=self.pin4, passphrase_protection=True, label='test', language='english')
        reset_screenshot_capture(self.client)

    def assert_shows_address(self, call, expected):
        """Run `call`, a show_display request, and assert one of the screens
        it confirms shows ALL of `expected` -- a known vector or the
        show_display=False response, never the value under test. Returns
        what `call` returns. Only where neither exists may `expected` be a
        function of that result.

        Before 7.14.3 DebugLinkState was built in the shared response arena
        (fixed in 7.14.3 and 7.15), so reading the screen during the confirm
        wiped a response already built. There `call` runs unwatched and
        nothing is asserted."""
        # Cached Features, not firmware_at_least(): its Initialize would break
        # a caller's set_expected_responses().
        features = self.client.features
        if (features.major_version, features.minor_version,
                features.patch_version) < (7, 14, 3):
            return call()
        screens = []
        press = self.client.callback_ButtonRequest
        nested = 'callback_ButtonRequest' in vars(self.client)

        def capture(msg):
            screens.append(self.client._read_oled_after_settle())
            return press(msg)

        self.client.callback_ButtonRequest = capture
        try:
            result = call()
        finally:
            if nested:  # an enclosing check is capturing too
                self.client.callback_ButtonRequest = press
            else:
                del self.client.callback_ButtonRequest
        if callable(expected):
            expected = expected(result)
        self.assertTrue(
            any(oled_text.shows_address(s, expected) for s in screens),
            "none of %d screens shows all of %r" % (len(screens), expected))
        return result

    def assertEqual(self, lhs, rhs):
        if type(lhs) == type(b'') and type(rhs) == type(''):
            super(KeepKeyTest, self).assertEqual(lhs, rhs.encode('utf-8'))
        else:
            super(KeepKeyTest, self).assertEqual(lhs, rhs)

    def assertEndsWith(self, s, suffix):
        self.assertTrue(s.endswith(suffix), "'{}'.endswith('{}')".format(s, suffix))

    def firmware_version(self):
        self.client.init_device()
        features = self.client.features
        version = "%s.%s.%s" % (features.major_version, features.minor_version, features.patch_version)
        return semver.VersionInfo.parse(version)

    def firmware_at_least(self, ver_required):
        """Return whether the connected firmware includes a versioned feature."""
        return self.firmware_version() >= semver.VersionInfo.parse(ver_required)

    def requires_firmware(self, ver_required):
        version = self.firmware_version()
        if version < semver.VersionInfo.parse(ver_required):
            self.skipTest("Firmware version " + ver_required + " or higher is required to run this test")

    def advertised_coin_names(self):
        table = self.client.call(messages_pb2.GetCoinTable())
        self.assertGreater(table.chunk_size, 0)
        names = set()
        for start in range(0, table.num_coins, table.chunk_size):
            end = min(start + table.chunk_size, table.num_coins)
            chunk = self.client.call(messages_pb2.GetCoinTable(start=start, end=end))
            names.update(coin.coin_name for coin in chunk.table)
        return names

    def requires_eos(self):
        if "EOS" not in self.advertised_coin_names():
            self.skipTest("Firmware does not advertise native EOS")

    def advertises_groestlcoin(self):
        """Read both networks from the full coin table during 7.17 staging."""
        networks = {"Groestlcoin", "GRS Testnet"}
        found = self.advertised_coin_names() & networks
        if found == networks:
            return True
        self.assertFalse(found, "Groestlcoin mainnet and testnet must retire together")
        return False

    def requires_groestlcoin(self):
        self.requires_fullFeature()
        self.requires_firmware_below("7.17.0")
        if self.firmware_at_least("7.16.0") and not self.advertises_groestlcoin():
            self.skipTest("Groestlcoin retired on this staging build")

    def requires_firmware_below(self, ver_limit):
        """Skip on firmware at or above ver_limit: for behaviour a later
        release deliberately removes, so the test pins the release it is
        about rather than going red when the behaviour is retired."""
        if self.firmware_version() >= semver.VersionInfo.parse(ver_limit):
            self.skipTest("Behaviour retired in firmware " + ver_limit)

    def firmware_capabilities(self):
        """The capabilities the connected firmware reports, as names such as
        'permit2-review', or None for firmware that predates the list."""
        self.client.init_device()
        return capability_names(self.client.features)

    def requires_release_capability(self, capability):
        """Skip unless the firmware reports `capability`.

        Two levels, so every firmware passes: version first (firmware before
        CAPABILITIES_SINCE reports no list, and the test's version gates
        decide), then the firmware's own Features.capabilities, which tells
        apart builds of the same version such as staged release blocks.
        """
        enum = messages_pb2.Features.Capability
        # A misspelt name must fail loudly, never skip quietly.
        enum.Value("CAPABILITY_" + capability.upper().replace("-", "_"))
        reported = self.firmware_capabilities()
        if reported is not None and capability not in reported:
            self.skipTest(
                "Staged release tree does not yet provide capability: " +
                capability)

    def requires_capability_absent(self, capability):
        """Skip when the firmware reports `capability`: for a refusal that
        the capability's behaviour replaces within the same version."""
        enum = messages_pb2.Features.Capability
        enum.Value("CAPABILITY_" + capability.upper().replace("-", "_"))
        reported = self.firmware_capabilities()
        if reported is not None and capability in reported:
            self.skipTest("Firmware provides capability: " + capability)

    @contextlib.contextmanager
    def declining_unverified(self):
        """Say no on the "NOT VERIFIED" warning and yes everywhere else.
        Firmware without unverified-tx-confirm never shows it and refuses by
        itself."""
        debug = self.client.debug
        press = debug.press_button
        debug.press_button = lambda yes: press(
            yes and not debug.read_confirm_text()[0].startswith("NOT VERIFIED"))
        try:
            yield
        finally:
            debug.press_button = press

    def requires_taproot(self):
        """Skip unless the firmware reports taproot support.

        Gates on the device flag rather than a version, so a build without
        taproot skips instead of failing.
        """
        self.client.init_device()
        if not getattr(self.client.features, 'supports_taproot', False):
            self.skipTest("Firmware does not report supports_taproot")

    def requires_dice_modes(self):
        """Skip unless the firmware reports the verifiable dice modes.

        A capability, not a version. Firmware without the unit skips the
        unknown ResetDevice.dice_only field and runs the older ceremony, so a
        version gate would fail these tests red on such a build -- and a host
        must refuse to offer the modes on exactly this same signal, because
        that older firmware would derive a different wallet without complaint.
        """
        self.client.init_device()
        if not getattr(self.client.features, 'supports_dice_modes', False):
            self.skipTest("Firmware does not report supports_dice_modes")

    def requires_solana_lut_attestation(self):
        """Skip unless firmware authenticates and presents resolved LUT data.

        The Solana wire fields are shared across releases, so their presence in
        generated Python bindings does not prove the connected firmware trusts
        or displays them. Gate the provider-attestation tests on the device's
        explicit capability instead of treating every 7.15 build as identical.
        """
        self.requires_release_capability('solana-lut-attestation')
        self.client.init_device()
        if not getattr(self.client.features,
                       'supports_solana_lut_attestation', False):
            self.skipTest(
                "Firmware does not report supports_solana_lut_attestation")

    def requires_structured_eip712(self):
        """Skip unless the FIRMWARE drives the structured EIP-712 walk.

        requires_message() cannot answer this. It asks whether
        python-keepkey's own bindings define a message, which is a property of
        the pinned submodule and not of the firmware under test -- so it passes
        on every branch regardless, and a branch without eip712_stream.c fails
        these tests as though the feature were broken rather than absent.

        Probes the device instead: firmware that does not implement the walk
        answers the opening message with Failure_UnexpectedMessage. A firmware
        that DOES implement it answers with a struct request, and we cancel.
        Anything else is left to fail the test, because "the feature is present
        but misbehaving" must never be mistaken for "the feature is absent".
        """
        from keepkeylib import messages_ethereum_pb2 as _eth
        from keepkeylib import messages_pb2 as _proto
        from keepkeylib import types_pb2 as _types

        probe = _eth.EthereumSignTypedData()
        for n in (0x8000002C, 0x8000003C, 0x80000000, 0, 0):
            probe.address_n.append(n)
        probe.primary_type = "EIP712Domain"
        probe.metamask_v4_compat = True

        resp = self.client.call_raw(probe)
        if isinstance(resp, _proto.Failure):
            self.client.init_device()
            if resp.code == _types.Failure_UnexpectedMessage:
                self.skipTest(
                    "Firmware does not implement structured EIP-712 "
                    "(EthereumSignTypedData is not handled)")
            # Any other Failure is a real problem; let the test run and report it.
            return
        # Feature is present -- put the device back before the test starts.
        self.client.call_raw(_proto.Cancel())
        self.client.init_device()

    def requires_message(self, msg_name):
        """Skip if firmware does not handle this message type.
        Use alongside requires_firmware for per-feature gating:
          self.requires_firmware("7.14.0")
          self.requires_message("ZcashGetOrchardFVK")
        """
        # Check all pb2 modules — message classes live in chain-specific pb2 files,
        # not just messages_pb2 (which only has the MessageType enum values).
        import keepkeylib
        proto = None
        for mod_name in dir(keepkeylib):
            if mod_name.endswith('_pb2'):
                mod = getattr(keepkeylib, mod_name, None)
                if mod and hasattr(mod, msg_name):
                    proto = mod
                    break
        if proto is None:
            # Fallback: try importing chain-specific modules directly
            for suffix in ['solana', 'tron', 'ton', 'zcash', 'ethereum', '']:
                try:
                    mod_path = 'messages_%s_pb2' % suffix if suffix else 'messages_pb2'
                    mod = __import__('keepkeylib.%s' % mod_path, fromlist=[msg_name])
                    if hasattr(mod, msg_name):
                        proto = mod
                        break
                except ImportError:
                    continue
        if proto is None or not hasattr(proto, msg_name):
            self.skipTest("%s proto message not available" % msg_name)
        # Send a minimal probe -- if firmware returns Failure_UnexpectedMessage, skip.
        from keepkeylib import messages_pb2 as base_proto
        msg = getattr(proto, msg_name)()
        try:
            # An empty probe cannot be serialized for messages with `required`
            # fields (e.g. GetBip85Mnemonic word_count/index). That is a
            # client-side limitation, NOT a firmware-support signal: the proto
            # class exists and requires_firmware already gates the version, so
            # let the real test exercise it rather than skipping.
            msg.SerializeToString()
        except EncodeError:
            return
        try:
            resp = self.client.call_raw(msg)
            if hasattr(resp, 'code') and resp.code == 1:  # Failure_UnexpectedMessage
                self.skipTest("%s not supported by this firmware build" % msg_name)
            # Re-init device state after probe (some messages may have changed state)
            self.client.call_raw(base_proto.Initialize())
        except EmulatorNotResponding:
            raise  # a dead emulator is an error, never a skip
        except unittest.SkipTest:
            raise
        except Exception:
            self.skipTest("%s not supported by this firmware build" % msg_name)

    def requires_fullFeature(self):
      if self.client.features.firmware_variant == "KeepKeyBTC" or \
            self.client.features.firmware_variant == "EmulatorBTC":
        self.skipTest("Full feature firmware required to run this test")

    def requires_bitcoinOnly(self):
      """Inverse of requires_fullFeature(): skip unless this IS the
      bitcoin-only product.

      Usable since the firmware learned to report the variant honestly --
      variant_getName() used to answer "Emulator" for both products, so a
      bitcoin-only emulator was indistinguishable from a full one and this
      guard could not be written.
      """
      if self.client.features.firmware_variant not in ("KeepKeyBTC",
                                                       "EmulatorBTC"):
        self.skipTest("Bitcoin-only firmware required to run this test")
