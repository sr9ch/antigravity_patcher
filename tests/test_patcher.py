#!/usr/bin/env python3
"""Юнит-тесты для agy_region_fix (без записи в реальный бинарник)."""

import os
import plistlib
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agy_region_fix as fix  # noqa: E402


CLI_SIG = (
    b"\x48\x85\xc9\x0f\x84\x11\x22\x33\x44"
    b"\x80\x79\x08\x00\x0f\x85\x55\x66\x77\x88"
    b"\x48\x89\xc8\x90\xe8\x99\xaa\xbb\xcc"
    b"\x48\x89\x84\x24\xe0\x00\x00\x00"
    b"\x48\x89\x9c\x24\xe8\x00\x00\x00"
    b"\x48\x89\x8c\x24\xf0\x00\x00\x00"
)

HUB_SIG = (
    b"\x80\x78\x08\x00\x74\x0a"
    b"\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
    b"\x48\x8b\x54\x24\x78\x48\x89\x50\x68"
)

# 1.5.25 / language_server 2.38: смещение стека сдвинулось на +8.
HUB_SIG_238 = (
    b"\x80\x78\x08\x00\x74\x0a"
    b"\x48\x8b\x54\x24\x78\x48\x89\x50\x60"
    b"\x48\x8b\x94\x24\x80\x00\x00\x00\x48\x89\x50\x68"
)

# 1.5.31 / language_server 2.40: [rsp+0x88] через SIB disp32.
HUB_SIG_31 = (
    b"\x80\x78\x08\x00\x74\x3e"
    b"\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60"
    b"\x48\x8b\x94\x24\x90\x00\x00\x00\x48\x89\x50\x68"
)

# 1.5.31: после mov rax,rcx пропал NOP-выравниватель перед call.
CLI_SIG_31 = (
    b"\x48\x85\xc9\x0f\x84\x11\x22\x33\x44"
    b"\x80\x79\x08\x00\x0f\x85\x55\x66\x77\x88"
    b"\x48\x89\xc8\xe8\x99\xaa\xbb\xcc"
)

# 1.6.6: компилятор вставил NOP 66 90 между cmp и je.
HUB_SIG_166 = (
    b"\x80\x78\x08\x00\x66\x90\x74\x47"
    b"\x48\x8b\x94\x24\x98\x00\x00\x00\x48\x89\x50\x60"
    b"\x48\x8b\x94\x24\xa0\x00\x00\x00\x48\x89\x50\x68"
)

ARM_CLI_31 = bytes.fromhex("03204039630f0037fabb40f9400340f900003fd6")
ARM_HUB_31 = bytes.fromhex("64204039a4010036e49749a9641406a9")

# 1.6.6: у arm64 сдвинулись смещения стека у ldr x26 и ldp x4,x5.
ARM_CLI_166 = bytes.fromhex("03204039630f0037fab740f9400340f900003fd6")
ARM_HUB_166 = bytes.fromhex("64204039a4010036e4974aa9641406a9")


def gate_states(data: bytes):
    return fix.scan_gates(data, ((0, len(data)),), fix.GATES)


class GateScanTests(unittest.TestCase):
    def test_original_both_found(self):
        data = b"\x00" * 32 + CLI_SIG + b"\x00" * 32 + HUB_SIG + b"\x00" * 32
        states = {s.gate.key: s for s in gate_states(data)}
        self.assertEqual(states["cli"].state, "original")
        self.assertEqual(states["hub"].state, "original")
        self.assertEqual(states["cli"].offset, 32)
        self.assertEqual(states["hub"].offset, 32 + len(CLI_SIG) + 32)

    def test_apply_makes_patched_and_idempotent(self):
        data = bytearray(b"\x00" * 8 + CLI_SIG + b"\x00" * 8 + HUB_SIG + b"\x00" * 8)
        states = gate_states(bytes(data))
        changed = fix.apply_gates(data, states)
        self.assertEqual({s.gate.key for s in changed}, {"cli", "hub"})

        after = {s.gate.key: s for s in gate_states(bytes(data))}
        self.assertEqual(after["cli"].state, "patched")
        self.assertEqual(after["hub"].state, "patched")

        # повторное применение ничего не меняет
        self.assertEqual(fix.apply_gates(data, gate_states(bytes(data))), [])

    def test_hub_matches_old_and_new_stack_layouts(self):
        for sig in (HUB_SIG, HUB_SIG_238):
            data = b"\x00" * 16 + sig + b"\x00" * 16
            states = {s.gate.key: s for s in gate_states(data)}
            self.assertEqual(states["hub"].state, "original")

            buf = bytearray(data)
            changed = fix.apply_gates(buf, list(states.values()))
            self.assertEqual([c.gate.key for c in changed], ["hub"])
            after = {s.gate.key: s for s in gate_states(bytes(buf))}
            self.assertEqual(after["hub"].state, "patched")

    def test_cli_without_nop_is_patched(self):
        data = b"\x00" * 8 + CLI_SIG_31 + b"\x00" * 8
        states = {s.gate.key: s for s in gate_states(data)}
        self.assertEqual(states["cli"].state, "original")

        buf = bytearray(data)
        changed = fix.apply_gates(buf, list(states.values()))
        self.assertEqual([c.gate.key for c in changed], ["cli"])
        after = {s.gate.key: s for s in gate_states(bytes(buf))}
        self.assertEqual(after["cli"].state, "patched")

    def test_hub_sib_layout_is_patched(self):
        data = b"\x00" * 16 + HUB_SIG_31 + b"\x00" * 16
        states = {s.gate.key: s for s in gate_states(data)}
        self.assertEqual(states["hub"].state, "original")

        buf = bytearray(data)
        changed = fix.apply_gates(buf, list(states.values()))
        self.assertEqual([c.gate.key for c in changed], ["hub"])
        after = {s.gate.key: s for s in gate_states(bytes(buf))}
        self.assertEqual(after["hub"].state, "patched")

    def test_hub_166_nop_layout_is_patched(self):
        data = b"\x00" * 16 + HUB_SIG_166 + b"\x00" * 16
        states = {s.gate.key: s for s in gate_states(data)}
        self.assertEqual(states["hub-166"].state, "original")
        self.assertEqual(states["hub"].state, "absent")

        buf = bytearray(data)
        changed = fix.apply_gates(buf, list(states.values()))
        self.assertEqual([c.gate.key for c in changed], ["hub-166"])
        after = {s.gate.key: s for s in gate_states(bytes(buf))}
        self.assertEqual(after["hub-166"].state, "patched")
        self.assertEqual(after["hub"].state, "absent")

    def test_ambiguous_signature_rejected(self):
        data = b"\x00" * 4 + CLI_SIG + b"\x00" * 4 + CLI_SIG
        states = {s.gate.key: s for s in gate_states(data)}
        self.assertEqual(states["cli"].state, "ambiguous")

    def test_mixed_signature_rejected(self):
        patched_cli = CLI_SIG.replace(b"\x80\x79\x08\x00", b"\x48\x85\xc9\x90")
        data = CLI_SIG + patched_cli
        states = {s.gate.key: s for s in gate_states(data)}
        self.assertEqual(states["cli"].state, "mixed")

    def test_patched_bytes_are_expected(self):
        data = bytearray(b"\x00" * 8 + CLI_SIG)
        fix.apply_gates(data, gate_states(bytes(data)))
        at = 8 + 9
        self.assertEqual(bytes(data[at:at + 4]), b"\x48\x85\xc9\x90")

    def test_unknown_binary_has_no_gates(self):
        states = gate_states(b"\x90" * 4096)
        self.assertTrue(all(s.state == "absent" for s in states))

    def test_inspection_overall_cli_only_is_incomplete(self):
        def gate(key, state="original"):
            g = type("Gate", (), {"key": key})()
            return type("GateState", (), {"gate": g, "state": state})()

        def insp(*states):
            return fix.Inspection(Path("x"), b"", object(), "test", list(states), "0")

        self.assertEqual(insp(gate("cli")).overall, "incomplete")
        self.assertEqual(insp(gate("cli"), gate("hub-166")).overall, "original")
        self.assertEqual(insp(gate("cli"), gate("hub-166", "patched")).overall, "partial")
        # App language_server: только hub-гейт, CLI-гейта нет
        self.assertEqual(insp(gate("hub", "patched")).overall, "patched")
        self.assertEqual(insp(gate("hub")).overall, "original")
        self.assertEqual(insp(gate("hub-166")).overall, "original")

    def test_elf_parser_rejects_non_elf(self):
        with self.assertRaises(fix.UnsupportedBinary):
            fix.parse_elf(b"not an elf" + b"\x00" * 100)

    def test_parser_on_real_binary_if_present(self):
        """Разбор настоящего agy, если он есть в системе (иначе тест пропускается)."""
        candidates = [shutil.which("agy"), str(Path.home() / ".local/bin/agy"),
                      str(Path.home() / ".gemini/bin/agy")]
        existing = [Path(p) for p in candidates if p and Path(p).is_file()]
        if not existing:
            self.skipTest("agy не установлен")
        info = fix.parse_binary(existing[0].read_bytes())
        self.assertIn(info.kind, ("elf", "macho"))
        self.assertTrue(info.arch)
        self.assertTrue(all(s.ranges for s in info.slices))


class SafetyTests(unittest.TestCase):
    def test_hash_detects_change(self):
        a = b"a" * 100
        b = b"a" * 99 + b"b"
        self.assertNotEqual(fix.sha256_bytes(a), fix.sha256_bytes(b))

    def test_state_dir_is_writable(self):
        d = fix.state_dir()
        self.assertTrue(d.is_dir())
        self.assertTrue(os.access(d, os.W_OK))


# --------------------------------------------------------------------------
# Mach-O (macOS) — синтетические бинарники, без реального Mac
# --------------------------------------------------------------------------

CPU_X64 = 0x01000007
CPU_ARM64 = 0x0100000C
SIG_OFF = 104  # 32 (header) + 72 (LC_SEGMENT_64)


def macho_thin(cputype: int, payload: bytes) -> bytes:
    size = SIG_OFF + len(payload)
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, cputype, 3, 2, 1, 72, 0, 0)
    seg = struct.pack(
        "<II16sQQQQiiII",
        0x19, 72, b"__TEXT".ljust(16, b"\x00"),
        0x100000000, size, 0, size, 5, 5, 0, 0,
    )
    return header + seg + payload


def macho_fat(entries) -> bytes:
    n = len(entries)
    base = 8 + 20 * n
    chunks, metas, cur = [], [], base
    for cpu, blob in entries:
        pad = (-cur) % 0x1000
        chunks.append(b"\x00" * pad + blob)
        cur += pad
        metas.append((cpu, cur, len(blob)))
        cur += len(blob)
    out = bytearray(struct.pack(">II", 0xCAFEBABE, n))
    for cpu, off, size in metas:
        out += struct.pack(">IIIII", cpu, 3, off, size, 12)
    out += b"".join(chunks)
    return bytes(out)


ARM_CLI_ORIG = (
    b"\x02\x20\x40\x39" b"\x02\x00\x02\x37" b"\x00\x00\x00" b"\x94"
    b"\xe0\x87\x0e\xa9\xe2\x8f\x0f\xa9\xe4\x97\x10\xa9\xe6\x9f\x11\xa9"
)
# cbnz x1 ; cbz x0 — обязательный контекст перед arm64-гейтом CLI
ARM_CLI_CONTEXT = b"\x01\x00\x00\xb5" b"\x00\x00\x00\xb4"
ARM_CLI_FULL = ARM_CLI_CONTEXT + ARM_CLI_ORIG


class MachOTests(unittest.TestCase):
    def test_parse_thin_x64(self):
        blob = macho_thin(CPU_X64, CLI_SIG)
        info = fix.parse_binary(blob)
        self.assertEqual(info.kind, "macho")
        self.assertEqual(info.arch, "x64")
        self.assertEqual(info.slices[0].ranges, ((0, len(blob)),))

    def test_thin_x64_gate_roundtrip(self):
        blob = macho_thin(CPU_X64, b"\x90" * 16 + CLI_SIG)
        states = fix.scan_binary(fix.parse_binary(blob), blob)
        self.assertEqual(states[0].state, "original")
        self.assertEqual(states[0].offset, SIG_OFF + 16)

        data = bytearray(blob)
        fix.apply_gates(data, states)
        after = fix.scan_binary(fix.parse_binary(bytes(data)), bytes(data))
        self.assertEqual(after[0].state, "patched")

    def test_thin_arm64_gate_roundtrip(self):
        blob = macho_thin(CPU_ARM64, b"\x00" * 8 + ARM_CLI_FULL)
        states = fix.scan_binary(fix.parse_binary(blob), blob)
        self.assertEqual(states[0].gate.key, "cli-arm64")
        self.assertEqual(states[0].state, "original")

        data = bytearray(blob)
        fix.apply_gates(data, states)
        after = fix.scan_binary(fix.parse_binary(bytes(data)), bytes(data))
        self.assertEqual(after[0].state, "patched")

    def test_arm64_1531_gates_roundtrip(self):
        blob = macho_thin(CPU_ARM64, b"\x00" * 8 + ARM_CLI_31 + b"\x00" * 8 + ARM_HUB_31)
        info = fix.parse_binary(blob)
        states = fix.scan_binary(info, blob)
        found = {s.gate.key: s.state for s in states if s.state != "absent"}
        self.assertEqual(found, {"cli-arm64-31": "original", "hub-arm64-31": "original"})

        buf = bytearray(blob)
        changed = fix.apply_gates(buf, states)
        self.assertEqual({c.gate.key for c in changed}, {"cli-arm64-31", "hub-arm64-31"})
        after = {s.gate.key: s.state for s in fix.scan_binary(info, bytes(buf)) if s.state != "absent"}
        self.assertEqual(after, {"cli-arm64-31": "patched", "hub-arm64-31": "patched"})

    def test_arm64_166_gates_roundtrip(self):
        blob = macho_thin(CPU_ARM64, b"\x00" * 8 + ARM_CLI_166 + b"\x00" * 8 + ARM_HUB_166)
        info = fix.parse_binary(blob)
        states = fix.scan_binary(info, blob)
        found = {s.gate.key: s.state for s in states if s.state != "absent"}
        self.assertEqual(found, {"cli-arm64-31": "original", "hub-arm64-31": "original"})

        buf = bytearray(blob)
        changed = fix.apply_gates(buf, states)
        self.assertEqual({c.gate.key for c in changed}, {"cli-arm64-31", "hub-arm64-31"})
        after = {s.gate.key: s.state for s in fix.scan_binary(info, bytes(buf)) if s.state != "absent"}
        self.assertEqual(after, {"cli-arm64-31": "patched", "hub-arm64-31": "patched"})

    def test_arm64_gate_requires_pointer_checks(self):
        # без контекста (cbnz x1; cbz x0) сигнатура игнорируется
        blob = macho_thin(CPU_ARM64, b"\x00" * 8 + ARM_CLI_ORIG)
        states = fix.scan_binary(fix.parse_binary(blob), blob)
        self.assertEqual(states[0].state, "absent")

        blob = macho_thin(CPU_ARM64, b"\x00" * 8 + ARM_CLI_FULL)
        states = fix.scan_binary(fix.parse_binary(blob), blob)
        self.assertEqual(states[0].state, "original")

    def test_arm64_context_predicate(self):
        data = ARM_CLI_CONTEXT + ARM_CLI_ORIG
        self.assertTrue(fix._cli_arm64_context(data, 8))
        self.assertFalse(fix._cli_arm64_context(data, 0))
        self.assertFalse(fix._cli_arm64_context(ARM_CLI_ORIG, 8))

    def test_universal_patches_both_slices(self):
        x64 = macho_thin(CPU_X64, b"\x90" * 8 + CLI_SIG)
        arm = macho_thin(CPU_ARM64, b"\x00" * 8 + ARM_CLI_FULL + HUB_SIG)
        blob = macho_fat([(CPU_X64, x64), (CPU_ARM64, arm)])

        info = fix.parse_binary(blob)
        self.assertEqual(info.arch, "universal(x64+arm64)")

        states = fix.scan_binary(info, blob)
        keys = {s.gate.key for s in states if s.state == "original"}
        # x64-слайс: cli + hub; arm64-слайс: cli-arm64
        self.assertIn("cli", keys)
        self.assertIn("cli-arm64", keys)

        data = bytearray(blob)
        fix.apply_gates(data, states)
        after = fix.scan_binary(fix.parse_binary(bytes(data)), bytes(data))
        self.assertTrue(after)
        self.assertTrue(all(s.state == "patched" for s in after if s.state != "absent"))

    def test_fat_offsets_are_absolute(self):
        x64 = macho_thin(CPU_X64, CLI_SIG)
        blob = macho_fat([(CPU_X64, x64)])
        info = fix.parse_binary(blob)
        states = fix.scan_binary(info, blob)
        self.assertGreater(states[0].offset or 0, 0x1000)

    def test_unknown_container_rejected(self):
        with self.assertRaises(fix.UnsupportedBinary):
            fix.parse_binary(b"PK\x03\x04" + b"\x00" * 200)


class MacBundleTests(unittest.TestCase):
    """Снапшот и восстановление подписи .app (codesign на Linux не вызывается)."""

    def _make_app(self, root):
        import plistlib
        app = Path(root) / "Fake.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        (app / "Contents" / "_CodeSignature").mkdir()
        (app / "Contents" / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleExecutable": "fake"}))
        (app / "Contents" / "MacOS" / "fake").write_bytes(b"ORIGINAL-EXECUTABLE")
        (app / "Contents" / "CodeResources").write_bytes(b"orig-resources")
        (app / "Contents" / "_CodeSignature" / "CodeResources").write_bytes(b"orig-signature")
        return app

    def test_bundle_main_executable(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            main = fix._bundle_main_executable(app)
            self.assertIsNotNone(main)
            self.assertEqual(main.name, "fake")

    def test_snapshot_and_restore(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            store = fix.snapshot_bundle_signature(app)
            self.assertIsNotNone(store)
            self.assertTrue((store / "manifest.json").is_file())

            (app / "Contents" / "MacOS" / "fake").write_bytes(b"PATCHED")
            (app / "Contents" / "CodeResources").write_bytes(b"new")
            self.assertTrue(fix.restore_bundle_signature(app))
            self.assertEqual((app / "Contents" / "MacOS" / "fake").read_bytes(),
                             b"ORIGINAL-EXECUTABLE")
            self.assertEqual((app / "Contents" / "CodeResources").read_bytes(),
                             b"orig-resources")

    def test_snapshot_is_idempotent(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            first = fix.snapshot_bundle_signature(app)
            second = fix.snapshot_bundle_signature(app)
            self.assertEqual(first, second)

    def test_damaged_snapshot_refused(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            app = self._make_app(tmp)
            store = fix.snapshot_bundle_signature(app)
            payload = store / "payload" / "Contents" / "CodeResources"
            payload.write_bytes(b"tampered")
            with self.assertRaises(fix.PatchError):
                fix.restore_bundle_signature(app)




class MacSignCommandTests(unittest.TestCase):
    """Проверяет, какой командой codesign подписывается бандл.

    На Linux сам codesign не вызывается, поэтому подменяем _cs и смотрим
    аргументы. Главное: для .app должна быть равномерная ad-hoc подпись
    с --deep и --options=0 (без Hardened Runtime), иначе Helper'ы падают
    с "different Team IDs".
    """

    class _Proc:
        returncode = 0
        stdout = b""

    def _run(self, app):
        calls = []
        target = Path("/tmp/Fake.app/Contents/Resources/bin/language_server") if app else Path("/tmp/agy")
        with mock.patch.object(fix.sys, "platform", "darwin"), \
             mock.patch.object(fix, "_codesign", return_value="/usr/bin/codesign"), \
             mock.patch.object(fix, "_cs", side_effect=lambda cmd, **kw: (calls.append(cmd), self._Proc())[1]), \
             mock.patch.object(fix, "_strip_quarantine", lambda t: None):
            fix.macos_sign(target, app, False)
        return calls

    def test_bundle_uses_deep_without_runtime(self):
        app = Path("/tmp/Fake.app")
        calls = self._run(app)
        sign = calls[0]
        self.assertIn("--deep", sign)
        self.assertIn("--options=0", sign)
        self.assertIn(str(app), sign)
        self.assertTrue(any("--verify" in c for c in calls[1:]))

    def test_standalone_keeps_metadata(self):
        calls = self._run(None)
        sign = calls[0]
        self.assertNotIn("--deep", sign)
        self.assertNotIn("--options=0", sign)
        self.assertTrue(any(a.startswith("--preserve-metadata") for a in sign))


class AutopatchUnitTests(unittest.TestCase):
    """Юниты systemd генерируются как текст — проверяем содержимое."""

    def test_service_runs_runner(self):
        text = fix.render_service_unit(Path("/tmp/run me.sh"))
        self.assertIn("Type=oneshot", text)
        self.assertIn('ExecStart="/tmp/run me.sh"', text)

    def test_path_unit_watches_every_target(self):
        targets = [Path("/home/u/.local/bin/agy"), Path("/home/u/my agy/agy")]
        text = fix.render_path_unit(targets)
        self.assertIn("PathChanged=/home/u/.local/bin/agy", text)
        self.assertIn('PathModified="/home/u/my agy/agy"', text)
        self.assertIn("Unit=%s" % fix.AUTOPATCH_SERVICE, text)
        self.assertIn("WantedBy=paths.target", text)

    def test_timer_interval_and_event_only(self):
        text = fix.render_timer_unit(10)
        self.assertIn("OnUnitActiveSec=10min", text)
        self.assertIn("OnBootSec=2min", text)
        self.assertIn("WantedBy=timers.target", text)
        self.assertNotIn("OnUnitActiveSec", fix.render_timer_unit(0))

    def test_percent_escaped_for_systemd(self):
        self.assertEqual(fix._sd_quote("/tmp/100%"), '"/tmp/100%%"')

    def test_install_registers_launch_agent(self):
        tmp = Path(tempfile.mkdtemp(prefix="agy-launchd-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        agents = tmp / "LaunchAgents"
        calls = []
        saved = {}
        ns = type("A", (), {"interval": 10, "path": None, "all": False, "app": False})()
        with mock.patch.object(fix.sys, "platform", "darwin"), \
             mock.patch.object(fix, "resolve", lambda a: [tmp / "agy"]), \
             mock.patch.object(fix, "state_dir", lambda: tmp), \
             mock.patch.object(fix, "launch_agents_dir", lambda: agents), \
             mock.patch.object(fix, "save_autopatch_state", lambda st: saved.update(st)), \
             mock.patch.object(fix, "autopatch_log", lambda m: None), \
             mock.patch.object(fix, "_launchctl",
                               side_effect=lambda *a: (calls.append(a), (0, ""))[1]):
            self.assertEqual(fix.autopatch_install(ns), 0)

        plist = agents / (fix.AUTOPATCH_LAUNCHD_LABEL + ".plist")
        self.assertTrue(plist.is_file())
        payload = plistlib.loads(plist.read_bytes())
        self.assertEqual(payload["Label"], fix.AUTOPATCH_LAUNCHD_LABEL)
        self.assertEqual(payload["StartInterval"], 600)
        self.assertEqual(payload["WatchPaths"], [str(tmp / "agy")])
        self.assertEqual(payload["ProgramArguments"],
                         ["/bin/sh", str(tmp / "autopatch-run.sh")])
        self.assertTrue(payload["RunAtLoad"])
        self.assertTrue(any(c and c[0] == "bootstrap" for c in calls))
        self.assertEqual(saved["backend"], "launchd")

    def test_launchd_plist_event_only(self):
        text = fix.render_launchd_plist(Path("/tmp/run.sh"), [Path("/tmp/agy")], 0)
        payload = plistlib.loads(text.encode("utf-8"))
        self.assertNotIn("StartInterval", payload)
        self.assertEqual(payload["WatchPaths"], ["/tmp/agy"])

    def test_runner_calls_autopatch_run(self):
        text = fix.render_runner(Path("/repo/agy_region_fix.py"), "/usr/bin/python3")
        self.assertIn("/usr/bin/python3", text)
        self.assertIn("/repo/agy_region_fix.py", text)
        self.assertTrue(text.strip().endswith("agy_region_fix.py autopatch run"))


class AutopatchRunTests(unittest.TestCase):
    """Логика `autopatch run`: что патчится и когда приходит уведомление."""

    class _Insp:
        def __init__(self, overall):
            self.overall = overall
            self.version = "9.9.9"
            self.arch = "x64"
            self.sha256 = "deadbeef" * 8
            gate = type("G", (), {"gate": type("Gate", (), {"key": "cli"})()})()
            self.present = [] if overall == "unsupported" else [gate]
            self.broken = [gate] if overall == "broken" else []

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="agy-autopatch-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.target = self.dir / "agy"
        self.target.write_bytes(b"\x7fELF" + b"\x00" * 32)
        self.notified = []
        self.patched = []
        self.saved = {}

    def _run(self, overall, state=None):
        state = state if state is not None else {"targets": [str(self.target)], "failures": {}}
        ns = type("A", (), {"verbose": False, "path": None, "all": False, "app": False})()
        with mock.patch.object(fix, "state_dir", lambda: self.dir), \
             mock.patch.object(fix, "load_autopatch_state", return_value=state), \
             mock.patch.object(fix, "save_autopatch_state",
                               side_effect=lambda s: self.saved.update(s)), \
             mock.patch.object(fix, "autopatch_log", lambda m: None), \
             mock.patch.object(fix, "notify_user",
                               side_effect=lambda t, b: self.notified.append(b)), \
             mock.patch.object(fix, "wait_until_stable", lambda p, **kw: True), \
             mock.patch.object(fix, "inspect", lambda p: self._Insp(overall)), \
             mock.patch.object(fix, "patch_one",
                               side_effect=lambda p, a: (self.patched.append((p, a)), 0)[1]), \
             mock.patch.object(fix, "prune_backups", lambda keep: (0, 1)):
            rc = fix.autopatch_run(ns)
        return rc

    def test_original_is_patched_with_force(self):
        rc = self._run("original")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.patched), 1)
        self.assertTrue(self.patched[0][1].force)
        self.assertIn("пропатчено", self.saved["last"]["message"])

    def test_patched_is_noop(self):
        rc = self._run("patched")
        self.assertEqual(rc, 0)
        self.assertEqual(self.patched, [])

    def test_unsupported_notifies_once(self):
        state = {"targets": [str(self.target)], "failures": {}}
        self.assertEqual(self._run("unsupported", state), 2)
        self.assertEqual(len(self.notified), 1)
        self.assertEqual(self.patched, [])
        # второй запуск с тем же sha не спамит
        self._run("unsupported", state)
        self.assertEqual(len(self.notified), 1)

    def test_broken_is_not_written(self):
        self.assertEqual(self._run("broken"), 2)
        self.assertEqual(self.patched, [])
        self.assertEqual(len(self.notified), 1)

    def test_incomplete_notifies_without_patching(self):
        state = {"targets": [str(self.target)], "failures": {}}
        self.assertEqual(self._run("incomplete", state), 2)
        self.assertEqual(self.patched, [])
        self.assertEqual(len(self.notified), 1)
        # повторный запуск с тем же sha не спамит
        self._run("incomplete", state)
        self.assertEqual(len(self.notified), 1)



# --------------------------------------------------------------------------
# PE (Windows) — синтетические бинарники
# --------------------------------------------------------------------------

def pe32plus(machine=0x8664, chars=0x20000000, code=b"\x90" * 64) -> bytes:
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 0xF0, 0x22)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<IIII", sec, 8, len(code), 0x1000, len(code), 0x600)
    struct.pack_into("<I", sec, 36, chars)
    head = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + bytes(sec)
    return head + b"\x00" * (0x600 - len(head)) + code


class PeTests(unittest.TestCase):
    def test_parse_x64(self):
        info = fix.parse_pe(pe32plus())
        self.assertEqual(info.machine, 0x8664)
        self.assertEqual(fix._arch_from_pe_machine(info.machine), "x64")
        self.assertEqual(info.exec_ranges, [(0x600, 0x640)])
        self.assertEqual(fix.parse_binary(pe32plus()).kind, "pe")

    def test_parse_arm64(self):
        info = fix.parse_pe(pe32plus(machine=0xAA64))
        self.assertEqual(fix._arch_from_pe_machine(info.machine), "arm64")

    def test_rejects_non_exec_section(self):
        with self.assertRaises(fix.UnsupportedBinary):
            fix.parse_pe(pe32plus(chars=0x40000040))

    def test_rejects_bad_pe(self):
        with self.assertRaises(fix.UnsupportedBinary):
            fix.parse_pe(b"MZ" + b"\x00" * 200)

    def test_rejects_non_pe64(self):
        data = bytearray(pe32plus())
        struct.pack_into("<H", data, 0x40 + 4 + 20, 0x10B)  # PE32
        with self.assertRaises(fix.UnsupportedBinary):
            fix.parse_pe(bytes(data))

    def test_pe_gate_scan_and_patch(self):
        data = pe32plus(code=b"\x00" * 32 + CLI_SIG + b"\x00" * 32 + HUB_SIG + b"\x00" * 32)
        info = fix.parse_binary(data)
        states = fix.scan_binary(info, data)
        self.assertEqual({s.gate.key: s.state for s in states},
                         {"cli": "original", "hub": "original", "hub-166": "absent"})
        buf = bytearray(data)
        changed = fix.apply_gates(buf, states)
        self.assertEqual({s.gate.key for s in changed}, {"cli", "hub"})
        after = {s.gate.key: s.state for s in fix.scan_binary(info, bytes(buf))
                 if s.state != "absent"}
        self.assertEqual(after, {"cli": "patched", "hub": "patched"})


class WindowsAutopatchTests(unittest.TestCase):
    def test_runner_cmd(self):
        text = fix.render_runner_cmd(Path("C:/tmp/agy_region_fix.py"), "C:/Python/python.exe")
        self.assertTrue(text.startswith("@echo off\r\n"))
        self.assertIn('"C:/Python/python.exe"', text)
        self.assertIn("autopatch run", text)

    def test_install_registers_scheduled_task(self):
        tmp = Path(tempfile.mkdtemp(prefix="agy-win-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        calls = []
        ns = type("A", (), {"interval": 7, "path": None, "all": False, "app": False})()
        with mock.patch.object(fix, "resolve", lambda a: [tmp / "agy.exe"]), \
             mock.patch.object(fix, "state_dir", lambda: tmp), \
             mock.patch.object(fix, "save_autopatch_state", lambda s: calls.append(("state", s))), \
             mock.patch.object(fix, "autopatch_log", lambda m: None), \
             mock.patch.object(fix, "_schtasks",
                               side_effect=lambda *a: (calls.append(("task", a)), (0, ""))[1]):
            self.assertEqual(fix.autopatch_install_windows(ns), 0)
        create = [c for c in calls if c[0] == "task"][0][1]
        self.assertIn("/Create", create)
        self.assertIn("/SC", create)
        self.assertIn("MINUTE", create)
        self.assertIn("7", create)
        self.assertIn(fix.AUTOPATCH_TASK, create)
        self.assertTrue((tmp / "autopatch-run.cmd").is_file())
        state = [c for c in calls if c[0] == "state"][0][1]
        self.assertEqual(state["backend"], "schtasks")
        self.assertEqual(state["interval_minutes"], 7)



class WindowsTargetTests(unittest.TestCase):
    def test_localappdata_agy_bin_is_found(self):
        tmp = Path(tempfile.mkdtemp(prefix="agy-win-targets-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        home = tmp / "home"
        (home / ".local" / "bin").mkdir(parents=True)
        local = tmp / "Local"
        exe = local / "agy" / "bin" / "agy.exe"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(b"MZ" + b"\x00" * 32)

        with mock.patch.object(fix.shutil, "which", lambda name: None):
            candidates = fix._default_candidates(home, True, False, str(local))

        self.assertIn(exe, candidates)

if __name__ == "__main__":
    unittest.main(verbosity=2)
