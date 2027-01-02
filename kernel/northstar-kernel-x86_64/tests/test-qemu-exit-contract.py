"""Protect the guest-shutdown contract used by the native acceptance suite.

These are source-level checks: a QEMU stub cannot demonstrate BIOS boot or ABI
correctness. They prevent an interactive session or a stale test template from
reintroducing a flag that holds QEMU alive after the guest requested shutdown.
The BIOS multistage scenario deliberately controls QMP and boot-rejection VMs
itself; it is not a guest isa-debug-exit scenario.
"""
from pathlib import Path
import ast
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
DEBUG_EXIT = "isa-debug-exit,iobase=0xf4,iosize=0x04"
LAUNCHERS = sorted(ROOT.glob("tests/run-*-qemu.sh")) + [ROOT / "run-qemu.sh"]
SHUTDOWN_FLAGS = re.compile(r"(?<![\w-])-no-(?:shutdown|reboot)(?![\w-])")


class QemuExitContractTests(unittest.TestCase):
    def test_every_guest_exit_launcher_maps_the_exit_device(self):
        self.assertEqual(len(LAUNCHERS), 24)
        for launcher in LAUNCHERS:
            if launcher.name in ("run-qemu.sh", "run-bios-multistage-qemu.sh"):
                continue
            with self.subTest(launcher=launcher.name):
                self.assertIn(DEBUG_EXIT, launcher.read_text())

    def test_no_launcher_holds_an_already_shut_down_vm_open(self):
        for launcher in LAUNCHERS:
            with self.subTest(launcher=launcher.name):
                self.assertIsNone(SHUTDOWN_FLAGS.search(launcher.read_text()))

    def test_embedded_python_blocks_parse(self):
        parsed = 0
        for launcher in LAUNCHERS:
            for block in re.findall(r"<<'PY'\n(.*?)\nPY\n", launcher.read_text(), re.DOTALL):
                with self.subTest(launcher=launcher.name):
                    ast.parse(block)
                    parsed += 1
        self.assertEqual(parsed, 10)

    def test_guest_port_matches_the_debug_exit_device(self):
        source = (ROOT / "src/main.rs").read_text()
        self.assertIn("io_write_u8(X86IoPort::DebugExit, code)", source)
        self.assertIn("use northstar_arch::{X86IoPort};", source)


if __name__ == "__main__":
    unittest.main()
