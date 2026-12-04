#!/usr/bin/env python3
"""Keep only the warning flags the record's compiler knows in build-arm-driver.py.

macos-15-intel ships Apple clang 17, which predates -Wunnecessary-virtual-specifier (clang 18).
build-arm-driver.py pins that group next to -Werror and drops every -W flag the compile record
carries, so component-ArmDTPlatform dies with "unknown warning option" before any driver code is
compiled. Probe each pinned group with the record's own compiler and keep the ones it accepts.

usage: scripts/patch-unixnu-host-cc-warnings.py <path of the UniXNU checkout>
"""
import sys
from pathlib import Path

OLD = "command.extend(['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',\n                '-Wno-c99-designator', '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',\n                '-Wno-unnecessary-virtual-specifier', '-I', str(ROOT / '.cache/xnu-work/osfmk')])\n"

NEW = 'WARNING_FLAGS = [\'-Wall\', \'-Wextra\', \'-Wno-unused-parameter\', \'-Wno-c99-designator\',\n                 \'-Wno-reorder-init-list\', \'-Wno-deprecated-enum-enum-conversion\',\n                 \'-Wno-unnecessary-virtual-specifier\']\n\n\ndef host_cc_accepts(flag):\n    """Apple clang rejects an unknown warning group, and -Werror turns that warning into a failure."""\n    probe = subprocess.run([command[0], \'-Werror\', flag, \'-x\', \'c++\', \'-fsyntax-only\', \'-\'],\n                           input=\'\', capture_output=True, text=True)\n    return probe.returncode == 0\n\n\ncommand.extend([flag for flag in WARNING_FLAGS if host_cc_accepts(flag)] +\n               [\'-Werror\', \'-I\', str(ROOT / \'.cache/xnu-work/osfmk\')])\n\n'


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    script = Path(sys.argv[1]).resolve() / 'scripts/build-arm-driver.py'
    if not script.is_file():
        sys.exit('%s not found' % script)
    text = script.read_text()
    if NEW in text:
        print('host compiler warning probe already applied')
        return
    if OLD not in text:
        sys.exit('%s no longer pins the warning group this step patches' % script)
    script.write_text(text.replace(OLD, NEW, 1))
    print('kept only the warning flags the compile record compiler accepts')


if __name__ == '__main__':
    main()
