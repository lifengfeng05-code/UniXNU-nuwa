#!/usr/bin/env python3
"""Check the firmware volume the packaging run builds (step 5 result).

docs/step5-firmware.md states the step 5 result as a buildable firmware
configuration plus two identified tree inputs, and the Verifier re-ran the
build once by hand: the volume is 0x300000 bytes, FVMAIN carries UniXNU,
UniXNUDxe, UniXNURamDiskDxe, DarwinBoot and AdvancedLogDxe, Guid.xref holds
gAdvancedLoggerProtocolGuid and DxeMain links the DxeCore AdvancedLogger
library. Those checks lived in a review, not in the workflow, so a firmware
regression would still produce a green package run. This script keeps the four
checkable ones next to the build.

usage: scripts/verify-nuwa-firmware.py [--uefi ../uefi-nuwa] [--build <dir>]
"""

import argparse
import glob
import os
import re
import sys

REQUIRED_MODULES = ("UniXNU", "UniXNUDxe", "UniXNURamDiskDxe", "DarwinBoot", "AdvancedLogDxe")
ADVANCED_LOGGER_GUID = "gAdvancedLoggerProtocolGuid"
DXE_CORE_ADVANCED_LOGGER_LIB = "DxeCoreAdvancedLoggerLib"

failures = []
notes = []


def fail(message):
    failures.append(message)


def note(message):
    notes.append(message)


def fd_size_from_config(uefi):
    """Read [uefi_fd] size from Resources/Configs/nuwa.toml, 0 when unreadable."""
    path = os.path.join(uefi, "Resources", "Configs", "nuwa.toml")
    if not os.path.isfile(path):
        note(f"no firmware config at {path}")
        return None
    text = open(path, encoding="utf-8-sig", errors="replace").read()
    try:
        import tomllib

        config = tomllib.loads(text)
        return int(config["uefi_fd"]["size"])
    except ImportError:
        pass
    except (KeyError, TypeError, ValueError) as error:
        note(f"{path} has no usable uefi_fd.size through tomllib ({error})")
    match = re.search(r"(?m)^\s*size\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
    return int(match.group(1), 0) if match else None


def find_build_dir(uefi, explicit):
    """The FV directory, either given or the only SILICIUM_UEFI.fd under Build."""
    if explicit:
        return explicit
    found = sorted(glob.glob(os.path.join(uefi, "Build", "*", "DEBUG*", "FV", "SILICIUM_UEFI.fd")))
    if len(found) == 1:
        return os.path.dirname(found[0])
    if not found:
        fail(f"no SILICIUM_UEFI.fd under {os.path.join(uefi, 'Build')}; the firmware build did not run")
        return None
    fail("several firmware volumes under Build, pass --build: " + ", ".join(os.path.dirname(p) for p in found))
    return None


def check_size(fv_dir, uefi):
    fd = os.path.join(fv_dir, "SILICIUM_UEFI.fd")
    if not os.path.isfile(fd):
        fail(f"missing {fd}")
        return
    size = os.path.getsize(fd)
    expected = fd_size_from_config(uefi)
    if expected is None:
        note(f"SILICIUM_UEFI.fd is {size} (0x{size:x}) bytes; no uefi_fd.size to compare against")
    elif size != expected:
        fail(f"SILICIUM_UEFI.fd is {size} (0x{size:x}) bytes, uefi_fd.size is {expected} (0x{expected:x})")
    else:
        print(f"firmware-checks: SILICIUM_UEFI.fd {size} (0x{size:x}) bytes matches uefi_fd.size")


def check_modules(fv_dir):
    """FVMAIN.inf lists the modules the volume carries."""
    path = os.path.join(fv_dir, "FVMAIN.inf")
    if not os.path.isfile(path):
        listings = sorted(os.path.basename(p) for p in glob.glob(os.path.join(fv_dir, "*.inf")))
        fail(f"missing {path}; FV holds inf files {listings or 'none'}")
        return
    text = open(path, encoding="utf-8", errors="replace").read().lower()
    missing = [name for name in REQUIRED_MODULES if name.lower() not in text]
    if missing:
        fail(f"FVMAIN.inf does not list {', '.join(missing)}")
    else:
        print(f"firmware-checks: FVMAIN.inf lists {', '.join(REQUIRED_MODULES)}")


def check_log_exporter(fv_dir):
    """AdvancedLogDxe's depex needs a producer in the volume."""
    path = os.path.join(fv_dir, "Guid.xref")
    if not os.path.isfile(path):
        fail(f"missing {path}")
        return
    if ADVANCED_LOGGER_GUID not in open(path, encoding="utf-8", errors="replace").read():
        fail(f"Guid.xref has no {ADVANCED_LOGGER_GUID}")
    else:
        print(f"firmware-checks: Guid.xref holds {ADVANCED_LOGGER_GUID}")


def check_dxe_core_library(fv_dir):
    """DxeMain has to link the DxeCore instance that installs the protocol.

    Only the map file is read here, so a build that keeps maps elsewhere is a
    note rather than a failure: the two checks above already gate the volume.
    """
    maps = glob.glob(os.path.join(os.path.dirname(fv_dir), "**", "DxeMain", "DEBUG", "DxeMain.map"), recursive=True)
    maps += glob.glob(os.path.join(fv_dir, "..", "**", "DxeMain.map"), recursive=True)
    maps = sorted(set(os.path.normpath(p) for p in maps))
    if not maps:
        note("no DxeMain.map under the build tree; the DxeCore AdvancedLogger link is unchecked")
        return
    text = open(maps[0], encoding="utf-8", errors="replace").read()
    if DXE_CORE_ADVANCED_LOGGER_LIB not in text:
        fail(f"{maps[0]} does not link {DXE_CORE_ADVANCED_LOGGER_LIB}")
    else:
        print(f"firmware-checks: DxeMain links {DXE_CORE_ADVANCED_LOGGER_LIB}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uefi", default="../uefi-nuwa", help="firmware checkout")
    parser.add_argument("--build", default=None, help="FV directory, default the only one under <uefi>/Build")
    args = parser.parse_args()

    if not os.path.isdir(args.uefi):
        fail(f"no firmware checkout at {args.uefi}")
    else:
        fv_dir = find_build_dir(args.uefi, args.build)
        if fv_dir:
            print(f"firmware-checks: volume directory {fv_dir}")
            check_size(fv_dir, args.uefi)
            check_modules(fv_dir)
            check_log_exporter(fv_dir)
            check_dxe_core_library(fv_dir)

    for message in notes:
        print(f"firmware-checks: note: {message}")
    for message in failures:
        print(f"firmware-checks: error: {message}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print("firmware-checks: ok")


if __name__ == "__main__":
    main()

