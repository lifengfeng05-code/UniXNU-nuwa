#!/usr/bin/env python3
"""Emit the native prelink candidate for the nuwa 20H392 kernelcache.

The XnuPrelink kit catalogues inline math literal pools per kernelcache, and the
entries it ships belong to the iPadOS 17.7.11 image. This wrapper checks those
pools against the kernelcache actually being prelinked, records the result next
to the output image, and then runs the kit's own tool unchanged.
"""
import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
KIT = TREE / 'kits' / 'XnuPrelink'
EMITTER = KIT / 'emit_prelink.py'
LIBM = 'com.apple.kec.Libm'


def locate_kit():
    """The wrapper runs from the build tree, so the submodule sits beside it."""
    for root in (TREE, TREE.parent, TREE.parent.parent):
        candidate = root / 'kits' / 'XnuPrelink' / 'emit_prelink.py'
        if candidate.is_file():
            return candidate.parent, candidate
    raise ValueError('kits/XnuPrelink/emit_prelink.py not found from %s' % TREE)


def argument(argv, name):
    for index, item in enumerate(argv):
        if item == name and index + 1 < len(argv):
            return argv[index + 1]
        if item.startswith(name + '='):
            return item.split('=', 1)[1]
    return None


def catalogue(emitter):
    for node in ast.parse(emitter.read_text(encoding='utf-8')).body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == 'MATH_LITERAL_POOLS'
                for target in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError('MATH_LITERAL_POOLS not found in %s' % emitter)


def check_pools(kit, emitter, kernelcache):
    sys.path.insert(0, str(kit))
    import kc_image

    data = kernelcache.read_bytes()
    parent = kc_image.Image(data)
    if LIBM not in parent.entries:
        return {'libm_entry': False, 'entries': sorted(parent.entries)[:8]}
    _, at = parent.entries[LIBM]
    image = kc_image.Image(data, at)
    pools = []
    for prefix, size, digest in catalogue(emitter):
        prefix_bytes = bytes.fromhex(prefix)
        present = False
        for segment in image.segments:
            if segment['name'] != '__TEXT_EXEC' or not segment['filesize']:
                continue
            blob = data[segment['fileoff']:segment['fileoff'] + segment['filesize']]
            search = 0
            while (search := blob.find(prefix_bytes, search)) >= 0:
                if search % 4 == 0 and hashlib.sha256(blob[search:search + size]).hexdigest() == digest:
                    present = True
                    break
                search += 4
            if present:
                break
        pools.append({'prefix': prefix, 'size': size, 'sha256': digest, 'present': present})
    return {'libm_entry': True, 'pools': pools,
            'catalogued': len(pools), 'matched': sum(1 for entry in pools if entry['present'])}


def main(argv):
    global KIT, EMITTER
    KIT, EMITTER = locate_kit()
    args = argv[1:]
    kernelcache = argument(args, '--prelinked')
    output = argument(args, '--output')
    report = {'kernelcache': kernelcache}
    if kernelcache is None or not Path(kernelcache).is_file():
        report['error'] = 'prelinked kernelcache not readable'
    else:
        current = Path(kernelcache)
        report['sha256'] = hashlib.sha256(current.read_bytes()).hexdigest()
        try:
            report.update(check_pools(KIT, EMITTER, current))
        except Exception as error:  # the catalogue check must never gate the build
            report['error'] = '%s: %s' % (type(error).__name__, error)
    if output is not None:
        target = Path(output).with_suffix('.libm-pools.json')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print('libm pool check: %s' % target)
    print('libm pools catalogued=%s matched=%s sha256=%s%s' % (
        report.get('catalogued', '-'), report.get('matched', '-'), report.get('sha256', '-'),
        '' if 'error' not in report else ' error=%s' % report['error']))
    return subprocess.call([sys.executable, str(EMITTER)] + args)


if __name__ == '__main__':
    sys.exit(main(sys.argv))
