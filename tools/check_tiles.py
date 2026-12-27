#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the Einstein Tile codecs against the specs and golden vectors.

    python3 -B tools/check_tiles.py [--require c,rust,ts]

Python always runs. C, Rust and TypeScript run when cc, rustc and node (22.6 or later, for type
stripping) are installed; --require makes a missing one a failure. The C# binding is not run.
"""
import argparse
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from shdccp_core import tile  # noqa: E402

TS_TEST = '''
import {encode,decode,encodeV1,decodeV1,upgrade,downgrade} from './shdccp.ts';
import {readFileSync} from 'node:fs';
const hex=(b)=>Buffer.from(b).toString('hex');
for (const [file,enc,dec] of [[process.argv[2],encode,decode],[process.argv[3],encodeV1,decodeV1]])
  for (const c of JSON.parse(readFileSync(file,'utf8')).cases) {
    if (hex(enc(c.fields))!==c.wire_hex) throw new Error('encode '+c.id);
    if (hex(enc(dec(Buffer.from(c.wire_hex,'hex'))))!==c.wire_hex) throw new Error('decode '+c.id);
  }
for (const pair of JSON.parse(readFileSync(process.argv[4],'utf8'))) {
  if (hex(upgrade(Buffer.from(pair[0],'hex')))!==pair[1]) throw new Error('upgrade '+pair[0]);
  if (hex(downgrade(Buffer.from(pair[1],'hex')))!==pair[0]) throw new Error('downgrade '+pair[1]);
}
'''


def check_python():
    for spec_name, vectors_name, spec_id, layout, pack, unpack in (
            ('shdccp_einstein_v2.json', 'golden_vectors.json', tile.SPEC_ID, tile.FIELDS, tile.pack, tile.unpack),
            ('shdccp_einstein_v1.json', 'golden_vectors_v1.json', tile.SPEC_ID_V1, tile.FIELDS_V1, tile.pack_v1, tile.unpack_v1)):
        spec = json.loads((ROOT / 'spec' / spec_name).read_text())
        vectors = json.loads((ROOT / 'spec' / vectors_name).read_text())
        assert spec['spec_id'] == vectors['spec'] == spec_id
        assert tuple((f['name'], f['lsb'], f['width']) for f in spec['fixed_fields']) == layout
        assert sorted(b for _, lsb, width in layout for b in range(lsb, lsb + width)) == list(range(64))
        for case in vectors['cases']:
            assert pack(**case['fields']).hex() == case['wire_hex'], case['id']
            assert unpack(bytes.fromhex(case['wire_hex'])) == case['fields'], case['id']
    pairs = []
    rng = random.Random(6063)
    for word in [1 << b for b in range(64)] + [rng.getrandbits(64) for _ in range(1000)]:
        old = word.to_bytes(8, 'big')
        new = tile.upgrade(old)
        assert tile.unpack(new) == tile.unpack_v1(old) and tile.downgrade(new) == old
        h = old.hex()
        assert new.hex() == h[5] + h[:5] + h[6:]            # the sixth hex digit moves to the front
        pairs.append([old.hex(), new.hex()])
    return pairs


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--require', default='')
    required = {x for x in ap.parse_args().require.split(',') if x}
    pairs = check_python()
    print(f'python: ok ({len(pairs)} conversions)')
    missing = set()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def run(name, tool, steps):
            if not shutil.which(tool):
                missing.add(name)
                print(f'{name}: skipped, {tool} is not installed')
                return
            for cmd in steps:
                subprocess.run([str(c) for c in cmd], check=True, stdout=subprocess.DEVNULL)
            print(f'{name}: ok')

        run('c', 'cc', [['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', ROOT / 'c/include', ROOT / 'c/src/shdccp.c',
                         ROOT / 'c/test_codec.c', '-o', tmp / 'c_test'], [tmp / 'c_test']])
        run('rust', 'rustc', [['rustc', '--test', ROOT / 'other_bindings/shdccp.rs', '--crate-name', 'shdccp', '-o', tmp / 'rs_test'],
                              [tmp / 'rs_test']])
        (tmp / 'shdccp.ts').write_text((ROOT / 'other_bindings/shdccp.ts').read_text())
        (tmp / 'test.mts').write_text(TS_TEST)
        (tmp / 'pairs.json').write_text(json.dumps(pairs))
        run('ts', 'node', [['node', '--experimental-strip-types', '--no-warnings', tmp / 'test.mts', ROOT / 'spec/golden_vectors.json',
                            ROOT / 'spec/golden_vectors_v1.json', tmp / 'pairs.json']])
    if required & missing:
        raise SystemExit(f'required but missing: {sorted(required & missing)}')
    print('tile codecs: ok')


if __name__ == '__main__':
    main()
