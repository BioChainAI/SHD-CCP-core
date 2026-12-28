# biochain-shdccp-core

Canonical 64-bit Einstein Tile: C11 and Python codecs, reference Rust/C#/TypeScript bindings, cross-language vector specification, exact cubic geometry. Production envelope identity and complete form-specific decoders are unfinished.

Integration: contracts are defined by the shared `biochain-shdccp-core` releases. This repository is designed to be split and versioned independently; currently all six roots share a developer umbrella workspace.

Reference command from workspace root: `python -m unittest discover -s ../../tests; make -C ../.. codec`

## Tile layout

Tiles use `SHDCCP-EINSTEIN-2` ([`spec/shdccp_einstein_v2.json`](spec/shdccp_einstein_v2.json)), layout 1 of the
[twelve default kernel layouts](https://github.com/BioChainAI/SHD-CCP/blob/main/SHD-CCP_Kernel_Ontology/00_Ontology_Core/default_layouts.md).
The Form ID sits at bits 60–63, as decided in [SHD-CCP D1](https://github.com/BioChainAI/SHD-CCP/tree/main/decisions/D1-form-id-position).

| Bits | Field | Bits | Field |
| :--- | :--- | :--- | :--- |
| 60–63 | `form_id` | 44–51 | `gate` |
| 57–59 | `cycle_step` | 40–43 | `step_index` |
| 54–56 | `wheel_unit` | 36–39 | `stream_slot` |
| 52–53 | `structure` | 32–35 | `scale` |
| | | 0–31 | `core` |

`SHDCCP-EINSTEIN-1`, with the Form ID at bits 40–43, is the **legacy layout**, number 13 in that list. It is kept for
reference only and no new tile uses it. An old tile travels as the carrier kind `EINSTEIN1_TILES`, is read with `unpack_v1`
and is converted, without loss, with `upgrade`. In hex, the sixth digit moves to the front:
`69a5412304112233` becomes `169a542304112233`. The bits cannot say which layout wrote them, so a stream must declare its
kind.

Check the codecs with `python3 -B tools/check_tiles.py` (Python and the C, Rust and TypeScript bindings whose compilers are
installed).

## RFC 07: the shdccp/2 biochain contract

- [`rfcs/07_shdccp2_contract.md`](rfcs/07_shdccp2_contract.md) specifies the `shdccp/2` biochain stream and record that
  Owl-Academy grows (it is not an Einstein Tile; see its section 14). [`contract_vectors/`](contract_vectors/) holds its
  vectors, generator, drift check and lock.
- RFC 07's text and the `contract_vectors/` folder are CC0-1.0 (a small fragment of `contract_vectors/schema.json`
  copied from SHD-CCP stays MIT); the rest of this repository stays GPL-3.0 ([`NOTICE`](NOTICE)).
- Check them with `python3 -B tools/run_checks.py --owl ../Owl-Academy --biochain ../BioChain-AI` (Node 20 or later,
  an Owl-Academy clone and a BioChain-AI clone); CI also runs the independent oracle (`--lexicon-root`) and the
  immutability check against the base commit (`--base`).
