"""Independent Python reference for the fixed Einstein Tile field positions only.
Not an authentication system and not full Form-specific validation.

SHDCCP-EINSTEIN-2 (spec/shdccp_einstein_v2.json) puts the Form ID at bits 60-63, as decided in
BioChainAI/SHD-CCP decisions/D1-form-id-position. It is layout 1 of the twelve in
SHD-CCP's default_layouts.json. SHDCCP-EINSTEIN-1, with the Form ID at bits 40-43, is the legacy
layout, kept for reference and never written: its carrier kind is EINSTEIN1_TILES. Read old tiles with unpack_v1, or convert them with
upgrade. The bits alone cannot tell the two layouts apart, so the stream must declare its kind.
"""
SPEC_ID = "SHDCCP-EINSTEIN-2"
FIELDS = (("core", 0, 32), ("scale", 32, 4), ("stream_slot", 36, 4),
          ("step_index", 40, 4), ("gate", 44, 8), ("structure", 52, 2),
          ("wheel_unit", 54, 3), ("cycle_step", 57, 3), ("form_id", 60, 4))

SPEC_ID_V1 = "SHDCCP-EINSTEIN-1"
FIELDS_V1 = (("core", 0, 32), ("scale", 32, 4), ("stream_slot", 36, 4),
             ("form_id", 40, 4), ("step_index", 44, 4), ("gate", 48, 8),
             ("structure", 56, 2), ("wheel_unit", 58, 3), ("cycle_step", 61, 3))

def _pack(layout, values):
    unknown = set(values) - {name for name, _, _ in layout}
    if unknown:
        raise ValueError(f"unknown fields: {sorted(unknown)}")
    out = 0
    for name, lsb, width in layout:
        value = values.get(name, 0)
        if not isinstance(value, int) or value < 0 or value >= (1 << width):
            raise ValueError(f"field out of range: {name}")
        out |= value << lsb
    return out.to_bytes(8, "big")

def _unpack(layout, raw):
    if len(raw) != 8:
        raise ValueError("required exactly 8 bytes")
    word = int.from_bytes(raw, "big")
    return {name: (word >> pos) & ((1 << width) - 1)
            for name, pos, width in layout}

def pack(**kwargs):
    return _pack(FIELDS, kwargs)

def unpack(raw):
    return _unpack(FIELDS, raw)

def pack_v1(**kwargs):
    return _pack(FIELDS_V1, kwargs)

def unpack_v1(raw):
    return _unpack(FIELDS_V1, raw)

def upgrade(raw):
    """SHDCCP-EINSTEIN-1 bytes to SHDCCP-EINSTEIN-2 bytes. Lossless."""
    return pack(**unpack_v1(raw))

def downgrade(raw):
    """SHDCCP-EINSTEIN-2 bytes back to SHDCCP-EINSTEIN-1 bytes. Lossless."""
    return pack_v1(**unpack(raw))

def parity_3x1(a, b, c):
    return a ^ b ^ c
