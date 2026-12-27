"""BioChain SHD-CCP portable 64-bit Einstein Tile / envelope reference."""
from .tile import SPEC_ID, SPEC_ID_V1, pack, unpack, pack_v1, unpack_v1, upgrade, downgrade, parity_3x1
from .envelope import canonical_bytes, digest_hex, sign_dev_hmac, verify_dev_hmac
from .geometry import triple_quad, quadrance, cubic_address
