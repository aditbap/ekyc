#!/usr/bin/env python3
"""Generate a minimal ONNX opset 17 Identity model using Python 3 stdlib only.

Creates a valid ONNX protobuf graph with a single `Identity` node taking
float32 tensor `[1, 4]` named `"x"` and producing float32 tensor `[1, 4]`
named `"y"`.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def _encode_varint(value: int) -> bytes:
    """Encode a non-negative integer as protobuf base-128 varint."""
    if value < 0:
        raise ValueError(f"varint value must be non-negative, got {value}")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _field_varint(field_number: int, value: int) -> bytes:
    """Encode a varint protobuf field (wire type 0)."""
    tag = (field_number << 3) | 0
    return _encode_varint(tag) + _encode_varint(value)


def _field_bytes(field_number: int, payload: bytes) -> bytes:
    """Encode a length-delimited protobuf field (wire type 2)."""
    tag = (field_number << 3) | 2
    return _encode_varint(tag) + _encode_varint(len(payload)) + payload


def _field_str(field_number: int, text: str) -> bytes:
    """Encode a UTF-8 string protobuf field (wire type 2)."""
    return _field_bytes(field_number, text.encode("utf-8"))


def _tensor_value_info(name: str, elem_type: int, dims: list[int]) -> bytes:
    """Build ValueInfoProto for a fixed-shape tensor."""
    dim_protos = b"".join(_field_bytes(1, _field_varint(1, d)) for d in dims)
    tensor_shape = dim_protos  # TensorShapeProto.dim = 1
    tensor_type = _field_varint(1, elem_type) + _field_bytes(2, tensor_shape)
    type_proto = _field_bytes(1, tensor_type)  # TypeProto.tensor_type = 1
    return _field_str(1, name) + _field_bytes(2, type_proto)


def build_identity_onnx() -> bytes:
    """Build serialized ModelProto bytes for `y = Identity(x)` on float32[1, 4]."""
    # ONNX TensorProto.DataType.FLOAT == 1
    float_elem_type = 1
    shape = [1, 4]

    # NodeProto: input=1, output=2, name=3, op_type=4
    node = (
        _field_str(1, "x")
        + _field_str(2, "y")
        + _field_str(3, "identity_0")
        + _field_str(4, "Identity")
    )

    # GraphProto: node=1, name=2, input=11, output=12
    graph = (
        _field_bytes(1, node)
        + _field_str(2, "identity_graph")
        + _field_bytes(11, _tensor_value_info("x", float_elem_type, shape))
        + _field_bytes(12, _tensor_value_info("y", float_elem_type, shape))
    )

    # OperatorSetIdProto: domain=1 ("" = ai.onnx), version=2 (17)
    opset_import = _field_str(1, "") + _field_varint(2, 17)

    # ModelProto: ir_version=1 (8), producer_name=2, graph=7, opset_import=8
    return (
        _field_varint(1, 8)
        + _field_str(2, "ekyc-make-identity-onnx")
        + _field_bytes(7, graph)
        + _field_bytes(8, opset_import)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "identity.onnx",
        help="Output path for identity.onnx",
    )
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(build_identity_onnx())


if __name__ == "__main__":
    main()
