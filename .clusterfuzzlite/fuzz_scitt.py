# SPDX-FileCopyrightText: 2026 Shady Ismail
#
# SPDX-License-Identifier: Apache-2.0

import sys
import atheris

with atheris.instrument_imports():
    from scitt_time_anchor.cbor_scitt import decode_cbor, parse_cose_sign1_statement
    from scitt_time_anchor.ots_parser import ots_deserialize, ots_deserialize_dag


def TestOneInput(data: bytes) -> None:
    try:
        decode_cbor(data, strict_deterministic=True)
    except Exception:
        pass
    try:
        parse_cose_sign1_statement(data)
    except Exception:
        pass
    try:
        ots_deserialize(data)
    except Exception:
        pass
    try:
        ots_deserialize_dag(data)
    except Exception:
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
