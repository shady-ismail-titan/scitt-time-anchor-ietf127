#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Shady Ismail
#
# SPDX-License-Identifier: Apache-2.0

export PYTHONPATH="$SRC/scitt-time-anchor-ietf127/scitt_time_anchor_py"
compile_python_fuzzer "$SRC/scitt-time-anchor-ietf127/.clusterfuzzlite/fuzz_scitt.py" --hidden-import=scitt_time_anchor.cbor_scitt --hidden-import=scitt_time_anchor.ots_parser
