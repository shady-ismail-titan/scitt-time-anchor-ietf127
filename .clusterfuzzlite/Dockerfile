# SPDX-FileCopyrightText: 2026 Shady Ismail
# SPDX-License-Identifier: Apache-2.0

FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:febf673cdf02b4bce82d4fcc62e3fefcb3a8699e120f89ed65337a7c47782daa
COPY scitt_time_anchor_py/ $SRC/scitt-time-anchor-ietf127/scitt_time_anchor_py/
COPY .clusterfuzzlite/fuzz_scitt.py $SRC/scitt-time-anchor-ietf127/.clusterfuzzlite/fuzz_scitt.py
WORKDIR $SRC/scitt-time-anchor-ietf127
COPY .clusterfuzzlite/build.sh $SRC/
