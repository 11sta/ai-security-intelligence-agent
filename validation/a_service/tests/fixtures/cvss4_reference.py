"""FIRST CVSS-B reference results; generated offline, not human labels.

Upstream commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a, cvss_score.js,
cvss_lookup.js, max_composed.js and max_severity.js. Official JavaScript
calculator evaluated all 104976 Base vectors, in product order specified below,
with E/CR/IR/AR/MSI/MSA not defined. One byte per score * 10.
This oracle is generated from the official JavaScript, not our Python scorer.

Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""

import base64
import zlib

OPTIONS = ("NALP", "LH", "NP", "NLH", "NPA", "HLN", "HLN", "HLN", "HLN", "HLN", "HLN")
EXPECTED_SCORES = zlib.decompress(
    base64.b64decode(
        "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"
    )
)
