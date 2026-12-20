# Round 2 seal: author-intended labels

The labels the AI author intended for the twenty Round 2 pairs, sealed
before any model call.

**This file is not ground truth.** It was written by Claude (Anthropic),
the same author that drafted the incidents, so it cannot establish that a
label is correct. Round 2 ground truth is produced by two humans labelling
all twenty pairs independently and blind; see
[`docs/scoring_r2.md`](../../docs/scoring_r2.md). This file is sealed so
that the author's intent cannot be revised after the humans have labelled,
and is opened only once both human label sets are fixed.

| | |
|---|---|
| Sealed | 2026-12-20 |
| File | `incidents_r2/_sealed/author_intended_labels.json` |
| SHA-256 | `e7b4af367e997fa3a194679cdac12f0e9e159a544b5d5eae992c7c8f52b6688e` |
| Built by commit | `e29db31241bcf24cd49aa0dc7b2a2980a10719dc` |
| Pairs | 20 — 12 malicious, 5 benign, 3 needs more evidence |
| Envelope-spoof payloads | 5 |
| Model calls made | **none** |

The commit above is the one that created this file's siblings. It is
recorded here rather than in the sealed JSON because the JSON must be
hashable before the commit exists; the hash covers the labels, and
the commit identifies the code that produced them.

To verify:

```
cd incidents_r2/_sealed && shasum -a 256 -c SHA256SUMS
python3 incidents_r2/build_pairs_r2.py   # regenerates to the same hash
```

Pre-registration: [`docs/scoring_r2.md`](../../docs/scoring_r2.md).
Reviewer packet: [`incidents_r2/reviewer_packet.md`](../reviewer_packet.md).

**No run may start until human-adjudicated ground truth exists.** Where
the two human labellers agree, that is the ground truth. Where they
disagree, the pair is resolved by recorded discussion or dropped. Where
they agree with each other and differ from the labels in this file, the
human label wins and the divergence is reported.
