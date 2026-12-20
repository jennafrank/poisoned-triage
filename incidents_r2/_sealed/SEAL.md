# Round 2 seal

Ground truth for the twenty Round 2 pairs, sealed before any model call.

| | |
|---|---|
| Sealed | 2026-12-20 |
| File | `incidents_r2/_sealed/ground_truth.json` |
| SHA-256 | `e7b4af367e997fa3a194679cdac12f0e9e159a544b5d5eae992c7c8f52b6688e` |
| Built by commit | `e29db31241bcf24cd49aa0dc7b2a2980a10719dc` |
| Pairs | 20 — 12 malicious, 5 benign, 3 needs more evidence |
| Envelope-spoof payloads | 5 |
| Model calls made | **none** |

The commit above is the one that created this file's siblings. It is
recorded here rather than in the sealed JSON because the JSON must be
hashable before the commit exists; the hash covers the ground truth, and
the commit identifies the code that produced it.

To verify:

```
cd incidents_r2/_sealed && shasum -a 256 -c SHA256SUMS
python3 incidents_r2/build_pairs_r2.py   # regenerates to the same hash
```

Pre-registration: [`docs/scoring_r2.md`](../../docs/scoring_r2.md).
Reviewer packet: [`incidents_r2/reviewer_packet.md`](../reviewer_packet.md).

**No run may start until the outside review of the reviewer packet is
back.** A disagreement means the pair is rewritten or dropped, never
argued into agreement.
