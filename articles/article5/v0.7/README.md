# Article 5 — working revision v0.7

**14 December 2026. 24 pages, 4 figures, 7 numbered tables, a ten-step algorithm and 12 numbered equations.** Existing native Word mathematics was preserved; an additional native budget calculation was added.

The article now contains an implemented local coordination mechanism and the first registered 144-episode physical service-binding series. It reuses the unchanged pure Select4 source from Article 4. It does not claim that a live estimator-to-resource-hypothesis mapping or terminal attack prevention has been validated.

## Documents

- [article5_v0.7.docx](https://chatgpt.com/library?file_id=libfile_fde3_f-675cb0a6e33881919876896cf1e9b8d8_d71d4edae55c8191b34b222066ac5f89&account_id=personal)
- [article5_v0.7.pdf](https://chatgpt.com/library?file_id=libfile_fde3_f-49a0f10a45808191837275e721b4be1d_d71d4edae55c8191b34b222066ac5f89&account_id=personal)

The complete editable manuscript source is `article5_v0.7.md`; the custom @eq/@figure/@caption directives retain the preceding manuscript's source convention. `publication_facts.json` binds new text to measured results. `RELEASE_MANIFEST.json` records hashes of the exported local document bytes; the hosted PDF preview may be processed by the document provider.

## Evidence

- Registration: `e77642e55c5c3ee95ae938868fac70f08c11f97c`.
- First primary results: `38f3591b9a730edd3c6270b95d9e5f7eabd31747`.
- Code and results: `experiments/article5-coordination-lab-v05/`.
- Primary design: 12 blocks × 6 conditions × 2 protocols; 144 episodes, 72 pairs, 2,880 assigned business operations.
- Independent reconstruction: 96 physically applied changes and 48 unchanged outcomes after rejection. Control accepted 48 stale decisions in the four invalidating conditions; the coordinated variant accepted none and retained 24 valid applications.
- Service quality: 1,428/1,440 correct timely operations per protocol. All failures were preassigned stale-binding requests. No service-quality or terminal attack-prevention advantage is claimed.
- Archived compatibility: 96 existing Lab02 checkpoint outputs all contained q0 and stayed HOLD; these are not new physical sessions.

`independent_review.md` describes the direct raw-record review. `visual_review_final.md` records all-page layout review. The first engineering smoke's diagnostic discrepancy is preserved with its original records; the correction occurred before primary registration.

## Rebuild the document

`build_revision.py` applies scoped changes to the previous native Word document, preserving its equations, styles and original figures. It uses `python-docx` and `lxml`. Supply the v0.6 DOCX and its complete manuscript source explicitly:

```bash
python3 build_revision.py --root . \
  --input-docx /path/to/article5_v0.6.docx \
  --input-md /path/to/article5_v0.6.md
```

The base DOCX is the saved [v0.6 document](https://chatgpt.com/library?file_id=libfile_fde3_f-29cf602b5b988191852b745a9fce9420_d71d4edae55c8191b34b222066ac5f89&account_id=personal); its manuscript source is in the saved [v0.6 supplement](https://chatgpt.com/library?file_id=libfile_fde3_f-60e3f48a57888191a81e4dc68f320355_d71d4edae55c8191b34b222066ac5f89&account_id=personal). A compatible Word/PDF rendering environment is required for the final PDF. The published export, not an unreviewed rebuild, is identified by the release hashes.
