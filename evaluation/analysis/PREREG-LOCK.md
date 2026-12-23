# Pre-registration lock record

- Locked: 2026-10-11 11:10 MYT (03:10Z), confirmed by Shen Ming
- Pre-registration doc: claude.ai artifact 4c9123df-1a20-4282-8b54-bbf9e31cfe4c, locked revision 74
- System under test: stage0-frozen 91402b2fd4d28f0fe480865b88e45e5e48c1c963
- Orchestration: A-SHA256SUMS 811cb245e49adfea629ddb4f3436f2c1a0d45531bf4115135a7759f4a67fe601, B-SHA256SUMS aea44d7e08d624042696db4f6380e53861aeeb23c5ae057f87683f288d6d4dcc, C-SHA256SUMS 0942dfcf788e11bdcd50595748df2ce144dc726437550735beaa60502c26b49e
- Design: formal-linux-stage1-design.md 759ae766d84bf14d2eaa528a2e5d4f4755e909d205a6b7977c6b4f3a974cd01e
- Plan: plan.csv a9b8b82006c7cf06d6f6ce3673c633130c3ef004990bd5efd0e3d20001522c7f (200 rows, C01–C10 × 20)
- Profile: profile.formal.v1.json 326ef2db7c964ff34f5af90dfb2bcdbf051254b43ab0f478cbbab9596267bf12 (formal budget 60 s)
- Fixture: 64 MiB, 4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b
- Analysis code: this branch at de4f43c (117 tests); hypotheses.json as of that commit
- System state: DC sysstate 4e9483a5…c5cf, SG sysstate d1283dde…d20c (2026-10-11 03:03Z)

No formal data existed at lock time. Changes after this point follow the doc's post-freeze rules.
