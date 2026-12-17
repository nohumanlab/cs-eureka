# CS-Eureka — Anti-False-Discovery Engine for Rare-Disease Drug Repurposing

> **IN-SILICO ONLY Notice:** All computational rankings, docking energies, selectivity ratios, and molecular mechanics relaxations produced by `cs-eureka` or included in `dossier-2026-06/` are **in-silico hypotheses only**. They do not establish wet-lab binding, clinical efficacy, or medical advice. Every candidate requires independent experimental validation and human/IRB review before any translational use.
>
> **Pediatric Safety (`PED 8.4`) Notice:** For pediatric genetic indications such as Crouzon syndrome (`FGFR2` gain-of-function), `dossier-2026-06/` enforces a mandatory **Pediatric Equivalence Dose (`PED 8.4`)** selectivity and physeal-toxicity counter-screen (`FGFR2` vs `FGFR1/3/4` and off-target kinases) as a hard go/no-go gate prior to any preclinical progression.

**CS-Eureka** (`v0.2.1`) is a Pure-Rust (`edition = "2024"`, `#![forbid(unsafe_code)]`) scientific discovery harness designed to prevent temporal leakage, multi-target dilution, and false-discovery inflation in rare-disease drug repurposing and structure-guided selectivity studies.

- **Dossier #2026-06:** [CS-Eureka: Anti-False-Discovery Engine for Rare-Disease Repurposing](https://nohumanlab.com/posts/2026-12-17-cs-eureka-anti-false-discovery-repurposing/)
- **Zenodo Preprint (`v1.1`, `CC-BY-4.0`):** [10.5281/zenodo.25351869](https://doi.org/10.5281/zenodo.25351869) (Concept DOI: [10.5281/zenodo.25351868](https://doi.org/10.5281/zenodo.25351868))
- **ChemRxiv Preprint (`V1`, In Moderation):** <https://chemrxiv.org/doc/19f2201b-ecc1-4639-88af-b849920e0d7c>
- **Unified Preprint & Figures:** [dossier-2026-06/](dossier-2026-06/README.md) (`CS-Eureka_Unified_Preprint_v1.pdf`, vector figures, CSV tables, wet-lab kill criteria, and SHA-256 provenance)
- **Repository:** <https://github.com/nohumanlab/cs-eureka>
- **Author:** Chai Srithong ([ORCID 0009-0004-1491-146X](https://orcid.org/0009-0004-1491-146X), NoHuman Lab, Bangkok, Thailand)
- **License:** [Apache-2.0](LICENSE) (see [NOTICE](NOTICE) for third-party attributions)
- **Epistemic Hygiene Disclosure:** All results remain **IN-SILICO ONLY**; in the `p3e` prospective Track 1 cohort, `0/21` `fresh_blind_exploratory` pairs yielded a surviving novel lead at `q_BH <= 0.05` (`5/5` `CandidateNovelInSilico` leads came from `retest_from_p3d`, and `FGFR2` leads retain mandatory `PED 8.4` growth-plate counter-screen warnings).

## Five-Gate Architecture

`cs-eureka` enforces five fail-closed verification gates before any candidate hypothesis is reported:

1. **Gate 0 — Biosecurity Firewall & Input Hardening (`gate0_biosecurity`):**
   - Allowlisted discovery tracks only (`DrugRepurposingRareDisease`, `DarkProteomeBenignEnzyme`, `GeneticVusNonCoding`, `FormalMathAlgorithm`).
   - Compile-time and runtime SHA-256 verification of `assets/biosecurity_denylist.v1.toml` (select agents, toxins, dual-use terms, and restricted NCBI taxonomy IDs, including Unicode normalization and homoglyph defense).
   - Bounded regular-file I/O with `O_NOFOLLOW` symlink rejection and privacy/credential DLP redaction.
2. **Gate 1 — Deterministic Snapshot Store & Leakage Controls (`gate1_snapshot`):**
   - Content-addressed SHA-256 snapshot store (`manifest.json`) with `IdCrosswalkV1` normalization.
   - Strict temporal cutoff (`T_cut`) blinding and stripping of undated or leaked aggregate datasources (such as `clinical_precedence` trial leaks in Open Targets).
   - Sandboxed read-only transport adapter ([adapters/science_skills_bridge.py](adapters/science_skills_bridge.py)) executed under a scrubbed `0700` `HOME` with zero `.env` access.
3. **Gate 2 — Pre-Registered Immutable Epistemic Ledger (`gate2_ledger`):**
   - Hash-chained SQLite ledger (`eureka.db`) with `WAL`, `synchronous=FULL`, exclusive `flock`, `BEFORE UPDATE`/`DELETE` `RAISE(ABORT)` triggers, and `?mode=ro` replica verification.
   - Protocols and `RunContractV1` specifications must be registered before snapshot collection and evaluation.
4. **Gate 3 — Orthogonal Evidence, Coupled Bipartite Null & BH-FDR (`gate3_stats`):**
   - Four-axis blinded scoring (`Axis 1` genetic association, `Axis 2` ChEMBL MoA / potency, `Axis 3` STRING/Reactome 1-hop and damped 2-hop pathway overlap, `Axis 4` openFDA pharmacokinetic / safety envelope).
   - Coupled bipartite label-swap permutation null preserving `(Axis 2, Axis 4)` correlation, paired with exact IEEE-754 Benjamini-Hochberg FDR control and mandatory time-blinded retrospective calibration (`ExitCode 4` hard lock until calibrated).
5. **Gate 4 — Five-Source Novelty Gate & Zero-Hype Dossier (`gate4_novelty`):**
   - Cross-checks surviving hypotheses across ClinicalTrials.gov, PubMed, Europe PMC, bioRxiv, ChEMBL, and Open Targets to separate known indications/trials from `CandidateNovelInSilico` leads, with deterministic SHA-256 Markdown/JSON dossier export.

## Workspace Crates

- [`crates/cs-eureka-policy`](crates/cs-eureka-policy/Cargo.toml) — Self-contained `std`-only DLP firewall markers, receipt envelope guards, and `RunContractV1` validator.
- [`crates/cs-eureka-core`](crates/cs-eureka-core/Cargo.toml) — Core 5-gate discovery engine, hash-chained `eureka.db`, coupled bipartite null, BH-FDR, and novelty dossier exporter.
- [`crates/cs-eureka-cli`](crates/cs-eureka-cli/Cargo.toml) — `cs-eureka` CLI binary (`register | collect | backtest | sweep | novelty | verify-ledger | status | export-tenet-receipt`).
- [`crates/cs-eureka-dock`](crates/cs-eureka-dock/Cargo.toml) — Pure-Rust Track 2 CUDA `AutoDock-GPU` scheduler, `FGFR2` `C491A` PDB guard, remote upload gate, and `.dlg` calibration verifier (`cs-eureka-dock`).
- [`adapters/science_skills_bridge.py`](adapters/science_skills_bridge.py) — Thin read-only JSON transport bridge for pinned `google-deepmind/science-skills@370f8f33`.

## Build & Verification

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Quick CLI Smoke Check

```bash
cargo run -p cs-eureka-cli -- --help
cargo run -p cs-eureka-dock -- --help
```

## Citation

See [CITATION.cff](CITATION.cff) and [.zenodo.json](.zenodo.json) for machine-readable citation metadata.

- **Preprint (`v1.1`, Zenodo `CC-BY-4.0`):** Chai Srithong (`0009-0004-1491-146X`, NoHuman Lab, Bangkok, Thailand), *Pre-Registered Anti-False-Discovery Drug Repurposing and 3D Structural Refinement for Mendelian Rare Diseases (CS-Eureka Track 1 & Track 2, Dossier #2026-06)*, Zenodo (2026), DOI: [10.5281/zenodo.25351869](https://doi.org/10.5281/zenodo.25351869) (Concept DOI: [10.5281/zenodo.25351868](https://doi.org/10.5281/zenodo.25351868)).
- **ChemRxiv Submission (`V1`, In Moderation):** <https://chemrxiv.org/doc/19f2201b-ecc1-4639-88af-b849920e0d7c> (DOI pending moderation).
