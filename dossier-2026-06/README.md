# CS-Eureka Unified Preprint Package v1 (`p3e` + `p4b` + `p4c`)

> **Epistemic Notice (`IN-SILICO ONLY`, `auto_deploy: false`):** All candidate rankings, docking scores, selectivity margins, and molecular mechanics relaxations in this package are computational hypotheses only. They do not constitute wet-lab proof, clinical efficacy, or medical advice.

## Package Contents

- `CS-Eureka_Unified_Preprint_v1.md` — Full publication-ready unified manuscript integrating Track 1 orthogonal rare-disease repurposing (`p3e`), Track 2 fail-closed 3D calibration (`p4b`), and Track 2 structural refinement + `OpenMM` relaxation (`p4c`).
- `CS-Eureka_Unified_Preprint_v1.pdf` — Typeset PDF edition with embedded vector figures and tables.
- `WETLAB_PROTOCOL_AND_KILL_CRITERIA.md` — Executive validation protocol and quantitative go/no-go kill criteria for Priority 1 (`binimetinib`), Priority 2 (`pemigatinib`, `futibatinib`, `erdafitinib` with `PED 8.4` counter-screen), and Priority 3 (`deucravacitinib`, sub-threshold `q_BH = 0.3830`).
- `PROVENANCE_AND_LICENSES.json` — Complete SHA-256 digests, pre-registration record hashes, compute spend ledger (`$0.0526` cloud RTX 4090 calibration + `$0.00` local GPU), and upstream `science-skills` / RCSB PDB / software license attributions.
- `figures/` — 3 publication figures in both vector `.svg` and 300 DPI `.png`:
  - `fig1_track2_calibration_and_parity.{svg,png}`
  - `fig2_fgfr2_crouzon_ensemble.{svg,png}`
  - `fig3_map2k1_tyk2_openmm.{svg,png}`
- `tables/` — 3 consolidated machine-readable CSV tables:
  - `unified_leads_master.csv`
  - `calibration_and_parity.csv`
  - `openmm_relaxation.csv`
- `SHA256SUMS.txt` — Cryptographic checksums for integrity verification (`sha256sum -c SHA256SUMS.txt`).
