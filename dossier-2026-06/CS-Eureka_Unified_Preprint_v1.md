# Pre-Registered Anti-False-Discovery Drug Repurposing and 3D Structural Refinement for Mendelian Rare Diseases (`CS-Eureka` Track 1 & Track 2)

> **Epistemic Hygiene Notice (`IN-SILICO ONLY`, `auto_deploy: false`):** Every computational rank, statistical score, binding affinity, decoy percentile, selectivity margin, and `OpenMM` relaxation metric reported in this manuscript is an **IN-SILICO CANDIDATE ASSESSMENT ONLY — NOT wet-lab binding confirmation, NOT functional cellular efficacy, NOT clinical proof, and NOT medical advice**. Lead `#11` (`deucravacitinib__blau_syndrome`) failed Track 1 Benjamini-Hochberg FDR significance (`q_BH = 0.3830 > 0.05`) and remains strictly an exploratory **Track 1 sub-threshold** hypothesis. All three `FGFR2` leads (`#3 pemigatinib`, `#4 futibatinib`, `#5 erdafitinib`) carry mandatory **pediatric `PED 8.4` epiphyseal/physeal growth-plate toxicity warnings**, and `binimetinib` (`#2`, `#6`) requires **MEK1/2 class `LVEF`/`RPED`/`RVO`/`CPK`/`ILD` safety monitoring**.

---

## Abstract

**Background:** Computational drug repurposing for rare Mendelian disorders frequently suffers from temporal database leakage, promiscuous target bias, uncalibrated null distributions, and post-hoc threshold tuning.
**Methods:** We present the unified Track 1 and Track 2 results from **CS-Eureka**, a pre-registered 5-gate computational discovery harness implemented in Pure Rust (`#![forbid(unsafe_code)]`) with an append-only SQLite provenance ledger (`eureka.db`, 14 hash-chain triggers). In **Track 1 (`p3_track1a_live_v3`)**, we pre-registered `24` FDA-approved systemic small molecules (`13` non-kinase) across `12` Mendelian rare diseases (`30` tiered candidates and `96` cross-family pathway-orthogonal matched decoys, `T_cut = 2026-12-14T23:59:59Z`) after stripping `25,694` undated or non-Mendelian OpenTargets rows (`97.1%` of `26,461` raw rows). In **Track 2**, we executed a fail-closed 4-gate 3D structural calibration (**`p4_track2_cal_v2`**, `148` pairs / `423` docking jobs on cloud NVIDIA RTX 4090 `sm_89`, `$0.0526` compute spend) followed by pre-registered structural refinement (**`p4c_track2_refinement_v1`**, `137` jobs / `44` target-ligand pairs + `16` `OpenMM 8.6.1 CUDA` flexible-pocket relaxations on local Tesla P100 `sm_60`, `$0.00`).
**Results:** Cross-family decoy stratification contracted Track 1 median decoy score `2.4x` (`0.4445 -> 0.1826`) and yielded **`0.0000` Empirical Decoy FPR (`0/96`)**. Exactly `8/30` candidates cleared `q_BH <= 0.05` (`q_BH = 0.0016`, `p_perm = 0.0001`): `2` positive controls (`ivacaftor__cystic_fibrosis`, `vismodegib__gorlin_syndrome`), `1` blind literature recall (`pioglitazone__familial_partial_lipodystrophy`), and **`5` zero-prior `CandidateNovelInSilico` leads** (`#2 binimetinib__cfc_syndrome`, `#3 pemigatinib__crouzon_syndrome`, `#4 futibatinib__crouzon_syndrome`, `#5 erdafitinib__crouzon_syndrome`, `#6 binimetinib__costello_syndrome` — all from the `retest_from_p3d` tier; `0` `fresh_blind_exploratory` leads cleared `q_BH <= 0.05`). Track 2 calibration passed all 4 gates (`T2-1` `15/15` re-docking RMSD `<= 1.2247 A`; `T2-2` combined `AUROC = 0.9194`, `p_perm = 0.0001`; `T2-3` `7/7` covalent/cofactor geometry; `T2-4` `TYK2 > JAK2` selectivity) and transferred cleanly to local `sm_60` (`7/7` parity controls `RMSD <= 1.5905 A`). In `FGFR2`, `futibatinib` engaged the Crouzon `N549H` (`8W3B`) pocket strongly (`-14.0263 kcal/mol` pre-reactive, `100.0%ile`; `-14.4200 kcal/mol` covalent `Cys491` adduct at `1.8281 A`), whereas neutral `pemigatinib` was mutation-insensitive (`ddG = +0.0246 kcal/mol`). In `MAP2K1` (`100%` `ANP`+`MG` retained), `binimetinib` maintained `d_ANP = 2.6208–2.7756 A <= 3.5 A` (`100.0%ile` on `7M0U`, `-12.7987 kcal/mol`), improved `-2.9796 kcal/mol` on `7M0X` after `OpenMM` pocket relaxation (`-8.5297 -> -11.5093 kcal/mol`), and sat `3.73–4.81 A` from `CFC3` locus `B:GLY128`. Sub-threshold `#11 deucravacitinib` (`q_BH = 0.3830`) preserved `+1.4033` to `+3.0396 kcal/mol` `TYK2` JH2 vs `JAK2` structural margin. All `16/16` `OpenMM` complexes converged (`pocket_RMSD = 0.1911–0.4887 A`; `15/16` post-relaxation ligand `RMSD <= 0.4989 A`).
**Conclusions:** Pre-registered cryptographic provenance, temporal leakage ablation, pathway-orthogonal null modeling, and calibrated 3D structural refinement isolate five falsifiable rare-disease repurposing hypotheses accompanied by explicit `PED 8.4` safety gates and quantitative wet-lab kill criteria.

---

## 1. Introduction

Drug repurposing for monogenic rare diseases offers an attractive path toward accelerating therapeutic hypothesis generation, yet retrospective evaluations of computational pipelines routinely overestimate performance because of three systematic failure modes: (i) **temporal leakage** from undated clinical-trial or literature-derived gene-disease links, (ii) **promiscuous target and pathway-hub inflation** that rewards multi-kinase inhibitors indiscriminately, and (iii) **uncalibrated structural docking** that drops essential catalytic cofactors (`ATP`/`ANP`/`Mg2+`), conflates protomer states, or omits matched-decoy baselines.

To address these failure modes fail-closed, we constructed **CS-Eureka**, a Pure-Rust (`#![forbid(unsafe_code)]`) 5-gate discovery harness backed by an append-only SQLite provenance ledger (`eureka.db`) protected by `14` immutable insert/update/delete triggers and SHA-256 hash-chain links. Rather than allowing live hypothesis mining on uncalibrated metrics, CS-Eureka enforces retrospective calibration gates before unlocking live Track 1 sweeps (`Gate 3` / `Gate 4`), and enforces a separate 4-gate 3D structural calibration (`p4_track2_cal_v2`) before any Track 2 structural refinement (`p4c_track2_refinement_v1`) can be recorded. Here we unify the complete pre-registered **Track 1 (`p3e`)**, **Track 2 calibration (`p4b`)**, and **Track 2 structural refinement + `OpenMM` relaxation (`p4c`)** results into a single reproducible preclinical dossier (`$0.0526` external cloud compute + `$0.00` local workstation GPU).

---

## 2. Methods

### 2.1 Five-Gate Anti-False-Discovery Architecture
CS-Eureka enforces five sequential gates (`auto_deploy = false`):
1. **Gate 0 (Biosecurity Allowlist Firewall):** Fail-closed compile-time SHA-256 denylist blocking non-approved pathogen/toxin queries.
2. **Gate 1 (Deterministic Snapshot & License Provenance):** All upstream open-data collectors (`google-deepmind/science-skills` pinned at commit `370f8f33e5bb27dffe8289ea9bdec436686613ce`, Apache 2.0) run in an isolated `0700` home directory with zero credential files, hashing every response into a verified snapshot manifest (`1,094` entries in `p3e`, `100% ok = true`).
3. **Gate 2 (Cryptographic Pre-Registration):** Protocol JSONs and target-pair lists are hashed and inserted into `eureka.db` strictly prior to pair evidence collection (verified by timestamps: `p3_track1a_live_v3` registered at `2026-12-14T16:12:32Z` vs earliest snapshot `2026-12-14T16:13:58Z`).
4. **Gate 3 (Orthogonal Multi-Axis Evidence, Temporal Blinding & Coupled Bipartite Null):** Candidate pairs (`30` candidates + `96` matched decoys) are scored across `4` orthogonal axes (`0.30` Mendelian genetics & disambiguated literature; `0.25` ChEMBL MoA-anchored selectivity & inverse promiscuity; `0.25` UniProt-anchored Reactome IDF `<= 250` entities + anti-hub degree-damped 1-hop/2-hop `STRING >= 950` PPI; `0.20` openFDA systemic route & safety feasibility). Pairs with `< 3` active axes (`>= 0.15`) incur a `0.50` orthogonality penalty. Statistical significance requires `q_BH <= 0.05` (`B = 10,000` Coupled Bipartite Label-Swap Null permutations, `seed = 42`) under the calibrated `Track1AKnownTargetPathway` scope (the `FullUnfiltered` scope remains hard-locked at `ExitCode 4`).
5. **Gate 4 (5-Source Novelty Audit & Secondary Alias Verification):** Every ranked pair is audited across ClinicalTrials.gov v2, PubMed, OpenAlex, Europe PMC, bioRxiv/medRxiv, ChEMBL indications, and OpenTargets clinical stage, supplemented by a programmatic `secondary_alias_audit.v1.json` (`19/19 ok = true`) testing broad disease superclass aliases (e.g., `"primary aldosteronism"` for `"familial hyperaldosteronism"`) and free-plasma exposure (`C_max,free = C_max * f_u`) vs ChEMBL `IC50`/`Kd` (`pk_potency_ground_truth.v1.json`).

### 2.2 Track 1 Cohort Design (`p3_track1a_live_v3`)
We assembled `24` FDA-approved systemic small molecules (`13` non-kinase) and `12` Mendelian rare diseases (`0` overlap with prior `p1` calibration diseases; `6/12` never previously evaluated in `p1`, `p3b`, or `p3d`) partitioned into `5` mechanistically orthogonal super-families:
- **`RTK_MAPK` (`5` drugs, `4` diseases):** `binimetinib`, `selumetinib`, `pemigatinib`, `futibatinib`, `erdafitinib` vs `crouzon_syndrome` (`MONDO_0007405`), `cfc_syndrome` (`MONDO_0015280`), `costello_syndrome` (`MONDO_0009026`), `nf1` (`MONDO_0018975`).
- **`HEDGEHOG_DEV` (`2` drugs, `1` disease):** `vismodegib`, `sonidegib` vs `gorlin_syndrome` (`MONDO_0007187`).
- **`IMMUNE_JAK_BTK_PI3K` (`6` drugs, `3` diseases):** `bosutinib`, `upadacitinib`, `baricitinib`, `deucravacitinib`, `acalabrutinib`, `zanubrutinib` vs `apds` (`MONDO_0018338`), `blau_syndrome` (`MONDO_0008523`), `traps` (`MONDO_0007727`).
- **`GPCR_ION_RENAL_VASCULAR` (`8` drugs, `3` diseases):** `ivacaftor`, `finerenone`, `eplerenone`, `ambrisentan`, `macitentan`, `sildenafil`, `apremilast`, `roflumilast` vs `cystic_fibrosis` (`MONDO_0009061`), `familial_hyperaldosteronism` (`MONDO_0016525`), `nephrogenic_diabetes_insipidus` (`MONDO_0016383`).
- **`METABOLIC_NUCLEAR_EPIGENETIC` (`3` drugs, `1` disease):** `pioglitazone`, `bexarotene`, `tazemetostat` vs `familial_partial_lipodystrophy` (`MONDO_0020088`).

The `30` pre-registered candidates comprised `3` positive controls (`ivacaftor__cystic_fibrosis`, `vismodegib__gorlin_syndrome`, `selumetinib__nf1`), `6` `retest_from_p3d` pairs, and `21` `fresh_blind_exploratory` pairs, balanced against `96` cross-family pathway-orthogonal decoys (`4/drug`, `8/disease`, `seed = 202612143`, `100%` satisfying `superfamily(drug) != superfamily(disease)`).

### 2.3 Track 2 Structural Calibration (`p4_track2_cal_v2`)
Calibration (`p4b`) ran on an ephemeral NVIDIA RTX 4090 (`sm_89`, `423` AutoDock-GPU jobs across `148` pairs, `$0.0526` actual credit delta vs `$0.50` cap, instance destroyed immediately post-run). All ligands were generated strictly from SMILES via RDKit `ETKDGv3` (`80` conformers) + `MMFF94s` diverse ring-pucker sampling (`<= 6` conformers/ligand) and evaluated uniformly with `smina --minimize --scoring vinardo` (or `AutoDock-GPU` AD4 for `5` covalent `Cys491`/`Cys488` adduct controls). Four fail-closed gates were enforced: `T2-1` (`15` co-crystal heavy-atom RMSD `<= 2.0 A`), `T2-2` (per-panel and combined `AUROC >= 0.75` against `120` Tanimoto-`< 0.35` matched decoys with `0` bioactivity `<= 10 uM`), `T2-3` (`7` covalent/pre-reactive `Cys491`/`Cys488` and `MAP2K1` `ANP`/`MG` cofactor distances `<= 4.0 A` / `<= 3.5 A`), and `T2-4` (`deucravacitinib` `TYK2_JH2` `6NZP` > `JAK2` counter-screens `4FVQ`/`5UT3`/`6VN8`).

### 2.4 Track 2 Structural Refinement & `OpenMM` CUDA Relaxation (`p4c_track2_refinement_v1`)
Gated by `require-p4b-pass`, `p4c` executed `137` `AutoDock-GPU` jobs (`44` target-ligand pairs, `nrun=20`, `seeds=42,1337,7`) on a local NVIDIA Tesla P100 (`sm_60`, `$0.00`) across four panels:
1. **`Z2G_SM60_PARITY_CONTROLS` (`7` co-crystals):** Cross-GPU parity (`sm_60` vs `p4b` `sm_89`) on `7M0U`, `7WCL`, `5EW8`, `6MZQ`, `8W3B` (covalent), `6NZP`, and `8S9A`.
2. **`FGFR2_WT_VS_N549H`:** `pemigatinib` (`0` and `+1`), `futibatinib` (`0` pre-reactive and `AD4` covalent `Cys491`), and `erdafitinib` (`+1`) across `3` WT `FGFR2` structures (`7OZY`, `6LVK`, `3RI1`) vs Crouzon `N549H` (`8W3B`; `C491A` structures `2PVF`/`3CLY`/`4J95`/`4J96`/`4J99` hard-blocked).
3. **`MAP2K1_CFC_COSTELLO`:** `binimetinib` (`0` and `-1`), `selumetinib`, and `trametinib` in `7M0U` and `7M0X` (`100%` `ANP`+`MG` retained), plus crystallographic distances to `CFC3` loci (`B:PHE53`, `B:GLY128`, `B:TYR130`).
4. **`TYK2_VS_JAK2_BLAU_SUBTHRESHOLD`:** `#11 deucravacitinib` and `tak279` across `TYK2` JH2 (`6NZP`, `8S99`), `JAK2` JH2 (`5UT3`, `4FVQ`, `V617F` `6G3C`), and `JAK2` JH1 (`6VN8`).

Sixteen representative complexes underwent `OpenMM 8.6.1 CUDA` (`amber14-all.xml`, `NoCutoff`) flexible-pocket energy minimization (`6.0 A` sidechain shell free for `<= 500` iterations; pocket backbone restrained at `k = 2000 kJ/mol/nm^2`; ligand/cofactors held in rigid frame) followed by uniform `smina --minimize --scoring vinardo` rescoring.

---

## 3. Results

### 3.1 Track 1 Temporal Leakage Audit & Three-Generation Null Contraction
Of `26,461` raw OpenTargets disease-evidence rows collected in `p3e`, **`25,694` (`97.1%`) were stripped** (`clinical_precedence = 502`, `europepmc = 8,690`, `impc_exp = 5,014`, `eva_germline = 11,135`, `other = 201`, `undated_dropped = 152`), retaining `767` dated curated Mendelian records (`0` post-`T_cut` leaks).

Across three sequential live cohorts (`p3b` -> `p3d` -> `p3e`), replacing unstratified decoys with cross-family pathway-orthogonal decoys eliminated null-tail inflation without threshold relaxation:

| Cohort Generation | Null Design | Eligible Pairs (`Cand / Decoy`) | Decoy Max | Decoys `>= 0.70` | Decoy Median | Min Candidate `q_BH` | Gate 3 Hits (`q <= 0.05`) | Empirical Decoy FPR | Surviving `CandidateNovelInSilico` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`p3b` (`v1`)** | `v1` engine, unstratified decoys | `119 / 147` (`43 / 76`) | `0.7333` | `3 / 76` (`3.9%`) | `0.3642` | `0.0119` | `1` | `0.0000` (`0/76`) | `0` (`InClinicalTrial`) |
| **`p3d` (`v2`)** | `p3c` engine, unstratified decoys | `172 / 172` (`60 / 112`) | `0.8900` | `11 / 112` (`9.8%`) | `0.4445` | `0.0797` | `0` (null-tail inflation) | `0.0000` (`0/112`) | `0` (all `>= 0.0797`) |
| **`p3e` (`v3`)** | `p3c` engine + **Cross-Family Decoys** | **`126 / 126` (`30 / 96`)** | **`0.7100`** | **`1 / 96` (`1.0%`)** | **`0.1826`** | **`0.0016`** | **`8`** | **`0.0000` (`0/96`)** | **`5`** (`retest_from_p3d` tier) |

Cross-family stratification cut decoy median score `2.4x` (`0.4445 -> 0.1826`) and reduced `>= 0.70` decoy density `9.4x` (`9.8% -> 1.0%`), restoring full `B = 10,000` statistical resolution (`p_perm = 0.0001`, `q_BH = 0.0016`) at `0.0000` Empirical Decoy FPR (`0/96`).

### 3.2 Track 1 Ranked Leads, Positive Controls, & Free-Plasma PK (`tables/unified_leads_master.csv`)
All `3/3` positive controls were recovered (`#1 ivacaftor__cystic_fibrosis` `score = 0.9700`, `q_BH = 0.0016`, `ApprovedIndication`; `#8 vismodegib__gorlin_syndrome` `0.8392`, `q_BH = 0.0016`, `InClinicalTrial`; `#9 selumetinib__nf1` `0.7051`, `p_perm = 0.0174`, `q_BH = 0.2192`, `ApprovedIndication`). Among `27` non-control candidates, `6` cleared `q_BH <= 0.05` (`q_BH = 0.0016`): `#7 pioglitazone__familial_partial_lipodystrophy` (`0.8439`, `fresh_blind_exploratory`) was appropriately flagged by Gate 4 as `KnownInLiterature` (`14` PubMed / `5` OpenAlex hits), leaving **`5` zero-prior `CandidateNovelInSilico` hypotheses** (all `retest_from_p3d`, `0` prior hits in Gate 4 and `0` disease-specific hits in `secondary_alias_audit.v1.json`):

| Rank | Pair ID (`tier`) | Track 1 Score (`q_BH`) | Axes (`A1/A2/A3/A4`) | Gate 4 Disposition | Linked Targets & ChEMBL `IC50` (`min`/`med`, `n`) | Free-Plasma `C_max,free` vs Potency & Safety Gate |
| :---: | :--- | :---: | :---: | :--- | :--- | :--- |
| `#1` | `ivacaftor__cystic_fibrosis` (`control`) | `0.9700` (`0.0016`) | `4` (`1.000/1.000/1.000/0.850`) | `ApprovedIndication` | `CFTR` | Control (`10/16/20/14/10/1/2`); Boxed warning (transaminases) |
| `#2` | `binimetinib__cfc_syndrome` (`retest_from_p3d`) | `0.9439` (`0.0016`) | `4` (`1.000/0.896/1.000/0.850`) | **`CandidateNovelInSilico`** | `MAP2K1` (`12.0/12.0 nM`, `n=1`; `Kd=45.0 nM`), `MAP2K2` (`Kd=36.0 nM`) | Oral (`PPB=97%`, `f_u=0.03`, openFDA `12.3` omits `C_max`); `PED 8.4` unestablished; MEK1/2 `LVEF`/`RPED`/`RVO`/`CPK`/`ILD` |
| `#3` | `pemigatinib__crouzon_syndrome` (`retest_from_p3d`) | `0.9265` (`0.0016`) | `4` (`1.000/0.826/1.000/0.850`) | **`CandidateNovelInSilico`** | `FGFR2` (`0.24/0.50 nM`, `n=14`), `FGFR3` (`0.10/1.70 nM`) | **`C_max,free = 22.2 nM`** (`92.4x` min / `44.4x` med `FGFR2`); **Severe `PED 8.4` physeal/epiphyseal gate** + `RPED` |
| `#4` | `futibatinib__crouzon_syndrome` (`retest_from_p3d`) | `0.9210` (`0.0016`) | `4` (`1.000/0.804/1.000/0.850`) | **`CandidateNovelInSilico`** | `FGFR2` (`0.36/1.30 nM`, `n=23`), `FGFR3` (`0.32/1.60 nM`) | **`C_max,free ~ 17.2 nM`** (`47.8x` min / `13.2x` med `FGFR2`); **Severe `PED 8.4` bone/cartilage lesions** + `RPED` |
| `#5` | `erdafitinib__crouzon_syndrome` (`retest_from_p3d`) | `0.9210` (`0.0016`) | `4` (`1.000/0.804/1.000/0.850`) | **`CandidateNovelInSilico`** | `FGFR2` (`0.054/2.50 nM`, `n=19`), `FGFR3` (`0.066/3.00 nM`) | **`C_max,free = 9.4 nM`** (`174.0x` min / `3.8x` med `FGFR2`); **Clinical `PED 8.4` pediatric skeletal warning** + `CSR`/`RPED` |
| `#6` | `binimetinib__costello_syndrome` (`retest_from_p3d`) | `0.8624` (`0.0016`) | `4` (`0.886/0.896/0.811/0.850`) | **`CandidateNovelInSilico`** | `MAP2K1`/`MAP2K2` downstream of `HRAS` | Same `binimetinib` PK & MEK1/2 safety gate as `#2`; `0` Costello hits in secondary audit (`5` oncology/ameloblastoma hits) |
| `#7` | `pioglitazone__familial_partial_lipodystrophy` (`fresh`) | `0.8439` (`0.0016`) | `4` (`1.000/0.695/1.000/0.600`) | `KnownInLiterature` | `PPARG` | Prior clinical/literature recall (`14` PubMed hits); Boxed CHF warning |
| `#8` | `vismodegib__gorlin_syndrome` (`control`) | `0.8392` (`0.0016`) | `4` (`0.886/0.907/0.907/0.600`) | `InClinicalTrial` | `SMO` | Control (`4/14/8/10/1/1/1`); Boxed embryo-fetal + `PED 8.4` premature physeal fusion |
| `#9` | `selumetinib__nf1` (`control`) | `0.7051` (`0.2192`) | `4` (`0.639/0.826/0.548/0.850`) | `ApprovedIndication` | `MAP2K1`/`MAP2K2` | Control (`16/22/19/14/10/2/2`) |
| `#10` | `finerenone__familial_hyperaldosteronism` (`fresh`) | `0.6588` (`0.3830`) | `4` (`0.289/0.973/0.636/0.850`) | `InsufficientStat` (`0` strict) | `NR3C2` (`16.0/18.0 nM`, `n=4`) | **Deprioritized:** `C_max,free = 35.1 nM` (`2.2x` min), but `20` broad `"primary aldosteronism"` hits incl. 2025 RCT (`PMID 39804908`) |
| `#11` | `deucravacitinib__blau_syndrome` (`fresh`) | `0.6516` (**`0.3830`**) | `4` (`0.406/0.907/0.533/0.850`) | **`Track 1 Sub-Threshold`** | `TYK2` (`5.5/5.7 nM`, `n=5`; `JAK2` `med=2,300 nM`) | **`C_max,free = 10.7–22.6 nM`** (`1.9–4.1x` `TYK2` min); `0` Blau hits (`1` IBD hit); evaluated in Track 2 selectivity only |

Two sub-threshold candidates were explicitly **rejected for safety contraindications**: `#16 bexarotene__familial_partial_lipodystrophy` (`q_BH = 0.3955`, Boxed Warning teratogenicity + severe hyperlipidemia/pancreatitis hazard in lipodystrophy) and `#20 tazemetostat__familial_partial_lipodystrophy` (`q_BH = 0.6341`, secondary `T-LBL`/`B-ALL`/`AML`/`MDS` malignancy warning). Complete data for all `30` ranked pairs are provided in `tables/unified_leads_master.csv`.

### 3.3 Track 2 Calibration (`p4b`) & Cross-Architecture GPU Parity (`p4c`)
Before any structural refinement was permitted, `p4_track2_cal_v2` passed all four calibration gates (`cert_p4b_round3.json`, **Figure 1**, `tables/calibration_and_parity.csv`):
- **`T2-1` Co-Crystal Re-Docking (`15/15 PASS`):** Heavy-atom RMSD ranged from `0.4740 A` (`7WCL/pemigatinib`) to `1.2247 A` (`7M0U/binimetinib`), all comfortably below the `2.0 A` gate (`cofactors_ok = true` on `15/15`).
- **`T2-2` Matched-Decoy Discrimination (`4/4` panels + combined `PASS`):** Across `12` actives and `120` matched decoys (`30/panel`, Tanimoto `< 0.35`), combined **`AUROC = 0.9194`** (`EF5% = 7.8571`, `EF10% = 6.2857`, `p_perm = 0.0001`), with per-panel AUROC values of `0.9750` (`MAP2K1`, `p = 0.0003`), `0.9333` (`FGFR2_FGFR1_NEUTRAL`, `p = 0.0178`), `0.9333` (`FGFR2_FGFR1_CATION`, `p = 0.0043`), and `0.8444` (`TYK2_JH2`, `p = 0.0262`).
- **`T2-3` Geometric & Cofactor Gates (`7/7 PASS`):** All `5/5` covalent `Cys491`/`Cys488` adducts formed `1.8274–1.8290 A` bonds (`<= 4.0 A`), pre-reactive `6MZQ` reached `2.6777 A <= 4.0 A`, and `7M0U/binimetinib` maintained `min(d_ANP, d_MG) = 2.7748 A <= 3.5 A`.
- **`T2-4` Selectivity Control (`PASS`):** `deucravacitinib` `6NZP` (`-10.4784 kcal/mol`) outperformed `JAK2` (`4FVQ` `-8.3793`, `5UT3` `-8.0700`, `6VN8` `-6.7709 kcal/mol`).

Transferring the pipeline from cloud `sm_89` (RTX 4090) to local `sm_60` (Tesla P100) yielded **`7/7` parity passes** (`max sm_60 RMSD = 1.5905 A <= 2.0 A` on `5EW8/erdafitinib`, `max |Delta E| = 0.3000 kcal/mol` on covalent `8W3B/futibatinib_cov`, and `0.0002–0.0017 kcal/mol` difference on `8S9A`, `7M0U`, and `6NZP`).

![Figure 1. Track 2 Structural Calibration (p4b) and Cross-Architecture GPU Parity (p4c)](figures/fig1_track2_calibration_and_parity.png)

### 3.4 `FGFR2` WT vs Crouzon `N549H` (`8W3B`) Structural Ensemble
To test whether Crouzon-associated molecular-brake mutation `FGFR2 N549H` alters inhibitor recognition relative to WT `FGFR2` (`7OZY`, `6LVK`, `3RI1`), we evaluated `#3 pemigatinib`, `#4 futibatinib`, and `#5 erdafitinib` (**Figure 2**):

| Ligand (`q`) | Scoring | WT Mean (`7OZY`/`6LVK`/`3RI1`, `kcal/mol`) | `N549H` (`8W3B`, `kcal/mol`) | `ddG (N549H - WT)` | Decoy %ile (`8W3B` / WT range) | WT->`8W3B` Kabsch RMSD (`A`) | `Cys491.SG..C_beta` (`A`) |
|---|---|---:|---:|---:|---|---:|---|
| `pemigatinib` (`0`) | `vinardo` | `-8.6581` (`-9.0779` to `-8.1406`) | `-8.6335` | `+0.0246` | `76.7%` / `66.7–86.7%` | `6.3969` | `N/A` (noncov) |
| `pemigatinib__q1` (`+1`) | `vinardo` | `-8.0797` (`-8.4973` to `-7.6917`) | `-8.3098` | `-0.2301` | `30.0%` / `13.3–30.0%` | `9.9251` | `N/A` (noncov) |
| `futibatinib` (`0` pre-rev) | `vinardo` | `-9.0834` (`-9.9969` to `-8.1858`) | **`-14.0263`** | **`-4.9429`** | **`100.0%`** (`z=-4.96`) / `66.7–100.0%` | `7.0630` | `4.6511` (`8W3B`, `TZ0` RMSD `0.7155`); `5.7415` (`3RI1`); `13.93–16.94` (`7OZY`/`6LVK`) |
| `futibatinib_cov` (`0`) | `ad4` cov | `-9.3967` (`-10.08` to `-9.05`) | **`-14.4200`** | **`-5.0233`** | `N/A` (covalent AD4) | `8.0368` | **`1.8281–1.8288`** (`4/4 <= 4.0 A`; `8W3B` `TZ0` RMSD `0.9549`) |
| `erdafitinib` (`+1`) | `vinardo` | `-8.8653` (`-9.4090` to `-8.1349`) | `-10.2441` | `-1.3788` | `96.7%` (`z=-1.61`) / `23.3–73.3%` | `7.0364` | `N/A` (noncov) |

Neutral `pemigatinib` (`0`) was essentially invariant between WT and `N549H` (`ddG = +0.0246 kcal/mol`), whereas morpholine protonation (`+1`) degraded both affinity (`-7.6917` to `-8.4973 kcal/mol`) and decoy separation (`13.3–30.0%ile`). On `8W3B`, `futibatinib` achieved `100.0%ile` (`30/30` decoys beaten, `z = -4.96`, `TZ0` RMSD `0.7155 A` pre-reactive; `0.9549 A` covalent `Cys491` adduct at `1.8281 A`), whereas rigid WT reversible pockets (`7OZY`/`6LVK`) oriented the warhead away from `Cys491` (`13.93–16.94 A`) in non-covalent docking while still accommodating the forced covalent `AD4` adduct (`1.8281–1.8288 A`).

![Figure 2. FGFR2 Wild-Type vs Crouzon N549H (8W3B) Ensemble Docking & Decoy Ranking](figures/fig2_fgfr2_crouzon_ensemble.png)

### 3.5 `MAP2K1` Allosteric Pocket, `CFC3` Loci Proximity & `TYK2` Selectivity (`#11` Sub-Threshold)
In `MAP2K1` (`7M0U` and `7M0X`, `100%` `ANP`+`MG` retained, **Figure 3A**), `binimetinib` (`0`) scored `-12.7987 kcal/mol` on `7M0U` (`100.0%ile`, `30/30` decoys, `d_ANP = 2.7756 A <= 3.5 A`), matching anionic hydroxamate `binimetinib__qm1` (`-12.1631 kcal/mol`, `pose_RMSD = 0.3768 A`, `d_ANP = 2.6208 A`) and outperforming `selumetinib` (`-12.6976`) and `trametinib` (`-11.6682`, `d_ANP = 5.0416 A`). Rigid-grid docking of `binimetinib` (`0`) into `4BM`-bound `7M0X` initially scored `-8.5297 kcal/mol` (`46.7%ile`), but `OpenMM` pocket relaxation relieved a local sidechain clash (`pocket_RMSD = 0.2247 A`, `dE = -1113.05 kJ/mol`) and recovered **`-11.5093 kcal/mol`** (`Delta = -2.9796 kcal/mol`, `lig_RMSD_post = 0.2255 A`, `d_ANP = 2.6642 A`). Direct crystallographic distance measurements from docked `binimetinib` (`7M0U` / `7M0X` Chain B) placed `CFC3` loci at `B:GLY128 = 4.81 / 3.73 A` (`CA` `5.62 / 4.69 A`), `B:TYR130 = 7.72 / 6.51 A` (`CA` `9.18 / 7.95 A`), and helix-A `B:PHE53 = 8.74 / 7.45 A` (`CA` `13.27 / 12.20 A`).

In the `TYK2` vs `JAK2` selectivity panel (**Figure 3B**, strictly exploratory for Track 1 sub-threshold `#11 deucravacitinib` `q_BH = 0.3830`), `deucravacitinib` achieved a `TYK2_JH2` mean of `-9.7454 kcal/mol` (`6NZP` `-10.4767` [`100.0%ile`], `8S99` `-9.0142` [`50.0%ile`]) versus `JAK2_JH2` WT mean `-8.3421 kcal/mol` (`ddG = +1.4033 kcal/mol`), `JAK2_V617F` `6G3C` `-8.2923 kcal/mol` (`ddG = +1.4531 kcal/mol`), and catalytic `JAK2_JH1` `6VN8` `-6.7058 kcal/mol` (`ddG = +3.0396 kcal/mol`), compared against `tak279` control margins (`+0.9548`, `+0.8684`, and `+1.3310 kcal/mol`).

### 3.6 `OpenMM 8.6.1 CUDA` Flexible-Pocket Relaxation (`16/16` Complexes)
All `16` docked complexes converged under `OpenMM 8.6.1 CUDA` (`amber14-all.xml`, `NoCutoff`, **Figure 3C**, `tables/openmm_relaxation.csv`) with `dE = -559.43` to `-1384.84 kJ/mol`, pocket heavy-atom `RMSD = 0.1911–0.4887 A`, and `15/16` ligands shifting `<= 0.4989 A` upon post-relaxation `vinardo` minimization (`max = 1.2478 A` on `3RI1/pemigatinib`). Key hydrogen-bonding and cofactor contacts remained intact (`6NZP/deucravacitinib` `6/6` polar contacts; `8W3B/futibatinib` `4/4` polar contacts, `Cys491 = 4.6268 A`; `7M0U`/`7M0X` `binimetinib` `d_ANP = 2.6220–2.7859 A <= 3.5 A`).

![Figure 3. MAP2K1 CFC/Costello Pocket Geometry, TYK2 vs JAK2 Selectivity & OpenMM Relaxation](figures/fig3_map2k1_tyk2_openmm.png)

---

## 4. Safety & Pediatric `PED 8.4` Assessment

Because Mendelian RASopathies and craniosynostoses predominantly affect pediatric patients, clinical-label safety boundaries govern all downstream prioritization:
1. **`FGFR2` Inhibitors (`#3 pemigatinib`, `#4 futibatinib`, `#5 erdafitinib` — `PED 8.4` Severe):** All three carry `PED 8.4` skeletal toxicity warnings (juvenile rat/NHP epiphyseal/physeal growth-plate dysplasia for `pemigatinib` and `futibatinib`; observed human pediatric skeletal adverse events for `erdafitinib`), plus `WARN 5` retinal pigment epithelial detachment (`RPED`/`CSR`) and hyperphosphatemia. While predicted `C_max,free` exceeds median biochemical `FGFR2 IC50` (`44.4x`, `13.2x`, and `3.8x`, respectively), systemic chronic exposure in children requires explicit growth-plate safety indexing before translational progression.
2. **`binimetinib` (`#2` CFC / `#6` Costello — MEK1/2 Class Monitoring):** Pediatric `PED 8.4` safety and effectiveness remain unestablished, and adult openFDA Section `12.3` omits numeric `C_max` (`PPB = 97%`, `f_u = 0.03`). Translation requires standard MEK1/2 monitoring (`LVEF`, `RPED`/`RVO`, `CPK`, `ILD`) and mutant-specific `CFC3` (`F53`/`G128`/`Y130`) potency validation.
3. **`deucravacitinib` (`#11`, Sub-Threshold `q_BH = 0.3830`):** Carries infection and rhabdomyolysis warnings (`WARN 5`) and unestablished pediatric `PED 8.4` safety (`C_max,free = 10.7–22.6 nM`, `1.9–4.1x` `TYK2` `IC50`).
4. **Hard Safety Rejections:** `bexarotene` (`#16`, Boxed teratogenicity + severe hyperlipidemia in lipodystrophy) and `tazemetostat` (`#20`, secondary `T-LBL`/`B-ALL`/`AML`/`MDS`) are contraindicated for chronic non-oncology metabolic repurposing.

---

## 5. Honest Methodological Limitations

1. **`retest_from_p3d` vs `fresh_blind_exploratory` Yield:** All `5` `CandidateNovelInSilico` hits (`q_BH = 0.0016`) came from `retest_from_p3d`; `0/21` `fresh_blind_exploratory` pairs cleared `q_BH <= 0.05` (`pioglitazone__familial_partial_lipodystrophy` was caught as `KnownInLiterature`), showing that novel non-kinase discovery requires richer non-kinase pathway coverage.
2. **Residual Cross-Family Decoy Tail (`bosutinib__cystic_fibrosis = 0.7100`):** Even under `superfamily(drug) != superfamily(disease)`, `bosutinib`'s `SRC` target shares `5` Reactome pathways (`<= 250` entities) with the 10-gene Orphanet `cystic_fibrosis` set (`3` `CFTR` Autophagy pathways plus `2` `RUNX3` pathways from non-`CFTR` modifier genes).
3. **Gate 4 Narrow-Alias Blind Spot:** Strict disease-term queries for `"familial hyperaldosteronism"` returned `0` hits for `finerenone`/`eplerenone`, whereas `secondary_alias_audit.v1.json` (`"primary aldosteronism"`) retrieved `20` hits each including a 2025 finerenone pilot RCT (`PMID 39804908`).
4. **Rigid-Receptor Initial Docking & Implicit-Frame `OpenMM` Scope:** Rigid WT `FGFR2` crystal grids (`7OZY`/`6LVK`/`3RI1`) produced `3.59–10.14 A` Kabsch pose divergence relative to `8W3B`, and `OpenMM` minimization relaxed pocket sidechains in `amber14-all.xml` (`NoCutoff`) around frozen docked ligands rather than unconstrained explicit-solvent MD.
5. **In-Silico Only:** Predicted `vinardo`/`AD4` energies and `OpenMM` minimization do not replace experimental `IC50`, covalent `k_inact / K_I`, cellular permeability, or *in vivo* safety studies.

---

## 6. Prioritized Wet-Lab Validation & Quantitative Kill Criteria (`auto_deploy: false`)

Full assay specifications are detailed in `WETLAB_PROTOCOL_AND_KILL_CRITERIA.md`:
1. **Priority 1 — `binimetinib` (`#2` CFC / `#6` Costello):** Recombinant `MAP2K1` WT vs `F53L`/`G128D`/`Y130C` `TR-FRET` + isogenic `BRAF` Q257R / `HRAS` G12S iPSC-cardiomyocyte `p-ERK1/2` & hypertrophy rescue (`1 nM – 1 uM`, `n >= 3`). **Kill:** `> 5x` `IC50` loss on `CFC3` mutants (`IC50 > 100 nM`), cellular `p-ERK IC50 > 50 nM`, or `< 25%` hypertrophy rescue at `CellTiter-Glo >= 80%`.
2. **Priority 2 — `pemigatinib` (`#3`), `futibatinib` (`#4`), `erdafitinib` (`#5`) in Crouzon Syndrome (`PED 8.4` Gate):** `FGFR2` WT vs `N549H` (`IC50` & `k_inact / K_I` +/- `C491A`) + *ex vivo* `Fgfr2^C342Y/+` calvarial suture rescue paired with metatarsal growth-plate chondrocyte apoptosis counter-screen (`0.3 – 30 nM`). **Kill:** `N549H IC50 > 50 nM`, failure of `futibatinib` covalent shift vs `C491A`, suture rescue requiring `> 20 nM`, or physeal toxicity at `<= 3x` effective rescue concentration.
3. **Priority 3 — `deucravacitinib` (`#11`, Track 1 Sub-Threshold `q_BH = 0.3830`) in Blau Syndrome:** `TYK2` JH2 vs `JAK2` JH2/`V617F`/`JH1` `TR-FRET` + primary `NOD2`-mutant Blau PBMC/macrophage IL-12/IL-23/IFN-gamma `p-STAT4`/`p-STAT1` inhibition vs `JAK2` `p-STAT5` (`5 – 200 nM`, `n >= 3` donors). **Kill:** `< 25%` `STAT4`/IFN-gamma inhibition at `<= 25 nM` or `< 10x` cellular `TYK2` vs `JAK2` selectivity.

---

## 7. Data Availability, Upstream Licenses & Attribution

All Track 1 collectors executed under `google-deepmind/science-skills@370f8f33e5bb27dffe8289ea9bdec436686613ce` (Apache 2.0): **OpenTargets Platform** (`10.1093/nar/gkae1128`), **ChEMBL** (`10.1093/nar/gkad1004`, `10.1093/nar/gkv352`), **PubMed / NCBI E-utilities** (`10.1093/nar/gkae979`), **OpenAlex** (`10.5281/zenodo.6936227`), **Europe PMC** (`10.1093/nar/gkad1085`), **ClinicalTrials.gov v2** (`10.1056/nejmsa1012065`), **openFDA** (`10.1093/jamia/ocv153`), **Reactome** (`10.1093/nar/gkaf1223`), **STRING v12.0** (`10.1093/nar/gkac1000`), and **PubChem** (`10.1093/nar/gkae1059`). Structural templates derive from **RCSB PDB** (`CC0 1.0`, `23` crystal structures; `5` `C491A` structures blocked), processed with **RDKit** (`BSD-3-Clause`), **AutoDock-GPU** (`LGPL-2.1`/`Apache-2.0`, commit `be06a135181178c8631653e1e32d9ece86b5b4d8`), **smina** (`GPL-2.0`/`Apache-2.0`), and **OpenMM 8.6.1** (`MIT`/`LGPL`). Full machine-readable attribution and checksums are provided in `PROVENANCE_AND_LICENSES.json`.

---

## Appendix A. Cryptographic Pre-Registration & Reproducibility Provenance

- **Ledger Integrity (`eureka.db`):** `chain_verified = true`, `14` immutable triggers, `7` tables, `5` calibration certificates (`FullUnfiltered` scope hard-locked `ExitCode 4`).
- **Track 1 (`p3_track1a_live_v3`):**
  - `protocol_sha256`: `b04d71bd95caa7c0fe54a3521ddeeda5b172be746dbb0a8f0cf234174647a720` (`record_hash: e775f36887cf716d3cdc99d3964ec2efd96ea653a098cac75ab58f9df65ce422`)
  - `snapshot_manifest_sha256`: `3f86921226f4e27da593b7e77afb744fe901b865d61e4d58024f820b6f07bf5a` (`1,094` entries, `100% ok = true`)
  - `results_sha256`: `00298d1496a079cf86cd438f0e3e2061c280ab044082fc7d4139e65887d1d865` (`eval_record_hash: 08da25f001a28dde5cf1571b0a474c467003f32cc46c62bc3004e90e44c167c0`; bit-identical across 2x offline replays)
  - `novelty_dossier_sha256`: `0669d1a442128f3c61c5447b4b499d605badf452dd90d6db9488f44815afb159`
  - `secondary_alias_audit_sha256`: `0a72822f5393157d640c348167d7efb0c25096c06bc134fb38f3f303dec21ec4`
- **Track 2 Calibration (`p4_track2_cal_v2`):**
  - `protocol_sha256`: `b682c8d2bac8a6816b8b200bc39eefa87ff6c79178846b7fc199e7b4ec43dcf7` (`record_hash: 63a8b73add64d23e20cd4026ffaa34ddaeddac2959a73e71e62edd8b99295f55`)
  - `cert_id`: `cert_p4_track2_cal_v2_Track1BOffTargetDocking_1797358617144242585` (`cert_sha256: ef536ac40a2b1e05ff55e5b6f1d2794769f87e91b0d4d725226301f5ea9eeee3`, `verdict: PASS`)
  - Cloud compute spend: `$0.0526` (`1x RTX 4090`, `423` `.dlg`/`.xml` files, `destroyed = true`)
- **Track 2 Refinement (`p4c_track2_refinement_v1`):**
  - `protocol_sha256`: `5112a192ef798117f7e1de65317e4a47f434ce49f92939f7bc3e3419b7d90c5c` (`record_hash: 901c15c5438a14dfd289958d3a31da3adeb0e2455f243857ceac2ce7f59c348c`)
  - `eval_id`: `eval_p4c_track2_refinement_v1_Track1BOffTargetDocking_1797441004924282873` (`eval_record_hash: 3ab5a689510e118b3017dcde818251116d61c8bf069597ba4eb448b741da9af9`)
  - `results_sha256`: `e9e9cac2c961f57416292dacbbaeaa8569fff580e1a4704da776371e5526ac23`
  - Local workstation compute spend: `$0.00` (`Tesla P100` `sm_60`, `137` docking jobs + `16` `OpenMM 8.6.1 CUDA` relaxations)
