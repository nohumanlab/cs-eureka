# CS-Eureka Prioritized Wet-Lab Validation Protocol & Quantitative Kill Criteria

> **Epistemic Hygiene Notice (`IN-SILICO ONLY`, `auto_deploy: false`):** Every computational rank, binding affinity, decoy percentile, selectivity margin, and `OpenMM` relaxation metric summarized in this brief is an **IN-SILICO CANDIDATE ASSESSMENT ONLY — NOT wet-lab binding confirmation, NOT cellular efficacy, and NOT medical advice**. No external wet-lab contracting, patient dosing, or regulatory submission is authorized without explicit human investigator and IRB/IACUC approval.

---

## 1. Executive Summary of Prioritized Candidates

| Priority Tier | Candidate Pair (`drug__disease`) | Track 1 `q_BH` (`p_perm`) | Gate 4 Prior Literature | Free-Plasma Exposure (`C_max,free` vs Biochemical Potency) | Track 2 3D Structural Summary (`IN-SILICO ONLY`) | Mandatory Safety / Counter-Screen Gate |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Priority 1** | `binimetinib__cfc_syndrome` (`#2`) & `binimetinib__costello_syndrome` (`#6`) | `0.0016` (`0.0001`) | `0` (`CandidateNovelInSilico`, `0` secondary alias hits in CFC/Costello) | `MAP2K1` `IC50 = 12.0 nM` (`n=1`), `Kd = 45.0 nM`; `MAP2K2` `Kd = 36.0 nM` (`PPB = 97%`, `f_u = 0.03`; numeric adult `C_max` omitted in openFDA `12.3`) | `7M0U` `vinardo = -12.7987 kcal/mol` (`100.0%ile`, `30/30` decoys, `d_ANP = 2.7756 A`); `7M0X` post-`OpenMM` `-11.5093 kcal/mol` (`d_ANP = 2.6642 A`); `B:GLY128` at `3.73–4.81 A` | `PED 8.4` unestablished; MEK1/2 class monitoring (`LVEF`, `RPED`, `RVO`, `CPK`, `ILD`); test `CFC3` `F53`/`G128`/`Y130` variants |
| **Priority 2A** | `pemigatinib__crouzon_syndrome` (`#3`) | `0.0016` (`0.0001`) | `0` (`CandidateNovelInSilico`, `0` secondary alias hits) | `C_max,free = 22.2 nM` (`92.4x` `FGFR2` min `0.24 nM` / `44.4x` med `0.50 nM`, `n=14`) | `FGFR2` WT mean `-8.6581 kcal/mol` vs `N549H` (`8W3B`) `-8.6335 kcal/mol` (`ddG = +0.0246`, `76.7%ile`); `OpenMM` `8W3B` `-9.1970 kcal/mol` (`lig_RMSD = 0.0879 A`) | **Mandatory `PED 8.4` Gate:** severe juvenile rat/NHP epiphyseal/physeal growth-plate dysplasia, `RPED`, hyperphosphatemia |
| **Priority 2B** | `futibatinib__crouzon_syndrome` (`#4`) | `0.0016` (`0.0001`) | `0` (`CandidateNovelInSilico`, `0` secondary alias hits) | `C_max,free ~ 17.2 nM` (`47.8x` `FGFR2` min `0.36 nM` / `13.2x` med `1.30 nM`, `n=23`) | `8W3B` (`N549H`) pre-reactive `-14.0263 kcal/mol` (`100.0%ile`, `TZ0` RMSD `0.7155 A`); covalent `AD4` `-14.4200 kcal/mol` (`Cys491.SG..C_beta = 1.8281 A`) | **Mandatory `PED 8.4` Gate:** juvenile bone/cartilage lesions, ectopic mineralization, `RPED`, hyperphosphatemia |
| **Priority 2C** | `erdafitinib__crouzon_syndrome` (`#5`) | `0.0016` (`0.0001`) | `0` (`CandidateNovelInSilico`, `0` secondary alias hits) | `C_max,free = 9.4 nM` (`174.0x` `FGFR2` min `0.054 nM` / `3.8x` med `2.50 nM`, `n=19`) | `8W3B` (`N549H`) `-10.2441 kcal/mol` (`96.7%ile`, `ddG = -1.3788` vs WT mean `-8.8653 kcal/mol`); `OpenMM` `8W3B` `-10.1530 kcal/mol` (`lig_RMSD = 0.2825 A`) | **Mandatory `PED 8.4` Gate:** clinical human pediatric skeletal adverse events reported, `CSR`/`RPED`, hyperphosphatemia |
| **Priority 3 (Sub-Threshold)** | `deucravacitinib__blau_syndrome` (`#11`) | **`0.3830` (NOT FDR-sig)** (`0.0416`) | `0` Blau studies (`1` unrelated IBD hit in secondary audit) | `C_max,free = 10.7–22.6 nM` (`1.9–4.1x` `TYK2` min `5.5 nM` / `1.9–4.0x` med `5.7 nM`) | `TYK2_JH2` mean `-9.7454 kcal/mol` (`6NZP` `-10.4767`, `100.0%ile`) vs `JAK2_JH2` (`ddG = +1.4033`), `V617F` (`+1.4531`), `JAK2_JH1` (`+3.0396`) | **Track 1 sub-threshold (`q_BH = 0.3830`)**; infection and rhabdomyolysis warnings (`WARN 5`); `PED 8.4` unestablished |

---

## 2. Detailed Assay Designs & Quantitative Go / No-Go Kill Criteria

### 2.1 Priority 1 — `binimetinib` (`MEK162`) in CFC (`#2`) and Costello (`#6`) Syndromes
- **Scientific Rationale:** `binimetinib` matches causal `MAP2K1`/`MAP2K2` directly (`#2` CFC) and 2-hop downstream of `HRAS` (`#6` Costello), maintaining `d_ANP = 2.6208–2.7756 A <= 3.5 A` across both neutral (`0`) and anionic (`-1`) hydroxamate protomers. However, `B:GLY128` sits within `3.73–4.81 A` (`CA` `4.69–5.62 A`), `B:TYR130` within `6.51–7.72 A`, and `B:PHE53` within `7.45–8.74 A` of docked `binimetinib`, creating direct mutation-sensitivity risk for `CFC3` variants.
- **Stage 1 Biochemical Assay:** Recombinant human `MAP2K1` WT vs `F53L`, `G128D`, and `Y130C` coupled to `BRAF`-activated `ERK1/2` phosphorylation (`HTRF`/`TR-FRET`, 10-point dose-response `0.1 nM – 10 uM`, `n >= 3` independent runs, `selumetinib` and `trametinib` controls).
- **Stage 2 Cellular Functional Assay:** Isogenic human iPSC-derived cardiomyocytes and neural-crest progenitors carrying `BRAF` Q257R (CFC) and `HRAS` G12S (Costello) treated with `1 nM – 1 uM` `binimetinib` (`n >= 3` biological replicates, DMSO vehicle + `selumetinib` benchmark), measuring `p-ERK1/2 (Thr202/Tyr204)`, `NPPA`/`NPPB` hypertrophy transcripts, and `CellTiter-Glo` viability.
- **Quantitative Kill Criteria:**
  1. **Biochemical Kill:** `> 5x` `IC50` shift on any tested `CFC3` variant (`F53L`, `G128D`, or `Y130C`) relative to WT (`IC50 > 100 nM`).
  2. **Cellular Kill:** `p-ERK1/2` `IC50 > 50 nM`, or cardiomyocyte hypertrophy marker rescue `< 25%` at non-cytotoxic concentrations (`CellTiter-Glo >= 80%` of DMSO control).

### 2.2 Priority 2 — `pemigatinib` (`#3`), `futibatinib` (`#4`), and `erdafitinib` (`#5`) in Crouzon Syndrome (`FGFR2` WT & `N549H`) with Mandatory `PED 8.4` Counter-Screen
- **Scientific Rationale:** All three `FGFR2` inhibitors achieve `q_BH = 0.0016` in Track 1 and maintain `C_max,free > 3.8x–44.4x` `FGFR2` median `IC50`, with `futibatinib` showing strong engagement of the `N549H` (`8W3B`) mutant pocket (`-14.0263 kcal/mol` pre-reactive; `-14.4200 kcal/mol` covalent `Cys491` adduct). Because Crouzon craniosynostosis is a pediatric developmental condition and all three drugs carry severe `PED 8.4` epiphyseal/physeal growth-plate warnings, efficacy testing MUST be paired with a quantitative skeletal toxicity counter-screen from Day 1.
- **Stage 1 Biochemical & Covalent Assay:** Recombinant `FGFR2` WT vs Crouzon `N549H` kinase inhibition (`IC50` across ATP `K_m` and `1 mM` ATP), plus time-dependent `k_inact / K_I` and `C491A` site-directed mutant specificity control for `futibatinib`.
- **Stage 2 *Ex Vivo* Suture Rescue + `PED 8.4` Counter-Screen:** Murine `Fgfr2^C342Y/+` calvarial suture organ culture (`0.3 – 30 nM`, `n >= 4` explants/group) measuring premature suture fusion rescue (`micro-CT` / histology) paired in the same concentration range with **metatarsal growth-plate chondrocyte proliferation/apoptosis (`TUNEL` / BrdU)** and retinal pigment epithelium (`ARPE-19`) viability counter-screens.
- **Quantitative Kill Criteria:**
  1. **Target Engagement Kill:** `FGFR2 N549H` biochemical `IC50 > 50 nM` or failure of `futibatinib` to demonstrate covalent `C491`-dependent potency shift vs `C491A`.
  2. **Therapeutic Window / `PED 8.4` Kill:** Failure to rescue calvarial suture fusion at `<= 20 nM` free drug, or metatarsal physeal chondrocyte suppression/apoptosis occurring at `<= 3x` the minimum effective suture-rescue concentration.

### 2.3 Priority 3 (Track 1 Sub-Threshold `q_BH = 0.3830`) — `deucravacitinib` (`#11`) in Blau Syndrome
- **Scientific Rationale & Epistemic Boundary:** `#11 deucravacitinib__blau_syndrome` failed Track 1 FDR significance (`p_perm = 0.0416`, `q_BH = 0.3830 > 0.05`) and is evaluated strictly as an exploratory structural hypothesis. In Track 2, `deucravacitinib` retains `+1.4033 kcal/mol` margin over `JAK2` JH2 WT, `+1.4531 kcal/mol` over `JAK2 V617F`, and `+3.0396 kcal/mol` over catalytic `JAK2` JH1 (`6VN8`), consistent with `C_max,free = 10.7–22.6 nM` (`1.9–4.1x` `TYK2` `IC50`).
- **Stage 1 Domain Selectivity Assay:** `TYK2` JH2 vs `JAK2` JH2 (`WT` and `V617F`) and `JAK2` JH1 `TR-FRET` ligand-displacement binding assay.
- **Stage 2 Primary Patient-Cell Assay:** Primary `NOD2`-mutant (`R334W`/`R334Q`) Blau syndrome patient PBMC / monocyte-derived macrophage cultures (`5 – 200 nM` `deucravacitinib`, `n >= 3` donors, DMSO + anti-TNF comparator) measuring IL-12/IL-23/IFN-gamma-driven `p-STAT1`/`p-STAT4` and granuloma aggregate suppression vs GM-CSF-driven `JAK2` `p-STAT5` counter-screen.
- **Quantitative Kill Criteria:**
  1. **Efficacy Kill:** `< 25%` inhibition of `p-STAT4`/IFN-gamma cytokine signature at `<= 25 nM` free drug (`C_max,free` ceiling `22.6 nM`).
  2. **Selectivity Kill:** `< 10x` cellular `TYK2` (`p-STAT4`) vs `JAK2` (`p-STAT5`) selectivity margin.

---

## 3. Rejected & Deprioritized Track 1 Candidates (Do Not Advance)

- **`bexarotene__familial_partial_lipodystrophy` (`#16`, `q_BH = 0.3955`):** **REJECTED (Safety Contraindication).** Carries FDA **Boxed Warning** (teratogenicity) and `WARN 5` severe hyperlipidemia/hypertriglyceridemia and pancreatitis risks, which directly exacerbate baseline severe hypertriglyceridemia in familial partial lipodystrophy.
- **`tazemetostat__familial_partial_lipodystrophy` (`#20`, `q_BH = 0.6341`):** **REJECTED (Safety Contraindication).** Carries `WARN 5` secondary hematologic malignancy risk (`T-LBL`/`B-ALL`/`AML`/`MDS`), unacceptable for chronic non-oncology metabolic disease.
- **`finerenone__familial_hyperaldosteronism` (`#10`, `q_BH = 0.3830`) & `eplerenone__familial_hyperaldosteronism` (`#12`, `q_BH = 0.3830`):** **DEPRIORITIZED (Not Novel).** Secondary broad-alias PubMed audit (`"primary aldosteronism"`) returned `20` hits each, including a 2025 finerenone primary aldosteronism pilot RCT (`PMID 39804908`) and 2025 Endocrine Society guideline (`PMID 40658500`).
