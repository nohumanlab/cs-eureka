#!/usr/bin/env python3
"""Scoped thin read-only transport bridge for google-deepmind/science-skills@370f8f33.

Strict Boundary Rules:
- Pure read-only JSON transport only; ZERO policy, FDR, biosecurity, or ledger logic.
- Must run under a scrubbed empty HOME (no .env reads; secret-store policy enforced strictly in Rust).
- Zero sqlite3, zero socket, zero http.server, zero direct urllib outside upstream skills.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import signal
import subprocess
import tempfile

MAX_TIMEOUT_SECS = 45

ALLOWED_SKILLS = {
    "opentargets": ("opentargets_database/scripts/query_opentargets.py", "before_subcmd"),
    "chembl": ("chembl_database/scripts/chembl_api.py", "flag"),
    "openalex": ("literature_search_openalex/scripts/openalex_cli.py", "stdout"),
    "pubmed": ("pubmed_database/scripts/pubmed_api.py", "first_pos"),
    "europepmc": ("literature_search_europepmc/scripts/europepmc_api.py", "flag"),
    "clinicaltrials": ("clinical_trials_database/scripts/clinical_trials_api.py", "flag"),
    "openfda": ("openfda_database/scripts/openfda_query.py", "flag"),
    "reactome": ("reactome_database/scripts/reactome_analysis.py", "flag"),
    "biorxiv": ("literature_search_biorxiv/scripts/search_by_doi.py", "stdout"),
    "alphafold_db": ("alphafold_database_fetch_and_analyze/scripts/fetch_structure.py", "dir_flag"),
    "foldseek": ("foldseek_structural_search/scripts/search.py", "flag"),
    "alphagenome": ("alphagenome_single_variant_analysis/scripts/lookup_gene_info.py", "stdout"),
}


def verify_clean_sandbox_home() -> None:
    home_raw = os.environ.get("HOME", "").strip()
    if not home_raw:
        raise SystemExit("FAIL-CLOSED: scrubbed HOME environment variable unset")
    home = pathlib.Path(home_raw)
    if not home.is_absolute() or not home.is_dir():
        raise SystemExit("FAIL-CLOSED: scrubbed HOME directory invalid or missing")
    for forbidden in (".env",):
        p = home / forbidden
        if p.exists() or p.is_symlink():
            raise SystemExit("FAIL-CLOSED: secret file detected in sandbox HOME")


def resolve_allowlisted_script(skills_root: pathlib.Path, source: str) -> tuple[pathlib.Path, str, str]:
    if source not in ALLOWED_SKILLS:
        raise SystemExit(f"FAIL-CLOSED: unallowlisted transport source `{source}`")
    rel_script, output_mode = ALLOWED_SKILLS[source]
    root_resolved = skills_root.resolve()
    script_path = (skills_root / rel_script).resolve()
    if not script_path.is_file() or root_resolved not in script_path.parents:
        raise SystemExit(f"FAIL-CLOSED: invalid skill script path `{script_path}`")
    script_sha = hashlib.sha256(script_path.read_bytes()).hexdigest()
    return script_path, output_mode, script_sha


def resolve_uv_binary(uv_bin_arg: str | None) -> str:
    candidate = uv_bin_arg.strip() if uv_bin_arg else shutil.which("uv")
    if not candidate or not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
        raise SystemExit("FAIL-CLOSED: executable uv binary missing for PEP 723 skill transport")
    return candidate


def validate_skill_args(source: str, skill_args: list[str]) -> None:
    for arg in skill_args:
        opt = arg.split("=", 1)[0]
        bad_out = arg == "--" or (opt.startswith("-o") and not opt.startswith("--")) or (
            opt.startswith("--o") and ("--output".startswith(opt) or "--output-dir".startswith(opt))
        )
        bad_dl = (source == "openalex" and arg == "download-pdf") or (source == "europepmc" and arg == "download_pdf")
        bad_reactome = source == "reactome" and (
            (opt.startswith("--f") and "--file".startswith(opt))
            or (opt.startswith("--u") and "--url".startswith(opt))
            or arg.endswith(("-form", "-form-projection", "-url", "-url-projection"))
        )
        if bad_out or bad_dl or bad_reactome:
            raise SystemExit(f"FAIL-CLOSED: forbidden override argument `{arg}` in skill_args")


def run_skill_transport(
    skills_root: pathlib.Path, source: str, skill_args: list[str], timeout_secs: int, uv_bin: str | None = None,
) -> dict[str, object]:
    validate_skill_args(source, skill_args)
    uv_exe = resolve_uv_binary(uv_bin)
    script_path, output_mode, script_sha = resolve_allowlisted_script(skills_root, source)
    with tempfile.TemporaryDirectory(prefix="cs_eureka_bridge_") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        tmp_root = pathlib.Path(tmp_dir)
        out_path = tmp_root / "out.json"
        uv_prefix = [uv_exe, "run", "--offline", "--no-project", "--quiet", str(script_path)]
        if output_mode == "flag":
            cmd = [*uv_prefix, *skill_args, "--output", str(out_path)]
        elif output_mode == "before_subcmd":
            cmd = [*uv_prefix, "--output", str(out_path), *skill_args]
        elif output_mode == "first_pos":
            cmd = [*uv_prefix, str(out_path), *skill_args]
        elif output_mode == "dir_flag":
            cmd = [*uv_prefix, *skill_args, "--output-dir", str(tmp_root)]
        else:
            cmd = [*uv_prefix, *skill_args]
        proc = subprocess.Popen(
            cmd, cwd=tmp_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True
        )
        try:
            stdout_text, _ = proc.communicate(timeout=timeout_secs)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            raise SystemExit(f"FAIL-CLOSED: upstream skill `{source}` timed out after {timeout_secs}s") from exc
        if output_mode == "stdout":
            raw_text = stdout_text.strip()
        elif output_mode == "dir_flag":
            meta_files = sorted(tmp_root.glob("*-metadata.json"))
            raw_text = (
                meta_files[0].read_text(encoding="utf-8") if meta_files
                else json.dumps({"files": sorted(p.name for p in tmp_root.iterdir())})
            )
        else:
            raw_text = out_path.read_text(encoding="utf-8") if out_path.exists() else ""
    payload = raw_text.encode("utf-8")
    return {
        "source": source, "script_sha256": script_sha, "returncode": proc.returncode,
        "payload_sha256": hashlib.sha256(payload).hexdigest(), "payload": raw_text,
    }


def main() -> None:
    verify_clean_sandbox_home()
    parser = argparse.ArgumentParser(description="CS-Eureka thin read-only science-skills adapter")
    parser.add_argument("--source", required=True, choices=sorted(ALLOWED_SKILLS.keys()))
    parser.add_argument("--skills-root", required=True)
    parser.add_argument("--uv-bin", default=None)
    parser.add_argument("--timeout-secs", type=int, default=MAX_TIMEOUT_SECS)
    parser.add_argument("--dry-run", action="store_true", default=False)
    parser.add_argument("--live", action="store_true", default=False)
    parser.add_argument("skill_args", nargs=argparse.REMAINDER)
    ns = parser.parse_args()

    if ns.timeout_secs < 1 or ns.timeout_secs > MAX_TIMEOUT_SECS:
        raise SystemExit(f"FAIL-CLOSED: --timeout-secs must be within 1..={MAX_TIMEOUT_SECS}")

    extra = ns.skill_args[1:] if ns.skill_args and ns.skill_args[0] == "--" else list(ns.skill_args)
    validate_skill_args(ns.source, extra)
    if ns.dry_run or not ns.live:
        _, _, script_sha = resolve_allowlisted_script(pathlib.Path(ns.skills_root), ns.source)
        dry_payload = json.dumps({"ok": True, "dry_run": True, "source": ns.source, "args": extra})
        print(json.dumps({
            "ok": True, "dry_run": True, "source": ns.source, "script_sha256": script_sha,
            "returncode": 0, "payload_sha256": hashlib.sha256(dry_payload.encode("utf-8")).hexdigest(),
            "payload": dry_payload,
        }))
        return

    res = run_skill_transport(
        pathlib.Path(ns.skills_root),
        ns.source,
        extra,
        ns.timeout_secs,
        uv_bin=ns.uv_bin,
    )
    print(json.dumps(res))


if __name__ == "__main__":
    main()
