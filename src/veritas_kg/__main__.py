"""Unified CLI entry point for Veritas-KG (`python -m veritas_kg <command>`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from veritas_kg import __version__
from veritas_kg.config import PROJECT_ROOT
from veritas_kg.engine import VeritasEngine
from veritas_kg.evals.__main__ import main as evals_main
from veritas_kg.evals.dataset import EVAL_PERSONAS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="veritas-kg",
        description=f"Veritas-KG v{__version__} — Enterprise Knowledge Graph, Hybrid RAG & Audit Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # serve
    p_serve = sub.add_parser("serve", help="Run the FastAPI server and interactive Swiss UI console.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8001)

    # eval
    p_eval = sub.add_parser("eval", help="Run the 40-case bilingual, temporal & RBAC security benchmark.")
    p_eval.add_argument("--save-reports", action="store_true")
    p_eval.add_argument("--top-k", type=int, default=5)

    # export-audit
    p_exp = sub.add_parser("export-audit", help="Export a SHA-256-sealed compliance audit dossier.")
    p_exp.add_argument("--persona", choices=sorted(EVAL_PERSONAS.keys()), default="internal_auditor")
    p_exp.add_argument("--format", choices=["json", "markdown"], default="markdown")
    p_exp.add_argument("--fx", type=float, default=98.5, help="ALL/EUR exchange rate for parity audit.")
    p_exp.add_argument("--as-of", dest="as_of_date", default=None, help="Optional YYYY-MM-DD cutoff.")
    p_exp.add_argument("--output", type=Path, required=True)

    args = parser.parse_args(argv)

    if args.command == "serve":
        uvicorn.run("veritas_kg.api.app:app", host=args.host, port=args.port)
        return 0

    if args.command == "eval":
        eval_argv = ["--top-k", str(args.top_k)]
        if args.save_reports:
            eval_argv.append("--save-reports")
        return evals_main(eval_argv)

    if args.command == "export-audit":
        user = EVAL_PERSONAS[args.persona]
        with VeritasEngine(":memory:") as engine:
            engine.ingest_directory(PROJECT_ROOT / "data" / "corpus")
            bundle = engine.export_audit_bundle(
                user,
                fx_eur_to_all=args.fx,
                as_of_date=args.as_of_date,
            )
            args.output.parent.mkdir(parents=True, exist_ok=True)
            if args.format == "markdown":
                args.output.write_text(engine.exporter.render_markdown_dossier(bundle), encoding="utf-8")
            else:
                args.output.write_text(
                    json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8"
                )
        print(f"Exported signed audit dossier to {args.output} (SHA-256: {bundle['bundle_sha256']})")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
