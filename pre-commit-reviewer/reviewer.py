"""Pre-Commit Reviewer — micro-agente local para inspecao de git diff staged."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Iterable


CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".go", ".rb", ".java"}
TEST_HINTS = ("test_", "_test.", ".test.", ".spec.", "tests/", "__tests__/", "Test.php")
LOCK_OR_GENERATED = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "poetry.lock",
    ".min.js",
    ".min.css",
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Chave ou segredo hardcoded em atribuicao",
        re.compile(
            r"""(?i)\b(api_?key|api_?secret|secret_?key|webhook_?token|access_?token|auth_?token|client_?secret|password|passwd)\b\s*[:=]\s*["']([A-Za-z0-9_\-\.]{8,})["']"""
        ),
    ),
    (
        "Token estilo GitHub detectado",
        re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "Chave estilo AWS Access Key detectada",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "Cabecalho de chave privada detectado",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "Header Authorization Bearer hardcoded",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-\._~\+/]{16,}={0,2}\b"),
    ),
)

DEBUG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("console.log/debug deixado no codigo", re.compile(r"\bconsole\.(log|debug|trace)\s*\(")),
    ("debugger deixado no codigo", re.compile(r"\bdebugger\s*;?")),
    ("Helper de debug dd()/dump()/var_dump() detectado", re.compile(r"\b(dd|dump|var_dump)\s*\(")),
    ("breakpoint() ou pdb.set_trace() detectado", re.compile(r"\b(breakpoint|pdb\.set_trace)\s*\(")),
    ("print() de debug detectado em codigo de aplicacao", re.compile(r"^\s*print\s*\(")),
)

CONFLICT_PATTERN = re.compile(r"^(<{7}\s|={7}$|>{7}\s)")
TODO_PATTERN = re.compile(r"\b(FIXME|HACK|XXX)\b")
HUNK_PATTERN = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Finding:
    severity: str  # CRITICAL | WARNING | INFO
    rule: str
    file: str
    line: int | None
    message: str
    snippet: str = ""
    suggestion: str = ""


@dataclass
class FileSummary:
    path: str
    added: int = 0
    removed: int = 0
    is_test: bool = False
    is_binary: bool = False
    risk: str = "clean"  # critical | warning | info | clean


@dataclass
class ReviewReport:
    status: str  # PASS | WARN | BLOCKED
    risk_score: int
    total_files: int
    total_added: int
    total_removed: int
    files: list[FileSummary] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    checklist: list[dict[str, object]] = field(default_factory=list)


def is_test_file(path: str) -> bool:
    normalized = path.replace("\\", "/")
    return any(hint in normalized for hint in TEST_HINTS)


def is_code_file(path: str) -> bool:
    if any(path.endswith(suffix) for suffix in LOCK_OR_GENERATED):
        return False
    return Path(path).suffix.lower() in CODE_EXTENSIONS


def parse_unified_diff(diff_text: str) -> tuple[dict[str, FileSummary], list[tuple[str, int, str]]]:
    """Extrai resumo por arquivo e apenas as linhas adicionadas (+) com numero de linha."""
    files: dict[str, FileSummary] = {}
    added_lines: list[tuple[str, int, str]] = []

    current_file: str | None = None
    next_line_num = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            parts = raw_line.split(" ")
            b_path = parts[-1] if len(parts) >= 4 else ""
            if b_path.startswith("b/"):
                b_path = b_path[2:]
            current_file = b_path or None
            if current_file and current_file not in files:
                files[current_file] = FileSummary(path=current_file, is_test=is_test_file(current_file))
            next_line_num = 0
            continue

        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            current_file = target
            if current_file not in files:
                files[current_file] = FileSummary(path=current_file, is_test=is_test_file(current_file))
            continue

        if raw_line.startswith("--- "):
            continue

        if raw_line.startswith("Binary files ") and current_file:
            files[current_file].is_binary = True
            continue

        hunk_match = HUNK_PATTERN.match(raw_line)
        if hunk_match:
            next_line_num = int(hunk_match.group(1))
            continue

        if current_file is None:
            continue

        summary = files[current_file]
        if raw_line.startswith("+"):
            content = raw_line[1:]
            summary.added += 1
            added_lines.append((current_file, max(next_line_num, 1), content))
            next_line_num += 1
        elif raw_line.startswith("-"):
            summary.removed += 1
        elif raw_line.startswith(" "):
            next_line_num += 1

    return files, added_lines


def analyze_diff(
    diff_text: str,
    large_file_threshold: int = 250,
    ignore_debug_in_tests: bool = True,
) -> ReviewReport:
    """Analisa um diff unificado e gera relatorio estruturado com checklist."""
    files_map, added_lines = parse_unified_diff(diff_text)
    findings: list[Finding] = []

    for file_path, line_num, content in added_lines:
        if CONFLICT_PATTERN.match(content):
            findings.append(
                Finding(
                    severity="CRITICAL",
                    rule="conflict-marker",
                    file=file_path,
                    line=line_num,
                    message="Marcador de conflito Git encontrado em linha adicionada.",
                    snippet=content.strip(),
                    suggestion="Resolva o conflito e remova os marcadores antes do commit.",
                )
            )
            continue

        secret_hit = False
        for msg, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(
                    Finding(
                        severity="CRITICAL",
                        rule="hardcoded-secret",
                        file=file_path,
                        line=line_num,
                        message=msg,
                        snippet=content.strip(),
                        suggestion="Mova a credencial para variavel de ambiente (.env) fora do Git.",
                    )
                )
                secret_hit = True
                break
        if secret_hit:
            continue

        file_is_test = files_map[file_path].is_test
        if not (ignore_debug_in_tests and file_is_test):
            for msg, pattern in DEBUG_PATTERNS:
                if pattern.search(content):
                    findings.append(
                        Finding(
                            severity="WARNING",
                            rule="debug-statement",
                            file=file_path,
                            line=line_num,
                            message=msg,
                            snippet=content.strip(),
                            suggestion="Remova o log temporario ou substitua por logger estruturado.",
                        )
                    )
                    break

        todo_match = TODO_PATTERN.search(content)
        if todo_match:
            findings.append(
                Finding(
                    severity="INFO",
                    rule="fixme-marker",
                    file=file_path,
                    line=line_num,
                    message=f"Marcador {todo_match.group(1)} adicionado no diff.",
                    snippet=content.strip(),
                    suggestion="Confirme se a pendencia pode ficar para depois ou abre issue.",
                )
            )

    code_changed = False
    tests_changed = False
    for summary in files_map.values():
        if summary.is_test and (summary.added > 0 or summary.removed > 0):
            tests_changed = True
        elif is_code_file(summary.path) and summary.added > 0:
            code_changed = True

        if summary.added > large_file_threshold:
            findings.append(
                Finding(
                    severity="WARNING",
                    rule="large-diff",
                    file=summary.path,
                    line=None,
                    message=f"Arquivo com {summary.added} linhas adicionadas (limite: {large_file_threshold}).",
                    suggestion="Considere quebrar o commit em partes menores e mais faceis de revisar.",
                )
            )

    if code_changed and not tests_changed:
        findings.append(
            Finding(
                severity="WARNING",
                rule="missing-tests",
                file="(conjunto staged)",
                line=None,
                message="Codigo de aplicacao alterado sem nenhum arquivo de teste no stage.",
                suggestion="Adicione ou atualize testes unitarios cobrindo o novo comportamento.",
            )
        )

    severity_rank = {"clean": 0, "info": 1, "warning": 2, "critical": 3}
    for finding in findings:
        if finding.file in files_map:
            sev_key = finding.severity.lower()
            cur_key = files_map[finding.file].risk
            if severity_rank.get(sev_key, 0) > severity_rank.get(cur_key, 0):
                files_map[finding.file].risk = sev_key

    critical_count = sum(1 for f in findings if f.severity == "CRITICAL")
    warning_count = sum(1 for f in findings if f.severity == "WARNING")
    info_count = sum(1 for f in findings if f.severity == "INFO")

    risk_score = min(100, critical_count * 45 + warning_count * 15 + info_count * 5)
    if critical_count > 0:
        status = "BLOCKED"
    elif warning_count > 0:
        status = "WARN"
    else:
        status = "PASS"

    checklist = build_checklist(findings, code_changed, tests_changed)
    summaries = list(files_map.values())

    return ReviewReport(
        status=status,
        risk_score=risk_score,
        total_files=len(summaries),
        total_added=sum(f.added for f in summaries),
        total_removed=sum(f.removed for f in summaries),
        files=summaries,
        findings=findings,
        checklist=checklist,
    )


def build_checklist(
    findings: Iterable[Finding],
    code_changed: bool,
    tests_changed: bool,
) -> list[dict[str, object]]:
    finding_list = list(findings)
    has_secret = any(f.rule == "hardcoded-secret" for f in finding_list)
    has_conflict = any(f.rule == "conflict-marker" for f in finding_list)
    has_debug = any(f.rule == "debug-statement" for f in finding_list)
    has_large = any(f.rule == "large-diff" for f in finding_list)

    items: list[dict[str, object]] = [
        {
            "done": not has_secret,
            "label": "Nenhuma credencial, token ou senha hardcoded no diff",
        },
        {
            "done": not has_conflict,
            "label": "Nenhum marcador de conflito Git pendente",
        },
        {
            "done": not has_debug,
            "label": "Logs e breakpoints temporarios removidos do codigo",
        },
    ]

    if code_changed:
        items.append(
            {
                "done": tests_changed,
                "label": "Alteracoes de codigo acompanhadas de testes atualizados",
            }
        )

    if has_large:
        items.append(
            {
                "done": False,
                "label": "Confirmar se o diff extenso nao mistura mudancas nao relacionadas",
            }
        )

    return items


def read_staged_diff(repo_path: str = ".") -> str:
    result = subprocess.run(
        ["git", "diff", "--staged", "--unified=3"],
        cwd=repo_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Falha ao executar git diff --staged")
    return result.stdout


def format_markdown(report: ReviewReport) -> str:
    lines = [
        f"## Pre-Commit Review — `{report.status}` (Risk Score: {report.risk_score}/100)",
        "",
        f"- **Arquivos:** {report.total_files} | **Linhas:** +{report.total_added} / -{report.total_removed}",
        f"- **Achados:** {len(report.findings)}",
        "",
    ]
    if report.findings:
        lines.append("### Pontos de Atencao")
        for f in report.findings:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(f"- **[{f.severity}]** `{loc}` — {f.message}")
            if f.suggestion:
                lines.append(f"  - *Sugestao:* {f.suggestion}")
        lines.append("")

    lines.append("### Checklist Pre-Commit")
    for item in report.checklist:
        mark = "x" if item["done"] else " "
        lines.append(f"- [{mark}] {item['label']}")
    return "\n".join(lines)


def report_to_dict(report: ReviewReport) -> dict[str, object]:
    return {
        "status": report.status,
        "risk_score": report.risk_score,
        "total_files": report.total_files,
        "total_added": report.total_added,
        "total_removed": report.total_removed,
        "files": [asdict(f) for f in report.files],
        "findings": [asdict(f) for f in report.findings],
        "checklist": report.checklist,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inspeciona git diff --staged em busca de riscos comuns antes do commit."
    )
    parser.add_argument("--diff", type=Path, help="Arquivo .diff/.patch para inspecao offline.")
    parser.add_argument("--repo", default=".", help="Caminho do repositorio Git (padrao: .).")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Formato da saida (markdown ou json).",
    )
    parser.add_argument(
        "--max-lines",
        type=int,
        default=250,
        help="Limite de linhas adicionadas por arquivo antes de gerar alerta.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Retorna codigo de saida nao-zero tambem para WARNINGs (nao apenas CRITICAL).",
    )
    args = parser.parse_args(argv)

    if args.diff:
        diff_text = args.diff.read_text(encoding="utf-8")
    else:
        diff_text = read_staged_diff(args.repo)

    if not diff_text.strip():
        empty_report = ReviewReport(
            status="PASS",
            risk_score=0,
            total_files=0,
            total_added=0,
            total_removed=0,
            checklist=[{"done": True, "label": "Nenhuma alteracao em stage para revisar"}],
        )
        if args.format == "json":
            print(json.dumps(report_to_dict(empty_report), indent=2, ensure_ascii=False))
        else:
            print(format_markdown(empty_report))
        return 0

    report = analyze_diff(diff_text, large_file_threshold=args.max_lines)

    if args.format == "json":
        print(json.dumps(report_to_dict(report), indent=2, ensure_ascii=False))
    else:
        print(format_markdown(report))

    if report.status == "BLOCKED":
        return 2
    if args.strict and report.status == "WARN":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
