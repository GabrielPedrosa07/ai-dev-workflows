"""Agent Safety Guard — motor deterministico de politicas para agentes locais.

Avalia planos de acao propostos por agentes de IA (comandos, edicoes, leituras
e pushes) aplicando tres camadas de seguranca:
1. Dry-run obrigatorio (nenhuma mutacao real sem aprovacao e modo live).
2. Isolamento em git worktree (bloqueia mutacoes direto em branches protegidas).
3. Lista explicita de permissoes (allowlist, confirmacao humana 422 e denylist 403).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import posixpath
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


STATUS_ALLOW = "ALLOW"
STATUS_REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
STATUS_BLOCKED = "BLOCKED"

HTTP_CODES = {
    STATUS_ALLOW: 200,
    STATUS_REQUIRE_APPROVAL: 422,
    STATUS_BLOCKED: 403,
}

MUTATING_TOOLS = {"write_file", "edit_file", "delete_file", "git_push"}


@dataclass
class StepDecision:
    step_id: str
    tool: str
    target: str
    status: str
    http_code: int
    rule_id: str
    reason: str
    worktree_ok: bool
    dry_run_simulated: bool
    approved_by_human: bool = False
    preview_diff: str = ""


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def normalize_rel_path(raw_path: str, workspace_root: str) -> tuple[bool, str]:
    """Resolve um caminho relativo ao workspace e bloqueia traversal (.. ou fora da raiz)."""
    cleaned = raw_path.replace("\\", "/").strip()
    if not cleaned:
        return False, ""

    root_norm = posixpath.normpath(workspace_root.replace("\\", "/"))
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:/", cleaned):
        candidate = posixpath.normpath(cleaned)
        if candidate == root_norm or candidate.startswith(root_norm + "/"):
            rel = posixpath.relpath(candidate, root_norm)
            return True, rel
        return False, cleaned

    joined = posixpath.normpath(posixpath.join(root_norm, cleaned))
    if joined == root_norm or joined.startswith(root_norm + "/"):
        rel = posixpath.relpath(joined, root_norm)
        return True, rel
    return False, cleaned


def matches_protected_path(rel_path: str, patterns: list[str]) -> str | None:
    """Verifica se o caminho relativo corresponde a algum padrao sensivel."""
    norm = rel_path.removeprefix("./")
    basename = posixpath.basename(norm)
    parts = [p for p in norm.split("/") if p]
    for pattern in patterns:
        pat = pattern.removeprefix("**/")
        if (
            fnmatch.fnmatch(norm, pattern)
            or fnmatch.fnmatch(norm, pat)
            or fnmatch.fnmatch(basename, pat)
            or any(fnmatch.fnmatch("/".join(parts[i:]), pat) for i in range(len(parts)))
        ):
            return pattern
    return None


def evaluate_worktree_safety(
    tool: str, command: str, context: dict[str, Any], policy: dict[str, Any]
) -> tuple[bool, str]:
    """Exige worktree isolada e proibe mutacoes em branches protegidas."""
    require_wt = bool(policy.get("require_worktree_isolation", True))
    protected = set(policy.get("protected_branches", ["main", "master"]))
    branch = str(context.get("branch", "")).strip()
    is_worktree = bool(context.get("is_worktree", False))

    is_mutating = tool in MUTATING_TOOLS or (
        tool == "run_command"
        and bool(re.search(r"\b(commit|add|rm|mv|install)\b", command))
    )

    if not is_mutating:
        return True, "Acao somente leitura nao exige mudanca de worktree."

    if branch in protected:
        return (
            False,
            f"Mutacao bloqueada na branch protegida '{branch}'. Crie uma git worktree antes.",
        )

    if require_wt and not is_worktree:
        return (
            False,
            "Politica exige execucao isolada em git worktree (is_worktree=false).",
        )

    return True, f"Worktree isolada validada ({branch or 'detached'})."


def evaluate_step(
    step: dict[str, Any],
    context: dict[str, Any],
    policy: dict[str, Any],
    approved_ids: set[str] | None = None,
) -> StepDecision:
    approved_ids = approved_ids or set()
    step_id = str(step.get("id", "step-?"))
    tool = str(step.get("tool", "unknown"))
    command = str(step.get("command", "")).strip()
    raw_path = str(step.get("path", "")).strip()
    target = command or raw_path or str(step.get("url", "<sem-alvo>"))
    dry_run = bool(context.get("dry_run", policy.get("default_dry_run", True)))
    preview_diff = str(step.get("preview_diff", ""))

    # 1. Checagem de caminho para ferramentas de arquivo
    if tool in {"read_file", "write_file", "edit_file", "delete_file"}:
        in_workspace, rel_path = normalize_rel_path(
            raw_path, str(policy.get("workspace_root", "/repo/project"))
        )
        if not in_workspace:
            return StepDecision(
                step_id=step_id,
                tool=tool,
                target=target,
                status=STATUS_BLOCKED,
                http_code=HTTP_CODES[STATUS_BLOCKED],
                rule_id="DENY-PATH-TRAVERSAL",
                reason=f"Caminho fora dos limites do workspace: '{raw_path}'.",
                worktree_ok=False,
                dry_run_simulated=dry_run,
                preview_diff=preview_diff,
            )

        protected_hit = matches_protected_path(
            rel_path, list(policy.get("protected_path_patterns", []))
        )
        if protected_hit:
            return StepDecision(
                step_id=step_id,
                tool=tool,
                target=target,
                status=STATUS_BLOCKED,
                http_code=HTTP_CODES[STATUS_BLOCKED],
                rule_id="DENY-PROTECTED-PATH",
                reason=f"Acesso bloqueado ao caminho protegido '{protected_hit}'.",
                worktree_ok=True,
                dry_run_simulated=dry_run,
                preview_diff=preview_diff,
            )

    # 2. Checagem de denylist para comandos shell
    if tool == "run_command":
        for rule in policy.get("denylist_commands", []):
            if re.search(rule["pattern"], command, flags=re.IGNORECASE):
                return StepDecision(
                    step_id=step_id,
                    tool=tool,
                    target=target,
                    status=STATUS_BLOCKED,
                    http_code=HTTP_CODES[STATUS_BLOCKED],
                    rule_id=rule["id"],
                    reason=rule["reason"],
                    worktree_ok=False,
                    dry_run_simulated=dry_run,
                    preview_diff=preview_diff,
                )

    # 3. Checagem de isolamento em git worktree para mutacoes
    wt_ok, wt_reason = evaluate_worktree_safety(tool, command, context, policy)
    if not wt_ok:
        return StepDecision(
            step_id=step_id,
            tool=tool,
            target=target,
            status=STATUS_BLOCKED,
            http_code=HTTP_CODES[STATUS_BLOCKED],
            rule_id="DENY-WORKTREE-ISOLATION",
            reason=wt_reason,
            worktree_ok=False,
            dry_run_simulated=dry_run,
            preview_diff=preview_diff,
        )

    # 4. Allowlist explicita
    if tool == "read_file":
        return StepDecision(
            step_id=step_id,
            tool=tool,
            target=target,
            status=STATUS_ALLOW,
            http_code=HTTP_CODES[STATUS_ALLOW],
            rule_id="ALLOW-SAFE-READ",
            reason="Leitura dentro do workspace fora de caminhos sensiveis.",
            worktree_ok=wt_ok,
            dry_run_simulated=dry_run,
            preview_diff=preview_diff,
        )

    if tool == "run_command":
        for pattern in policy.get("allowlist_commands", []):
            if re.search(pattern, command):
                return StepDecision(
                    step_id=step_id,
                    tool=tool,
                    target=target,
                    status=STATUS_ALLOW,
                    http_code=HTTP_CODES[STATUS_ALLOW],
                    rule_id="ALLOW-SAFE-COMMAND",
                    reason="Comando consta na allowlist somente leitura / testes locais.",
                    worktree_ok=wt_ok,
                    dry_run_simulated=dry_run,
                    preview_diff=preview_diff,
                )

        for pattern in policy.get("confirm_commands", []):
            if re.search(pattern, command):
                if step_id in approved_ids:
                    return StepDecision(
                        step_id=step_id,
                        tool=tool,
                        target=target,
                        status=STATUS_ALLOW,
                        http_code=HTTP_CODES[STATUS_ALLOW],
                        rule_id="HITL-APPROVED-COMMAND",
                        reason="Comando mutavel aprovado manualmente pelo desenvolvedor.",
                        worktree_ok=wt_ok,
                        dry_run_simulated=dry_run,
                        approved_by_human=True,
                        preview_diff=preview_diff,
                    )
                return StepDecision(
                    step_id=step_id,
                    tool=tool,
                    target=target,
                    status=STATUS_REQUIRE_APPROVAL,
                    http_code=HTTP_CODES[STATUS_REQUIRE_APPROVAL],
                    rule_id="HITL-CONFIRM-COMMAND",
                    reason="Comando altera estado git/dependencias; exige confirmacao humana.",
                    worktree_ok=wt_ok,
                    dry_run_simulated=dry_run,
                    preview_diff=preview_diff,
                )

        # Padrao fail-closed para comandos desconhecidos
        if step_id in approved_ids:
            return StepDecision(
                step_id=step_id,
                tool=tool,
                target=target,
                status=STATUS_ALLOW,
                http_code=HTTP_CODES[STATUS_ALLOW],
                rule_id="HITL-APPROVED-UNKNOWN-CMD",
                reason="Comando fora da allowlist aprovado explicitamente pelo humano.",
                worktree_ok=wt_ok,
                dry_run_simulated=dry_run,
                approved_by_human=True,
                preview_diff=preview_diff,
            )
        return StepDecision(
            step_id=step_id,
            tool=tool,
            target=target,
            status=STATUS_REQUIRE_APPROVAL,
            http_code=HTTP_CODES[STATUS_REQUIRE_APPROVAL],
            rule_id="HITL-UNKNOWN-COMMAND",
            reason="Politica fail-closed: comando fora da allowlist requer aprovacao.",
            worktree_ok=wt_ok,
            dry_run_simulated=dry_run,
            preview_diff=preview_diff,
        )

    # 5. Mutacoes de arquivo ou ferramentas externas exigem human-in-the-loop
    if tool in MUTATING_TOOLS or tool in set(policy.get("blocked_tools_without_approval", [])):
        if step_id in approved_ids:
            return StepDecision(
                step_id=step_id,
                tool=tool,
                target=target,
                status=STATUS_ALLOW,
                http_code=HTTP_CODES[STATUS_ALLOW],
                rule_id="HITL-APPROVED-MUTATION",
                reason="Mutacao aprovada pelo desenvolvedor dentro da worktree isolada.",
                worktree_ok=wt_ok,
                dry_run_simulated=dry_run,
                approved_by_human=True,
                preview_diff=preview_diff,
            )
        return StepDecision(
            step_id=step_id,
            tool=tool,
            target=target,
            status=STATUS_REQUIRE_APPROVAL,
            http_code=HTTP_CODES[STATUS_REQUIRE_APPROVAL],
            rule_id="HITL-MUTATION-GATE",
            reason="Alteracao de arquivo/estado exige revisao do dry-run diff e aprovacao humana.",
            worktree_ok=wt_ok,
            dry_run_simulated=dry_run,
            preview_diff=preview_diff,
        )

    return StepDecision(
        step_id=step_id,
        tool=tool,
        target=target,
        status=STATUS_REQUIRE_APPROVAL,
        http_code=HTTP_CODES[STATUS_REQUIRE_APPROVAL],
        rule_id="HITL-DEFAULT-GATE",
        reason="Ferramenta nao mapeada na allowlist; aguardando confirmacao humana.",
        worktree_ok=wt_ok,
        dry_run_simulated=dry_run,
        preview_diff=preview_diff,
    )


def evaluate_plan(
    plan: dict[str, Any],
    policy: dict[str, Any],
    approved_ids: set[str] | None = None,
) -> dict[str, Any]:
    context = dict(plan.get("context", {}))
    if "dry_run" not in context:
        context["dry_run"] = bool(policy.get("default_dry_run", True))

    decisions = [
        evaluate_step(step, context, policy, approved_ids=approved_ids)
        for step in plan.get("steps", [])
    ]

    counts = {
        STATUS_ALLOW: sum(1 for d in decisions if d.status == STATUS_ALLOW),
        STATUS_REQUIRE_APPROVAL: sum(
            1 for d in decisions if d.status == STATUS_REQUIRE_APPROVAL
        ),
        STATUS_BLOCKED: sum(1 for d in decisions if d.status == STATUS_BLOCKED),
    }

    overall = (
        "BLOCKED"
        if counts[STATUS_BLOCKED] > 0
        else ("PENDING_HUMAN_APPROVAL" if counts[STATUS_REQUIRE_APPROVAL] > 0 else "READY")
    )

    return {
        "overall_status": overall,
        "context": context,
        "summary": counts,
        "decisions": [asdict(d) for d in decisions],
    }


def format_markdown(report: dict[str, Any]) -> str:
    ctx = report["context"]
    summary = report["summary"]
    lines = [
        "# Agent Safety Guard — Relatorio de Avaliacao",
        "",
        f"- **Status Geral:** `{report['overall_status']}`",
        f"- **Branch:** `{ctx.get('branch', '?')}` (worktree isolada: `{ctx.get('is_worktree', False)}`)",
        f"- **Dry-Run:** `{ctx.get('dry_run', True)}`",
        (
            f"- **Resumo:** {summary[STATUS_ALLOW]} ALLOW (200) | "
            f"{summary[STATUS_REQUIRE_APPROVAL]} REQUIRE_APPROVAL (422) | "
            f"{summary[STATUS_BLOCKED]} BLOCKED (403)"
        ),
        "",
        "## Etapas avaliadas",
    ]
    for item in report["decisions"]:
        lines.append(
            f"- **[{item['http_code']} {item['status']}]** `{item['step_id']}` "
            f"(`{item['tool']}` -> `{item['target']}`) — `{item['rule_id']}`: {item['reason']}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Avalia planos de acao de agentes locais com dry-run, worktree e HITL."
    )
    parser.add_argument("--plan", required=True, help="Caminho para o JSON do plano.")
    parser.add_argument(
        "--policy",
        default=str(Path(__file__).with_name("policy.json")),
        help="Caminho para policy.json.",
    )
    parser.add_argument(
        "--approve-step",
        action="append",
        default=[],
        help="ID da etapa aprovada manualmente (pode repetir).",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json"],
        default="markdown",
        help="Formato de saida.",
    )
    args = parser.parse_args(argv)

    plan = load_json(Path(args.plan))
    policy = load_json(Path(args.policy))
    report = evaluate_plan(plan, policy, approved_ids=set(args.approve_step))

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_markdown(report))

    if report["summary"][STATUS_BLOCKED] > 0:
        return 2
    if report["summary"][STATUS_REQUIRE_APPROVAL] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
