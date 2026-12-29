# Agent Safety Guard — Guardrails, Dry-Run & Human-in-the-Loop

![Interface interativa do Agent Safety Guard](preview.png)

Estudo prático em **Python 3.13** (apenas biblioteca padrão) demonstrando padrões essenciais de segurança para agentes de codificação locais (usados em fluxos com **Claude, ChatGPT e Antigravity**): **dry-run obrigatório**, **isolamento em `git worktree`** e **lista explícita de permissões** com aprovação humana (*human-in-the-loop*).

## Camadas implementadas
1. **Isolamento em `git worktree`:** toda mutação (`edit_file`, `write_file`, `git commit`) é bloqueada (`403`) se o contexto estiver em branch protegida (`main`, `master`, `production`) ou fora de uma worktree isolada.
2. **Allowlist, HITL (`422`) e Denylist (`403`):**
   - `200 ALLOW`: comandos de leitura/teste (`git status`, `git diff`, `python -m unittest`, `pytest`, `npm test`) e leitura de código fora de caminhos sensíveis.
   - `422 REQUIRE_APPROVAL`: alterações de arquivos, commits ou comandos desconhecidos (*fail-closed*) exigem revisão do diff em *dry-run* e confirmação humana (`--approve-step`).
   - `403 BLOCKED`: leitura/escrita em `.env*`, `*.pem`, `*.key`, `.ssh/**`, *path traversal* (`../`), remoção recursiva (`rm -rf`), `curl | bash` e `git push --force`.
3. **Dry-run obrigatório por padrão:** nenhuma ação mutável executa fora de simulação sem aprovação explícita.

## Como rodar
```bash
# Avaliar o plano de exemplo em Markdown
python guard.py --plan sample_plan.json

# Gerar saída estruturada em JSON para auditoria
python guard.py --plan sample_plan.json --format json

# Aprovar manualmente uma etapa 422 mantendo dry-run
python guard.py --plan sample_plan.json --approve-step step-2

# Executar a suíte de testes unitários
python -m unittest discover -v
```

## Console Web Interativo (`demo/index.html`)
Abra `demo/index.html` via servidor local (`python -m http.server 8095 --directory demo`) para alternar entre cenários (`Plano Misto`, `Worktree Seguro`, `Bloqueio de Segredos`), inspecionar o *diff* em dry-run, aprovar ou rejeitar etapas `422` em tempo real e acompanhar o *audit trail* junto às regras de `policy.json`.
