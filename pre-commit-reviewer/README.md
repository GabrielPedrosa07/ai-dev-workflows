# Pre-Commit Reviewer — Micro-Agente Local de Inspeção de Diff

![Interface interativa do Pre-Commit Reviewer](preview.png)

Pequena ferramenta de estudo em **Python 3.13** (apenas biblioteca padrão) que inspeciona `git diff --staged` antes do commit, detecta riscos comuns e gera um checklist objetivo de revisão — acompanhada de um workbench web em dark mode (`demo/index.html`) para visualizar achados linha a linha.

## O que este micro-agente verifica
- **Possíveis credenciais hardcoded:** atribuições suspeitas (`api_secret`, `webhook_token`, `password`), headers `Bearer` e cabeçalhos de chave privada apenas em linhas adicionadas (`+`)
- **Logs e breakpoints esquecidos:** `console.log`, `debugger`, `dd()`, `dump()`, `breakpoint()` e `print()` em código de aplicação
- **Marcadores de conflito Git:** `<<<<<<<`, `=======`, `>>>>>>>`
- **Mudança sem testes no stage:** alerta quando arquivos de código são alterados sem atualização correspondente de testes
- **Diffs extensos:** aviso configurável via `--max-lines` para incentivar commits menores e revisáveis

## Como rodar
```bash
# Inspecionar um diff de exemplo em Markdown
python reviewer.py --diff sample_staged.diff

# Gerar saída estruturada em JSON (útil para pipelines ou revisão com IA)
python reviewer.py --diff sample_staged.diff --format json

# Inspecionar o git diff --staged do repositório atual
python reviewer.py --repo .

# Rodar a suíte de testes unitários
python -m unittest discover -v
```

## Interface web de demonstração
Abra `demo/index.html` via servidor local (`python -m http.server 8095 --directory demo`) para alternar entre cenários de diff (`Riscos detectados`, `Diff limpo`, `Sem testes`) e inspecionar os alertas inline junto com o checklist gerado.

## Como isso combina com Claude, ChatGPT e Antigravity
- **Triagem determinística primeiro:** o script Python pega padrões objetivos localmente em milissegundos, sem enviar segredos ou código sensível para fora.
- **Revisão semântica depois:** quando o checklist básico passa (`PASS`), o resumo enxuto facilita pedir uma segunda opinião arquitetural ou sugestões de casos de teste de borda.
