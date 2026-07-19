# Firewall Log AI Parser

Script que lê logs de firewall (iptables ou pfSense), agrega os eventos
bloqueados, aplica heurísticas simples de detecção (scan, brute-force) e
manda o resumo pra uma IA gratuita (Groq / Llama 3.3) classificar e escrever
um relatório diário — em Markdown e, opcionalmente, resumido no Telegram.

## Arquivo

| Arquivo | O que é |
|---|---|
| `firewall_log_parser.py` | Parser + heurística + chamada à IA + geração do relatório. |

## Como funciona

```
 log do firewall              parser Python           IA (Groq)
 ┌───────────────┐        ┌─────────────────────┐   ┌───────────────┐
 │ iptables (LOG) │───────▶│ parse + agregação    │──▶│ classifica em │
 │ ou pfSense     │        │ (scan/brute-force)   │   │ scan/BF/normal│
 │ (filterlog)    │        └──────────┬───────────┘   └───────┬───────┘
 └───────────────┘                    │                        │
                                       ▼                        ▼
                         relatorio_firewall.md          Telegram (opcional)
```

1. **Parsing** — `parse_iptables_log` lê linhas do formato padrão do módulo
   `LOG` do netfilter (`SRC=`, `DST=`, `PROTO=`, `SPT=`, `DPT=`...).
   `parse_pfsense_log` lê o `filterlog` do pfSense, que é CSV.
2. **Heurísticas locais** (antes de gastar chamada de IA):
   - **Candidato a scan**: um mesmo IP de origem bloqueado tentando falar
     com 15+ portas distintas (`SCAN_PORT_THRESHOLD`).
   - **Candidato a brute-force**: um mesmo IP com 10+ tentativas bloqueadas
     na mesma porta sensível (22, 3389, 21, 23, 25, 3306, 5432 —
     `BRUTEFORCE_PORTS` / `BRUTEFORCE_HIT_THRESHOLD`).
3. **IA (Groq)** — recebe só o resumo agregado (não o log bruto) e devolve
   JSON com: resumo geral do dia + lista de eventos classificados
   (categoria, severidade, ação recomendada).
4. **Saída** — `write_markdown_report` gera `relatorio_firewall.md` com tudo
   organizado; `send_telegram_summary` manda um resumo curto pro Telegram
   se as variáveis de ambiente estiverem configuradas.

## Configuração

```bash
pip install groq requests

export GROQ_API_KEY="sua_chave"                 # console.groq.com/keys
export TELEGRAM_BOT_TOKEN="123456:ABC..."        # opcional
export TELEGRAM_CHAT_ID="987654321"              # opcional
```

## Uso

```bash
# iptables (Linux) — geralmente em /var/log/kern.log ou /var/log/syslog
python firewall_log_parser.py --format iptables --log /var/log/kern.log

# pfSense — exporte o filterlog (Status > System Logs > Firewall > Export)
python firewall_log_parser.py --format pfsense --log filter.log
```

Isso gera `relatorio_firewall.md` no diretório atual. Rode via `cron`
todo fim de dia pra ter o relatório automaticamente:

```bash
# todo dia às 23:55
55 23 * * * cd /opt/firewall-ai && /opt/firewall-ai/venv/bin/python firewall_log_parser.py --format iptables --log /var/log/kern.log
```

## Ajustando sensibilidade

| Variável | Padrão | Efeito |
|---|---|---|
| `SCAN_PORT_THRESHOLD` | 15 | Quantas portas distintas de um IP viram "candidato a scan" |
| `BRUTEFORCE_HIT_THRESHOLD` | 10 | Quantas tentativas bloqueadas na mesma porta viram "candidato a brute-force" |
| `BRUTEFORCE_PORTS` | 22, 3389, 21, 23, 25, 3306, 5432 | Quais portas são consideradas sensíveis |

## Status do projeto

Projeto de estudo. Próximos passos possíveis: suporte a mais formatos de
log (Windows Firewall, UFW), deduplicação de IPs já conhecidos como scanners
(feeds de threat intel), e histórico comparando dia a dia em vez de relatório
isolado.
