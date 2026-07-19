"""
Parser de logs de firewall (iptables ou pfSense) + classificação de eventos
por IA (Groq, gratuito) em categorias: scan, brute-force, trafego normal.
Gera um relatorio diario em Markdown e opcionalmente manda um resumo pro
Telegram.

Requisitos:
    pip install groq requests

Uso:
    python firewall_log_parser.py --format iptables --log /var/log/kern.log
    python firewall_log_parser.py --format pfsense   --log /var/log/filter.log

Groq API key gratuita em: https://console.groq.com/keys
"""

import argparse
import csv
import io
import json
import os
import re
import time
from collections import Counter, defaultdict

import requests
from groq import Groq

GROQ_MODEL = "llama-3.3-70b-versatile"
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")

# um IP tentando falar com muitas portas diferentes = candidato a scan
SCAN_PORT_THRESHOLD = 15
# muitas tentativas bloqueadas na mesma porta de um mesmo IP = candidato a brute-force
BRUTEFORCE_HIT_THRESHOLD = 10
BRUTEFORCE_PORTS = {22, 3389, 21, 23, 25, 3306, 5432}

groq_client = Groq(api_key=os.environ["GROQ_API_KEY"])


# --- Parsers ----------------------------------------------------------------
IPTABLES_FIELD_RE = re.compile(r"(\w+)=([^\s]*)")


def parse_iptables_log(path):
    """
    Espera linhas com o formato padrão do módulo LOG do iptables/netfilter:
    ... IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=54321 DPT=22 ...
    """
    events = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if "SRC=" not in line or "DST=" not in line:
                continue
            fields = dict(IPTABLES_FIELD_RE.findall(line))
            events.append(
                {
                    "src": fields.get("SRC", "?"),
                    "dst": fields.get("DST", "?"),
                    "spt": fields.get("SPT", ""),
                    "dpt": fields.get("DPT", ""),
                    "proto": fields.get("PROTO", "?"),
                    # iptables LOG geralmente só loga o que casou com a regra,
                    # tratamos como "block" quando a regra target é DROP/REJECT
                    "action": "block" if ("DROP" in line or "REJECT" in line) else "log",
                }
            )
    return events


def parse_pfsense_log(path):
    """
    Espera o formato CSV do filterlog do pfSense, ex:
    <ts> host filterlog: rule,sub,anchor,tracker,iface,reason,action,dir,
    ipver,tos,ecn,ttl,id,offset,flags,proto_id,proto,length,src,dst,spt,dpt,...

    Campos exatos variam conforme protocolo (linha de tcp/udp tem mais
    colunas que icmp), então lemos de forma tolerante.
    """
    events = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if "filterlog:" not in line:
                continue
            payload = line.split("filterlog:", 1)[1].strip()
            row = next(csv.reader(io.StringIO(payload)))
            if len(row) < 20:
                continue
            action = row[6]  # "pass" / "block"
            proto = row[16] if len(row) > 16 else "?"
            src = row[18] if len(row) > 18 else "?"
            dst = row[19] if len(row) > 19 else "?"
            spt = row[20] if len(row) > 20 else ""
            dpt = row[21] if len(row) > 21 else ""
            events.append(
                {
                    "src": src,
                    "dst": dst,
                    "spt": spt,
                    "dpt": dpt,
                    "proto": proto,
                    "action": action,
                }
            )
    return events


# --- Agregação / heurísticas --------------------------------------------------
def build_summary(events):
    blocked = [e for e in events if e["action"] in ("block", "DROP", "REJECT")]

    ports_by_src = defaultdict(set)
    hits_by_src_dpt = Counter()
    dst_port_counter = Counter()

    for e in blocked:
        if e["src"] == "?" or not e["dpt"]:
            continue
        ports_by_src[e["src"]].add(e["dpt"])
        hits_by_src_dpt[(e["src"], e["dpt"])] += 1
        dst_port_counter[e["dpt"]] += 1

    scan_candidates = [
        {"src": src, "portas_distintas": len(ports)}
        for src, ports in ports_by_src.items()
        if len(ports) >= SCAN_PORT_THRESHOLD
    ]
    scan_candidates.sort(key=lambda x: -x["portas_distintas"])

    bruteforce_candidates = [
        {"src": src, "porta": dpt, "tentativas": hits}
        for (src, dpt), hits in hits_by_src_dpt.items()
        if hits >= BRUTEFORCE_HIT_THRESHOLD and dpt.isdigit() and int(dpt) in BRUTEFORCE_PORTS
    ]
    bruteforce_candidates.sort(key=lambda x: -x["tentativas"])

    return {
        "total_eventos": len(events),
        "total_bloqueados": len(blocked),
        "portas_mais_visadas": dst_port_counter.most_common(10),
        "candidatos_scan": scan_candidates[:10],
        "candidatos_bruteforce": bruteforce_candidates[:10],
    }


# --- IA -----------------------------------------------------------------------
def classify_with_ai(summary):
    prompt = f"""Você é um analista de segurança revisando um resumo de logs
de firewall de um dia. Classifique os eventos suspeitos em categorias:
"scan", "brute-force" ou "trafego_normal", e escreva um relatório diário.

Responda em JSON puro, sem markdown, no formato:

{{
  "resumo_geral": "2-3 frases sobre o dia",
  "eventos": [
    {{
      "categoria": "scan|brute-force|trafego_normal",
      "descricao": "...",
      "severidade": "baixa|media|alta",
      "acao_recomendada": "..."
    }}
  ]
}}

Dados agregados do dia:
{json.dumps(summary, indent=2, ensure_ascii=False)}
"""
    completion = groq_client.chat.completions.create(
        model=GROQ_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2,
        response_format={"type": "json_object"},
    )
    return json.loads(completion.choices[0].message.content)


# --- Saída ----------------------------------------------------------------------
def write_markdown_report(summary, analysis, out_path):
    lines = [
        f"# Relatorio diario de firewall — {time.strftime('%Y-%m-%d')}",
        "",
        f"**Eventos totais:** {summary['total_eventos']}  ",
        f"**Bloqueados:** {summary['total_bloqueados']}",
        "",
        "## Resumo da IA",
        analysis["resumo_geral"],
        "",
        "## Eventos classificados",
        "",
    ]
    for ev in analysis.get("eventos", []):
        lines.append(
            f"- **[{ev['severidade'].upper()}] {ev['categoria']}** — "
            f"{ev['descricao']} _(ação: {ev['acao_recomendada']})_"
        )

    lines += [
        "",
        "## Portas mais visadas",
        *[f"- {porta}: {qtd} bloqueios" for porta, qtd in summary["portas_mais_visadas"]],
        "",
        "## Candidatos a scan (muitas portas distintas)",
        *[f"- {c['src']}: {c['portas_distintas']} portas" for c in summary["candidatos_scan"]],
        "",
        "## Candidatos a brute-force",
        *[
            f"- {c['src']} -> porta {c['porta']}: {c['tentativas']} tentativas"
            for c in summary["candidatos_bruteforce"]
        ],
    ]

    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def send_telegram_summary(analysis):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    graves = [e for e in analysis.get("eventos", []) if e["severidade"] in ("media", "alta")]
    text = f"🛡️ *Relatorio diario de firewall*\n{analysis['resumo_geral']}\n\n"
    if graves:
        text += "*Eventos que merecem atenção:*\n"
        for ev in graves:
            text += f"- [{ev['severidade'].upper()}] {ev['descricao']}\n"
    else:
        text += "Nenhum evento grave hoje."

    requests.post(
        f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
        json={"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "Markdown"},
        timeout=10,
    )


# --- Main -----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Parser de logs de firewall + IA")
    parser.add_argument("--format", choices=["iptables", "pfsense"], required=True)
    parser.add_argument("--log", required=True, help="Caminho do arquivo de log")
    parser.add_argument("--out", default="relatorio_firewall.md", help="Arquivo de saída Markdown")
    args = parser.parse_args()

    if args.format == "iptables":
        events = parse_iptables_log(args.log)
    else:
        events = parse_pfsense_log(args.log)

    if not events:
        print("Nenhum evento de firewall encontrado no log informado.")
        return

    summary = build_summary(events)
    analysis = classify_with_ai(summary)
    write_markdown_report(summary, analysis, args.out)
    send_telegram_summary(analysis)

    print(f"Relatorio gerado em {args.out}")
    print(f"Resumo: {analysis['resumo_geral']}")


if __name__ == "__main__":
    main()
