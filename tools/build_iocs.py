"""Build iocs/artex-iocs.csv.

Usage: python3 tools/build_iocs.py iocs/artex-iocs.csv <ThreatDefence iocs/indicators.csv>
"""
import csv
import sys

out_path, td_path = sys.argv[1], sys.argv[2]
TD = "ThreatDefence agentic-attack-detections iocs/indicators.csv @12e37af"
FBI = "FBI FLASH-20261113-001 (2026-11-13)"
MS1021 = "Microsoft Threat Intelligence, Storm-0940 / ConnectWise (2026-10-21)"
MS1125 = "Microsoft Threat Intelligence, What defenders need to know (2026-11-25)"
CSKR = "CrowdStrike, South Korean finance (2026-10-07)"
CSVP = "CrowdStrike, VAPOR PANDA (2026-10)"
HUN = "Huntress, vendor credential (2026-10, atualizado 2026-10-27)"
SRC2 = "Revisão do código-fonte BaaRai/ARTEX @becc47a (2026-11-29)"
CC = "Revisão do código-fonte sresarehumantoo/ARTEX-CC @ee380fd (2026-11-29)"
CAGE = "Revisão de LuemmelSec/artex-cage @2d2fef0 (2026-11-29)"
WIZ = "Wiz Research, Inside Agentic Offensive Frameworks: Intent IDs (2026-11-25)"
SRC = "Revisão do código-fonte BaaRai/ARTEX @256e16a e BaaRai/Norma @6f8b270 (2026-11-28)"

rows = []
def add(t, v, conf, actor, ctx, src):
    rows.append([t, v, conf, actor, ctx, src])

# FBI FLASH
add("ipv4", "38.244.50.120", "medium", "Não atribuído (finanças Coreia do Sul)", "Host ARTEX e diretório aberto", FBI + "; " + CSKR)
for ip in ["144.172.64.60", "144.172.64.99", "144.172.64.128"]:
    add("ipv4", ip, "medium", "Storm-0940", "Campanha ConnectWise: sign-ins e atividade Graph; .99 = password spray 10-14/10", FBI + "; " + MS1021)
for ip in ["187.15.88.186", "187.15.90.217", "187.15.89.186"]:
    add("ipv4", ip, "low", "Storm-0940", "Acesso Graph via apps comprometidos; IPs de VPN transitórios, relevantes só em 15-16/10/2026", FBI + "; " + MS1021)
for ip in ["101.53.80.20", "205.214.59.31", "124.155.252.63", "154.201.79.246", "23.248.249.90",
           "23.158.220.98", "103.248.148.84", "203.160.133.172", "209.209.85.38"]:
    add("ipv4", ip, "medium", "Não atribuído (finanças Coreia do Sul)", "Proxy usado na atividade ARTEX", FBI + "; " + CSKR)
for ip in ["199.19.95.66", "199.19.95.67", "199.19.95.68"]:
    add("ipv4", ip, "medium", "Storm-3358", "Nó C2 do WISP (ativo em 06/11/2026)", FBI)
for ip in ["91.92.240.238", "85.11.168.45", "178.16.54.129", "31.77.229.35"]:
    add("ipv4", ip, "medium", "Storm-3358", "Servidor ARTEX (ativo em 06/11/2026)", FBI)
add("ipv4", "85.11.167.52", "medium", "Storm-3358", "Servidor C2 (ativo em 06/11/2026)", FBI)
add("ipv4", "144.172.94.243", "medium", "Storm-0940", "Password spray amplo e contínuo", HUN)
add("domain", "xcai.pro", "low", "Não atribuído (finanças Coreia do Sul)", "Revendedor de API de LLM usado para acessar o DeepSeek", FBI + "; " + CSKR)
for d in ["api.anthropic.com", "api.deepseek.com", "open.bigmodel.cn", "api.x.ai"]:
    add("domain", d, "low", "Contexto", "API de LLM legítima. Investigar só quando um servidor chama de forma inesperada junto com outra atividade suspeita", FBI)
add("domain", "api.db-ip.com", "low", "Contexto", "API de geolocalização consultada pelos agentes; legítima", FBI)
add("domain", "webhook.site", "low", "Contexto", "Saída de comandos enviada a URLs rotativas (491 URLs segundo ThreatDefence); serviço legítimo", FBI + "; " + MS1125)

# CrowdStrike VAPOR PANDA
for d, ip in [("nginxmysql.com", "45.153.126.223"), ("sqlserver-sqlite.com", "89.46.234.50"), ("www.ddduuuppp.com", "192.121.47.20")]:
    add("domain", d, "high", "VAPOR PANDA", "C2 do BLOODALCHEMY", CSVP)
    add("ipv4", ip, "high", "VAPOR PANDA", f"C2 do BLOODALCHEMY ({d})", CSVP)
for h, c in [("49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068", "Binário GameHook legítimo renomeado svchost.exe, carrega o BLOODALCHEMY"),
             ("3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4", "Loader graphics-hook-filter64.dll"),
             ("364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab", "Payload criptografado graphics-hook_config.bin")]:
    add("sha256", h, "high", "VAPOR PANDA", c, CSVP)
add("file_name", "graphics-hook-filter64.dll", "medium", "VAPOR PANDA", "Loader do BLOODALCHEMY", CSVP)
add("file_name", "graphics-hook_config.bin", "medium", "VAPOR PANDA", "Payload do BLOODALCHEMY", CSVP)
add("file_path", "C:\\ProgramData\\artx5v\\", "high", "VAPOR PANDA", "Diretório de trabalho dos agentes", CSVP)
add("string", "art18-", "medium", "VAPOR PANDA", "Prefixo de comentário em comandos administrativos", CSVP)
add("string", "artx", "low", "VAPOR PANDA", "Parâmetros de linha de comando e roles de nuvem com prefixo artx ou artex", CSVP)

# Microsoft
for ua, conf, ctx in [("Python-urllib/3.12", "low", "Alterações de credenciais de apps; comum em automação legítima"),
                      ("python-requests/2.31.0", "low", "Comum em automação legítima"),
                      ("python-requests/2.34.2", "low", "Comum em automação legítima"),
                      ("curl/7.88.1", "low", "Password spray; versão do curl do Debian bookworm, base da imagem ARTEX"),
                      ("azure-toolkit/1.0", "medium", "Sign-ins e atividade Graph via apps ConnectWise comprometidos")]:
    add("user_agent", ua, conf, "Storm-0940", ctx, MS1021)
add("user_agent", "artex-enrich/*", "high", "ARTEX", "GET curto por ativo web novo, sem seguir redirect, lê só o título", MS1125)
add("user_agent", "norma/*", "medium", "ARTEX", "Ferramenta web fetch dos agentes", MS1125)
add("sign_in_error", "7000215", "low", "Contexto", "AADSTS7000215 segredo de cliente inválido; sucesso após essas falhas exige investigação", MS1125)
add("sign_in_error", "7000222", "low", "Contexto", "AADSTS7000222 segredo de cliente expirado", MS1125)
add("av_detection", "Behavior:Win64/ArtexAI", "high", "ARTEX", "Detecção do Microsoft Defender Antivirus", MS1125)
for app, name in [("506e08f9-6e9a-4da4-942b-a099a03644ae", "ConnectWise Cloud Backup (ex-SkyKick)"),
                  ("24205314-2b89-4e07-a2a4-579e898a5640", "ConnectWise Cloud Management - MS Teams"),
                  ("0de14c77-b9b0-4137-9360-34878a929827", "ConnectWise Cloud Management - MS Graph")]:
    add("entra_app_id", app, "context", "Storm-0940", name + ". App legítimo abusado; usar para hunting, não para bloqueio", MS1021 + "; " + HUN)
for app, name in [("b78f6a77-d4e5-46fb-87e5-d1648bd02519", "ConnectWise Cloud Management - Exchange Online"),
                  ("b2b55f5b-7758-4719-8d8f-88ae172e6bdb", "ConnectWise Cloud Management - SharePoint Online"),
                  ("2399d300-6fca-4e6a-a686-399fefe75b83", "ConnectWise Cloud Management"),
                  ("412dcf96-176d-4b3a-a1b0-4981ad66971e", "ConnectWise Cloud Management - Partner Center")]:
    add("entra_app_id", app, "context", "Storm-0940", name + ". App legítimo; usar para hunting", HUN)

# Source code and research revisited on 2026-11-29
add("user_agent", "artex-update-check", "medium", "ARTEX", "GET https://api.github.com/repos/BaaRai/ARTEX/releases/latest a partir do host ARTEX, no máximo 1 vez a cada 24 h; opcional, só com ARTEX_UPDATE_CHECK=1/true/on/yes (server/update_check.go:15-25, 69)", SRC2)
add("user_agent", "ARTEX-Assessment/1.0*", "context", "ARTEX (uso autorizado)", "Identificação opcional por tarefa, com sufixo (engagement=<ref>) (config/task_user_agents.go:15, 65). Teste autorizado declarado; ausente quando o operador não ativa", SRC2)
add("user_agent", "Mozilla/5.0 (compatible; enricher/1.0)", "high", "ARTEX-CC", "Enrichment do fork ARTEX-CC (enrich/enrich.go:196)", CC)
add("http_header", "User-Agent vazio em replay", "low", "ARTEX-CC", "Replay do proxy envia User-Agent vazio quando o original não tinha (traffic/replay.go:246-249)", CC)
add("tls_cert", "CN=artex CA, O=artex", "high", "ARTEX-CC", "CA do proxy de gravação gerada pelo artex-cc (cmd/artex-cc/cert.go:37-38); validade de 10 anos", CC)
add("port", "9400", "medium", "ARTEX-CC", "Web UI e endpoint MCP padrão (config/config.go:36)", CC)
add("port", "9099", "low", "ARTEX (artex-cage)", "Console de egress do artex-cage, só loopback do host do operador", CAGE)
add("string", "tasks/<task>/i<N>", "high", "ARTEX", "Diretório de trabalho do worker (agent/worker.go:367-368); vaza em linhas de comando", SRC2 + "; " + WIZ)
add("string", "exp<N>-worker-i<N>", "high", "ARTEX", "Nome de sessão do worker (agent/worker.go:112)", SRC2 + "; " + WIZ)
add("user_agent", "artex-verify-i*", "high", "ARTEX", "Intent ID no user agent (i8920 a i8923 observados)", WIZ)
add("account_name", "artex-i*, pentest-i*, *probe*, *canary* com i<N>", "medium", "ARTEX", "Intent ID em contas, workflows de CI e recursos de nuvem; não alertar em i<N> sozinho", WIZ)

# Source code (verified directly)
for t, v, conf, ctx in [
    ("user_agent", "norma/0.4", "medium", "WebFetch do Norma (tool/webfetch.go:236); lê páginas, recusa .js/.css/imagens"),
    ("user_agent", "Mozilla/5.0 (spa-api-recon)", "high", "skills/api-recon/scripts/harvest_static.py:23"),
    ("user_agent", "Mozilla/5.0 (spa-api-recon spider)", "high", "skills/api-recon/scripts/spider_mpa.py:22"),
    ("port", "8787", "medium", "Console web/API padrão (cmd/artex/main.go:108); todas as interfaces na imagem Docker"),
    ("port", "8788", "medium", "Proxy MITM de gravação sem autenticação (cmd/artex/main.go:110)"),
    ("string", "artex-pace:artex-pace", "high", "Credencial do proxy em HTTP_PROXY dos shells dos agentes (egress/)"),
    ("string", "ARTEX — Autonomous Penetration Testing Console", "high", "Título HTML do console (web/src/config/app-config.ts:12)"),
]:
    add(t, v, conf, "ARTEX", ctx, SRC)

# Selected ThreatDefence rows (agent-chosen strings and supply-chain artifacts), keeping their original source
wanted_types = {"user_agent", "uri_string", "http_header", "file_name", "account_name", "docker_image", "favicon_mmh3"}
have = {r[1] for r in rows}
for r in csv.DictReader(open(td_path, encoding="utf-8")):
    if r["framework"].lower() != "artex" or r["type"] not in wanted_types or r["value"] in have:
        continue
    if r["actor"].startswith("AntiFox") or "Boto" in r["value"]:
        continue
    add(r["type"], r["value"], r["confidence"], r["actor"], r["context"], f"{TD} (fonte original: {r['source']}, {r['reported']})")

with open(out_path, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["type", "value", "confidence", "actor", "context", "source"])
    w.writerows(rows)
print(len(rows))
