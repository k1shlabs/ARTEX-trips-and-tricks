# Fontes

Todas acessadas em 28/11/2026. Repositórios clonados nessa data; commits indicados.

## Governo e reguladores

| Fonte | Data | Status da leitura |
|---|---|---|
| FBI, FLASH-20261113-001, Threat Overview of ARTEX Autonomous Penetration Testing Framework: https://www.ic3.gov/CSA/2026/261113.pdf | 13/11/2026 | Lido integralmente (PDF, 13 páginas) |
| CERT-In, CIAD-2026-0046: https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0046 | 09/10/2026 | Lido. Não cita o ARTEX pelo nome |
| CERT-In, CIAD-2026-0058: https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0058 | 04/11/2026 | Lido |
| Financial Services Commission (Coreia do Sul): https://fsc.go.kr/no010101/87869 | 02/10/2026 | Lido. Não cita o ARTEX nem IA |

## Fabricantes e pesquisa

| Fonte | Data | Status da leitura |
|---|---|---|
| Microsoft, Storm-0940 uses ARTEX agentic AI in ConnectWise supply chain compromise: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/ | 21/10/2026 | Lido |
| Microsoft, What defenders need to know about ARTEX: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/ | 25/11/2026 | Lido |
| CrowdStrike, Unknown threat actor uses ARTEX to target South Korean finance: https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/ | 07/10/2026 | Lido |
| CrowdStrike, VAPOR PANDA uses ARTEX to scale global campaign: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/ | Out/2026 | Lido |
| Huntress, Vendor credential enables unauthorized access: https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access | Out/2026 (atualizado em 27/10/2026) | Lido |
| ThreatDefence, ARTEX agentic attack framework: detection and hunting: https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting | Nov/2026 | Lido; o trecho inicial do hunt 13 não foi recuperado |
| Elastic Security Labs, Inside the loop: Five AI attack frameworks that never ask permission (Mika Ayenson): https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex | 13/11/2026 | Lido |
| Wiz Research, Inside Agentic Offensive Frameworks: Intent IDs (Rami McCarthy, Hila Ramati): https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn | 25/11/2026 | Lido |
| Zenox, SCARLET LOOP Threat Report: https://public.vydar.net/SCARLET_LOOP_Threat_Report_EN_v2.pdf | 11/09/2026 | Lido. Não cita o ARTEX |

## Imprensa

| Fonte | Data | Status da leitura |
|---|---|---|
| The Hacker News, China-linked hackers use ARTEX AI: https://thehackernews.com/2026/10/china-linked-hackers-use-artex-ai.html | Out/2026 | Lido |
| The Hacker News, ARTEX AI pentesting tool used in data theft: https://thehackernews.com/2026/10/artex-ai-pentesting-tool-used-in-data.html | 08/10/2026 | Lido |
| The Hacker News, Chinese hackers use AI-powered ARTEX: https://thehackernews.com/2026/10/chinese-hackers-use-ai-powered-artex-to.html | 30/10/2026 | Lido |
| Dark Reading, Artex: The AI Pen-Test Tool Hackers Turned Into a Weapon: https://www.darkreading.com/cyberattacks-data-breaches/artex-ai-pen-test-tool-hackers-weapon | Nov/2026 | Não acessível (erro do site). Usado apenas o trecho do resultado de busca |

## Repositórios

| Repositório | Commit | Uso |
|---|---|---|
| ThreatDefence/agentic-attack-detections: https://github.com/ThreatDefence/agentic-attack-detections | 12e37af (26/11/2026) | Lido: `frameworks/artex/` (README, coverage, hunting-order, source-code-signals), `exposure/README.md`, `docs/attack-coverage.md`, `iocs/indicators.csv`. Licença MIT |
| Arcanum-Sec/SpikeStrip: https://github.com/Arcanum-Sec/SpikeStrip | 7681da3 (02/11/2026) | Lido: README, `docs/ARTEX.md` |
| BaaRai/ARTEX: https://github.com/BaaRai/ARTEX | 256e16a (28/11/2026); becc47a (29/11/2026) | Leitura do README e verificação de sinais no código; reconferência em becc47a (user agents, Intent ID, update check, enrichment) |
| BaaRai/Norma: https://github.com/BaaRai/Norma | 6f8b270 (27/11/2026), tag v0.4.12 | Verificação do user agent do WebFetch (`norma/0.4` mantido na v0.4.12, versão usada pelo ARTEX @becc47a) |
| sresarehumantoo/ARTEX-CC: https://github.com/sresarehumantoo/ARTEX-CC | ee380fd (29/11/2026) | Fork que expõe o ARTEX como 69 ferramentas MCP para o Claude Code. Lido: README, user agents, CA do proxy, portas. Licença AGPL-3.0 |
| LuemmelSec/artex-cage: https://github.com/LuemmelSec/artex-cage | 2d2fef0 (26/11/2026) | Lido: README, `docker-compose.yml`, `.env.example`. Gaiola de egress (Docker, nftables, conntrack) para rodar o ARTEX em laboratório |
| Autumn-27 (perfil): https://github.com/Autumn-27 | n/a | Lido. Repositório original `Autumn-27/ARTEX` indisponível |
| MITRE ATT&CK STIX (release oficial): https://github.com/mitre/cti/tree/ATT%26CK-v13.1 | Tag ATT&CK-v13.1 | Versão carregada pelo Wazuh 4.14.10. O arquivo `ruleset/mitre/enterprise-attack.json` da tag v4.14.10 do wazuh/wazuh (commit 6e7835b) é idêntico byte a byte ao `enterprise-attack/enterprise-attack.json` dessa tag. Todos os IDs foram validados contra ele |

## Outros

| Fonte | Status |
|---|---|
| Planilha "MITRE ATT&CK Detection Rules": https://docs.google.com/spreadsheets/d/1P47cptGeHkjCbmeWXQ7wiQavjTa6DgeZxRW9H6hC4sY/edit?gid=934885095 | Carregada parcialmente: 99 regras Sigma de nuvem, SaaS, Kubernetes e AD. Nenhuma linha cita o ARTEX |

## Lacunas

- Relatórios citados pelo FBI e pela ThreatDefence que não foram lidos diretamente: Akamai, Google GTIG/Mandiant, Censys, Zscaler ThreatLabz, CERT-EU, Check Point Research, Microsoft (Storm-3358), Wiz, Datadog, Dragos, Eye Security, ExtraHop, ReversingLabs, Cisco Talos, Fortinet, BadByte, Arctic Wolf. Os dados que vêm deles estão marcados "via ThreatDefence" ou "via FBI".
- Número de pessoas afetadas na Coreia do Sul (cerca de 67.000): fonte é o FBI, que cita CrowdStrike, Zscaler e CERT-EU. O blog da CrowdStrike lido não traz o número.