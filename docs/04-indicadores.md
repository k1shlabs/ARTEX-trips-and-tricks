# 4. Indicadores

Arquivo para ferramentas: [`../iocs/artex-iocs.csv`](../iocs/artex-iocs.csv) (115 linhas, valores sem defang, com fonte por linha). Nesta página os endereços e domínios estão com defang.

## Como usar

- Endereços de nuvem e VPS são reatribuídos. O FBI recomenda tratar os IPs como infraestrutura histórica da janela de atividade e confirmar com telemetria atual antes de bloquear.
- User agents, nomes de arquivo e marcadores com `artex`, `artx` ou `probe` foram escolhidos pelos agentes em tempo de execução. São reais e úteis para hunting, mas mudam entre execuções (ThreatDefence).
- Domínios de serviços legítimos (APIs de LLM, `webhook.site`, `api.db-ip.com`) são contexto, nunca alerta isolado.
- Confiança: `high` = específico do ARTEX; `medium` = visto em atividade ARTEX, mas mutável ou compartilhado; `low` = serviço legítimo ou artefato comum; `context` = identificador de app legítimo útil para hunting.

## Endereços IP

| Indicador | Contexto | Ator | Fonte |
|---|---|---|---|
| 38.244.50[.]120 | Host ARTEX e diretório aberto | Não atribuído (Coreia do Sul) | FBI; CrowdStrike |
| 101.53.80[.]20, 205.214.59[.]31, 124.155.252[.]63, 154.201.79[.]246, 23.248.249[.]90, 23.158.220[.]98, 103.248.148[.]84, 203.160.133[.]172, 209.209.85[.]38 | Proxies | Não atribuído (Coreia do Sul) | FBI; CrowdStrike |
| 144.172.64[.]60, 144.172.64[.]99, 144.172.64[.]128 | Spray, sign-ins e atividade Graph | Storm-0940 | FBI; Microsoft; Huntress |
| 144.172.94[.]243 | Spray amplo e contínuo | Storm-0940 | Huntress |
| 187.15.88[.]186, 187.15.90[.]217, 187.15.89[.]186 | VPN transitória, relevante só em 15 e 16/10/2026 | Storm-0940 | FBI; Microsoft |
| 199.19.95[.]66, 199.19.95[.]67, 199.19.95[.]68 | C2 do WISP (ativo em 06/11/2026) | Storm-3358 | FBI |
| 91.92.240[.]238, 85.11.168[.]45, 178.16.54[.]129, 31.77.229[.]35 | Servidores ARTEX (ativos em 06/11/2026) | Storm-3358 | FBI |
| 85.11.167[.]52 | C2 (ativo em 06/11/2026) | Storm-3358 | FBI |
| 45.153.126[.]223, 89.46.234[.]50, 192.121.47[.]20 | C2 do BLOODALCHEMY | VAPOR PANDA | CrowdStrike |

O repositório da ThreatDefence mantém 102 endereços ligados ao ARTEX, cada um com fonte e data de revisão (`iocs/indicators.csv`). Use aquele feed para cobertura completa.

## Domínios

| Indicador | Contexto | Fonte |
|---|---|---|
| nginxmysql[.]com, sqlserver-sqlite[.]com, www[.]ddduuuppp[.]com | C2 do BLOODALCHEMY (VAPOR PANDA) | CrowdStrike |
| xcai[.]pro | Revendedor de API de LLM (Coreia do Sul) | FBI; CrowdStrike |
| api.anthropic[.]com, api.deepseek[.]com, open.bigmodel[.]cn, api.x[.]ai | APIs de LLM; investigar chamadas inesperadas de servidores junto com outra atividade | FBI |
| api.db-ip[.]com | Geolocalização da vítima pelos agentes | FBI |
| webhook[.]site | Saída de comandos para URLs rotativas | FBI; Microsoft |

## Hashes (SHA-256), VAPOR PANDA

| Hash | Arquivo |
|---|---|
| `49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068` | GameHook legítimo renomeado `svchost.exe` |
| `3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4` | `graphics-hook-filter64.dll` (loader) |
| `364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab` | `graphics-hook_config.bin` (payload) |

## User agents

| Valor | Confiança | Origem |
|---|---|---|
| `artex-enrich/*` | Alta | Microsoft (25/11/2026): GET curto por ativo novo, sem seguir redirect . Não existe no código atual (BaaRai/ARTEX @becc47a, 29/11/2026): o enrichment usa `Go-http-client/1.1` (`enrich/enrich.go:245-252`), ou o identificador abaixo quando configurado |
| `artex-verify-i<N>` (ex.: `artex-verify-i8920`) | Alta | Wiz (25/11/2026): Intent ID do ARTEX no user agent |
| `artex-update-check` | Média | Código ARTEX `server/update_check.go`: GET em `api.github.com/repos/BaaRai/ARTEX/releases/latest`, opcional (`ARTEX_UPDATE_CHECK=1`), no máximo 1 vez a cada 24 h. Visível no proxy de saída do host ARTEX |
| `ARTEX-Assessment/1.0` e `ARTEX-Assessment/1.0 (engagement=<ref>)` | Contexto | Código ARTEX `config/task_user_agents.go`: identificação opcional de teste autorizado, por tarefa e origem. Quem ataca não ativa |
| `Mozilla/5.0 (compatible; enricher/1.0)` | Alta | Código do fork ARTEX-CC `enrich/enrich.go:196` |
| `norma/*`, `norma/0.4` | Média | Microsoft; código Norma `tool/webfetch.go:236`. Presente em todo build sem modificação |
| `Mozilla/5.0 (spa-api-recon)`, `Mozilla/5.0 (spa-api-recon spider)` | Alta | Código ARTEX, skill `api-recon` |
| `artex-readonly/1.0`, `artex-pentest/1.0`, `artex-audit/1.0`, `artex-verify/1.0`, `artex-spawn/1`, `ARTEX-worker/1.0` | Alta | Datadog via ThreatDefence; escolhidos pelos agentes |
| `artex-agent`, `artex-judge-r121` | Alta | Dragos via ThreatDefence (CloudTrail, chaves canário) |
| `azure-toolkit/1.0` | Média | Microsoft, Storm-0940 |
| `ReconProbe/1.0` | Média | Wiz via ThreatDefence |
| `Python-urllib/3.12`, `python-requests/2.31.0`, `python-requests/2.34.2`, `curl/7.88.1`, `Go-http-client/1.1` | Baixa | Microsoft; Huntress; ThreatDefence. Comuns em automação legítima |

Lista completa no CSV.

## Artefatos em requisições e hosts

| Valor | Tipo | Fonte |
|---|---|---|
| `/zzz-nonexistent-xyz123` | Caminho canário antes do fuzzing | Wiz via ThreatDefence |
| `zzz_nonexistent_abc.txt`, `Notexist-xyz` | Objetos canário no S3 | Datadog via ThreatDefence |
| `callback?code=AAAA&state=notvalidb64!!` | Sonda de callback OAuth | Wiz via ThreatDefence |
| `eyJhbGciOiJub25lI` | Início de JWT com `alg: none` | Wiz via ThreatDefence |
| `X-ARTX-KEY` | Cabeçalho de web shell escrita pelos agentes | Eye Security via ThreatDefence |
| `artex-probe-<5 dígitos>`, conta `ArtexProbe` | Arquivos e contas de teste | Google GTIG via ThreatDefence |
| `cl1217.jsp`, `f1219a.jsp`, `z1219.jsp` | Web shells via log do MySQL | Google GTIG via ThreatDefence |
| `C:\ProgramData\artx5v\`, prefixo `art18-`, `artx`/`artex` em linhas de comando e roles | Marcadores de host | CrowdStrike |
| `tomicdd/artex`, `congdonglinux/artex` | Imagens Docker com backdoor | BadByte via ThreatDefence |
| `artex-pace:artex-pace` em `HTTP_PROXY` | Credencial do proxy de gravação no host ARTEX | Código ARTEX |
| Portas 8787 e 8788 | Console e proxy MITM | Código ARTEX `cmd/artex/main.go` |
| `ARTEX — Autonomous Penetration Testing Console` | Título do console | Código ARTEX `web/src/config/app-config.ts:12` |
| favicon mmh3 `-576220750` | Favicon do console | ReversingLabs via ThreatDefence |
| `tasks/<task>/i<N>`, `exp<N>-worker-i<N>` | Diretório e sessão do worker com o Intent ID; vazam em linhas de comando | Código ARTEX `agent/worker.go:112, 367-368`; Wiz |
| Prefixos `artex-`, `pentest-`, `probe`, `canary` junto de `i<N>` (ex.: `pentest-i804759`, `artex-i37257`) | Contas, workflows de CI, recursos e tags de nuvem, user agents | Wiz. Não alertar em `i<N>` sozinho |
| `CN=artex CA, O=artex` | CA do proxy de gravação do ARTEX-CC (validade de 10 anos) | Código ARTEX-CC `cmd/artex-cc/cert.go:37-38` |
| Porta 9400 | Web UI e endpoint MCP do ARTEX-CC | Código ARTEX-CC `config/config.go:36` |
| User-Agent vazio | Replay do proxy do ARTEX-CC quando a requisição original não tinha user agent | Código ARTEX-CC `traffic/replay.go:246-249` |

## Identificadores para hunting no Entra ID (não bloquear)

| App ID | Aplicação |
|---|---|
| `506e08f9-6e9a-4da4-942b-a099a03644ae` | ConnectWise Cloud Backup (ex-SkyKick) |
| `24205314-2b89-4e07-a2a4-579e898a5640` | ConnectWise Cloud Management - MS Teams |
| `0de14c77-b9b0-4137-9360-34878a929827` | ConnectWise Cloud Management - MS Graph |
| `b78f6a77-d4e5-46fb-87e5-d1648bd02519` | ConnectWise Cloud Management - Exchange Online |
| `b2b55f5b-7758-4719-8d8f-88ae172e6bdb` | ConnectWise Cloud Management - SharePoint Online |
| `2399d300-6fca-4e6a-a686-399fefe75b83` | ConnectWise Cloud Management |
| `412dcf96-176d-4b3a-a1b0-4981ad66971e` | ConnectWise Cloud Management - Partner Center |

Códigos de erro de sign-in de service principal: `AADSTS7000215` (segredo inválido) e `AADSTS7000222` (segredo expirado). Sucesso depois dessas falhas exige investigação imediata (Microsoft).

Detecção de antivírus: `Behavior:Win64/ArtexAI` (Microsoft Defender Antivirus).

## Fontes

- FBI, FLASH-20261113-001: https://www.ic3.gov/CSA/2026/261113.pdf
- Microsoft, 21/10/2026 e 25/11/2026 (links em [fontes.md](fontes.md))
- Huntress: https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access
- CrowdStrike, Coreia do Sul e VAPOR PANDA (links em [fontes.md](fontes.md))
- ThreatDefence, `iocs/indicators.csv` (commit 12e37af, licença MIT): https://github.com/ThreatDefence/agentic-attack-detections
