# 5. Sinais de detecção comportamental

Esta página lista o que o ARTEX deixa nos logs, com limiares publicados por quem já caçou a ferramenta. Ela é a base da seção de regras para Wazuh (fase 2 deste repositório).

Princípio: o agente troca IP e user agent em minutos. Comportamento (ritmo, volume, sequência, processos) sobrevive a essas trocas. User agent e IP entram como reforço de confiança, não como gatilho único (ThreatDefence; Microsoft).

![Pontos de telemetria](../images/diagramas/06-pontos-de-telemetria.png)

## 5.1 Borda, WAF e logs de acesso web

| Sinal | Limiar publicado | Fonte | Log necessário |
|---|---|---|---|
| Rajada de requisições por IP | 100 ou mais caminhos distintos e 50 ou mais erros 4xx por minuto | Microsoft (hunting 5) | Access log (nginx, Apache, IIS), WAF |
| Várias famílias de user agent da mesma origem | 3 ou mais famílias (aws, python, curl, norma, go, scanner, browser) e 20 ou mais requisições em 1 min, por IP público | ThreatDefence (hunt 17); Elastic (13/11/2026, hunt ES\|QL com o mesmo limiar e famílias aws, python, curl, norma, browser) | Access log, proxy, auditoria de nuvem |
| Rajadas curtas de execução | 2 a 25 s por rajada; 3 workers paralelos por tarefa | Google GTIG via Elastic; código ARTEX `server/manager.go` (`defaultWorkers = 3`) | Access log, auditoria de nuvem |
| Intent ID crescente | `i<N>` junto de `artex-`, `pentest-`, `probe`, `canary` ou de `tasks/<task>/i<N>`; números que sobem entre incidentes indicam a mesma instalação, mesmo com IPs rotativos | Wiz (25/11/2026) | Access log, CloudTrail, Azure Activity, Entra, linhas de comando |
| Reconhecimento de aplicação | 2 ou mais marcadores do mesmo IP: source map, config, canário, token sem assinatura, recuperação de conta | ThreatDefence (hunt 4) | Access log, WAF |
| Caminho canário de "não encontrado" | `/zzz-nonexistent-xyz123` e variantes | Wiz via ThreatDefence | Access log |
| JWT `alg: none` em rotas SSO | Token iniciado por `eyJhbGciOiJub25lI`; 60+ rotas em 2 min | Wiz via ThreatDefence | Access log com query string, WAF |
| Callback OAuth com código falso | `code=AAAA` | Wiz via ThreatDefence | Access log |
| Ritmo de perfil de ruído | Intervalos estáveis de 500 a 750 ms, 200 a 240 ms ou 50 a 55 ms por host | Código ARTEX `egress/egress.go` (ThreatDefence) | Access log com timestamp em ms |
| Leitura de página sem assets | `norma/0.4` faz GET de HTML e recusa `.js`, `.css`, imagens e fontes | Código Norma `tool/webfetch.go` | Access log |
| GET de enrichment | `Go-http-client/1.1`, `Connection: close`, sem seguir redirect, no máximo 1 por ativo a cada 5 min | Código ARTEX `enrich/enrich.go` (ThreatDefence) | Access log, WAF |
| Toolchain do container a partir de uma origem | curl 7.88.1, Wget 1.21.3, sqlmap, nuclei, ffuf, httpx, katana, dalfox, Playwright headless do mesmo IP | Código ARTEX `Dockerfile` (ThreatDefence) | Access log |
| Conta registrada por quem está sondando | Cadastro de conta pelo mesmo IP que gerou varredura | ThreatDefence (hunt 27) | Access log da aplicação |

## 5.2 Identidade (Entra ID, Okta, aplicações)

| Sinal | Limiar publicado | Fonte |
|---|---|---|
| Spray em ritmo fixo | Mais de 200 falhas, mais de 20 usuários e intervalo mediano de até 2 s por IP e user agent | ThreatDefence (hunt 2) |
| Spray que termina em sucesso | Login bem-sucedido de IP que antes falhou contra muitos usuários | ThreatDefence (hunt 3) |
| Segredo de app adivinhado | Falhas 7000215/7000222 e sucesso do mesmo IP, ou 3+ service principals distintos | Microsoft; ThreatDefence (hunt 18) |
| Sign-ins de SP de um IP | 3 ou mais aplicações em 1 h | Microsoft (hunting 4) |
| App muda o próprio acesso | Credencial adicionada e papel atribuído pelo mesmo ator em 1 h; service principal que se atribui papel | Microsoft (hunting 6); Huntress |
| Uma app pedindo tokens para vários recursos | 3+ recursos distintos em 15 min, fora da linha de base | ThreatDefence (hunt 19) |
| Rajada de Graph por app | Mais de 100 requisições ou mais de 20 negadas por hora | ThreatDefence (hunt 6) |

## 5.3 Nuvem

| Sinal | Limiar publicado | Fonte |
|---|---|---|
| Rajada de DryRun AWS | `Client.DryRunOperation`/`UnauthorizedOperation`: 10+ chamadas e 5+ ações em 5 min por identidade e IP | ThreatDefence (hunt 14) |
| Infraestrutura criada após teste | 3+ tipos entre CreateKeyPair, ImportKeyPair, AllocateAddress, RunInstances, CreateVolume, CreateSecurityGroup em 1 h | ThreatDefence (hunt 14) |
| Sweep de acesso negado | 8+ ações negadas distintas | ThreatDefence (hunt 9) |
| Busca de segredo no CloudWatch | `FilterLogEvents` com `limit=1000` e padrões como `AKIA` | ThreatDefence (hunt 8) |
| Validação ARM em massa | 5+ `deployments/validate/action` por minuto | ThreatDefence (hunt 15) |
| Blob escrito e apagado | DeleteBlob em até 2 s após PutBlob, mesmo objeto e IP | ThreatDefence (hunt 15) |
| Leitura em massa de Key Vault | 20+ leituras de segredo em 3+ cofres em 15 min | Microsoft; ThreatDefence |

## 5.4 Servidores (Wazuh agent, Sysmon, auditd, FIM)

| Sinal | Limiar publicado | Fonte |
|---|---|---|
| Processo de servidor web gerando shell | w3wp.exe, php-fpm, httpd, apache2, java gerando sh, bash, cmd.exe, PowerShell; 10+ comandos distintos em 5 min (Microsoft) ou 5+ em 10 min (ThreatDefence) | Microsoft (hunting 1); ThreatDefence (hunt 11) |
| Script novo em pasta web | .php, .jsp, .jspx, .asp, .aspx, .ashx criado por servidor web ou banco; 3+ arquivos em 10 min | Microsoft (hunting 2) |
| Log do MySQL apontado para pasta web | `general_log_file` ou `slow_query_log_file` em diretório servido | ThreatDefence (hunt 13) |
| Leitura de vários tipos de segredo | 3+ tipos em 10 min: shadow, .env, chaves SSH, credenciais AWS/Azure, kube config | Microsoft (hunting 3) |
| Saída para webhook ou túnel | curl, wget ou netcat de servidor para webhook.site, serviços de túnel ou IP direto | ThreatDefence (hunt 12); FBI |
| Nomes de artefato ARTEX | `artex-probe-`, `ArtexProbe`, `artx5v`, `art18-` em arquivos, contas e linhas de comando | ThreatDefence (hunt 10); CrowdStrike |
| Bytes de bracketed paste em shell | `ESC[200~` e `ESC[201~` em entrada de shell interativo dirigida por `shell_send` | Código Norma (ThreatDefence, hunt 30) |
| Console ARTEX no próprio ambiente | Escuta em 8787/8788, binário `/app/artex`, imagens `tomicdd/artex` ou `congdonglinux/artex` | ThreatDefence (hunt 20) |

## 5.5 Active Directory

| Sinal | Limiar publicado | Fonte |
|---|---|---|
| Kerberoasting | Evento 4769 com RC4 (0x17), 10+ serviços por conta e IP em 10 min | ThreatDefence (hunt 16) |
| DCSync | Evento 4662 com GUIDs de replicação por conta que não é DC | ThreatDefence (hunt 16) |
| Fan-out WinRM | Conexões 5985/5986 de um host para 10+ destinos em 10 min | ThreatDefence (hunt 16) |

## 5.6 Rede

| Sinal | Fonte |
|---|---|
| Servidores chamando APIs de LLM (api.deepseek.com, open.bigmodel.cn, api.x.ai, api.anthropic.com) ou revendedores sem motivo de negócio | FBI; CERT-In CIAD-2026-0058 |
| Gateway de LLM self-hosted ou revendedor (CLIProxyAPI, New API) em logs de egress | FBI |
| DNS direto em UDP/53 para 1.1.1.1, 8.8.8.8, 9.9.9.9 e outros resolvedores públicos a partir do host ARTEX | Código ARTEX `enrich/enrich.go` (ThreatDefence) |
| Fingerprint TLS da pilha Go para ferramentas que normalmente têm outro (curl, sqlmap, Chromium) quando a gravação de tráfego está ligada | ThreatDefence |

## 5.7 O que o FBI pede em caso de incidente

Artefatos de console e configuração ARTEX; logs de autenticação com ASN, provedor e user agent; atividade Graph e auditoria Entra/M365; buscas sequenciais e volume de registros por sessão em portais; conexões a APIs de LLM e gateways; logs de nuvem (DryRun, validate, blob, Kudu, IMDS, PassRole); web shells, RATs e credenciais OAuth novas; características do ataque (rajadas, falhas com mudanças incrementais, subagentes gerando requisições duplicadas); impacto e tempos de detecção e contenção.

## Fontes

- ThreatDefence, advisory e hunts 1 a 21: https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting
- ThreatDefence, `source-code-signals.md` e `hunting-order.md`: https://github.com/ThreatDefence/agentic-attack-detections/tree/main/frameworks/artex
- Microsoft, 25/11/2026: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- FBI, FLASH-20261113-001: https://www.ic3.gov/CSA/2026/261113.pdf
