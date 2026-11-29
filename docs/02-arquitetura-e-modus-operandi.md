# 2. Arquitetura e modus operandi

Base: leitura do código-fonte do fork comunitário BaaRai/ARTEX (commit `256e16a`, 28/11/2026) e da biblioteca de agentes BaaRai/Norma (commit `6f8b270`), do arquivo `source-code-signals.md` da ThreatDefence (commit `f787b5f` do ARTEX) e dos relatórios de campanha. Forks e builds renomeados podem divergir. Referências a arquivos (`caminho:linha`) apontam para o commit `256e16a`, exceto quando indicado.

## 2.1 Componentes

![Arquitetura do ARTEX](../images/diagramas/01-arquitetura-artex.png)

| Componente | Função | Relevância para detecção |
|---|---|---|
| Console web (Next.js embutido) | UI, API REST, SSE. Escuta em `127.0.0.1:8787` por padrão; em todas as interfaces na imagem Docker | Console exposto é detectável por varredura interna e externa |
| Goals | Divide o objetivo em metas verificáveis e extrai o escopo | Nenhum sinal direto no alvo |
| Planner | Lê o grafo de exploração e despacha intents. É o único gerador de intents | Nenhum sinal direto no alvo |
| Workers | Reivindicam um intent, executam ferramentas reais e gravam fatos, ativos e achados. 3 por padrão (`server/manager.go`, `defaultWorkers = 3`) | Origem das requisições contra o alvo |
| Grafo de ativos | Compartilhado entre tarefas: root_domain, subdomain, ip, service, app, endpoint | Explica o mapeamento metódico de ativos |
| Grafo de exploração | Por tarefa: goal, intent, fact, finding, hint | Explica a sequência de tentativas |
| Proxy MITM de gravação | `127.0.0.1:8788` (go-mitmproxy v1.9.2). Grava requisições e respostas como evidência | Reescreve o TLS de todas as ferramentas com a pilha Go |
| Enrichment | Resolve cada domínio novo direto em resolvedores públicos e envia um `GET` por ativo novo | Requisição curta, sem seguir redirect |
| Pool de LLM | Failover entre provedores e chaves, com prioridade e cooldown | Tráfego de servidores para APIs de LLM |
| Skills | Playbooks em disco: `api-recon`, `api-security`, `bbot-recon`, `codeaudit`, `php2shell`, `playwright-cli`, `scopesentry`, entre outras | User agents fixos nos scripts do `api-recon` |
| Integração ScopeSentry | Importa domínios, IPs, portas e endpoints de uma instância ScopeSentry (também do Autumn-27) | Reconhecimento prévio pode vir de outra ferramenta |

## 2.2 Loop planner-worker

![Loop planner-worker](../images/diagramas/02-loop-planner-worker.png)

1. Uma mudança no grafo acorda o planner (debounce de 800 ms, `server/engine.go:459`).
2. O planner lê a situação e despacha de 0 a N intents. Na maioria das vezes despacha zero: sem direção nova, a tarefa caminha para o fim.
3. Um worker ocioso consulta a fila a cada 800 ms (`server/engine.go:1181`), reivindica um intent e renova a reivindicação a cada 15 s (`db/exploration.go:37`).
4. O worker executa comandos reais. Dentro de um worker, as chamadas de ferramenta são seriais: comando, pausa enquanto o modelo pensa, próximo comando.
5. O resultado vira fato, ativo ou achado no grafo, o que acorda o planner de novo.

Limites que moldam o padrão de tráfego:

- Cada execução de worker tem limite padrão de 1200 s (20 min) (`server/server.go:430-438`).
- Uma técnica que se repete cerca de 3 vezes sem progresso é abandonada (`stagnationMinRepeats = 3`, `agent/tools.go:49`).
- Ao esgotar orçamento de tokens ou prazo da tarefa, o shell é retirado e todos os fluxos param ao mesmo tempo (ThreatDefence).
- O planner mantém uma lista de passos por tarefa e os workers consultam os traços uns dos outros (`search_all_worker_traces`), o que permite cadeias de ataque em várias etapas.

Efeito visível no alvo: até três fluxos intercalados e seriais a partir de um mesmo endereço, sem beacon periódico. Nada atinge o alvo em intervalo fixo (ThreatDefence, `source-code-signals.md`).

## 2.3 Ferramentas

Imagem Docker do fork BaaRai (`Dockerfile`): sqlmap, ffuf, nuclei com templates embutidos, httpx, katana, dalfox, bbot, nmap, netcat, whois, dig, curl, wget e Playwright com Chromium headless. A Microsoft lista como pré-configuradas nmap, nc, telnet, whois, dig, curl, wget, Playwright + Chromium, node, python3, git, ripgrep e jq, e como adicionadas pelos atores sqlmap, hydra, medusa, ncrack, nuclei, nikto, gobuster, ffuf, Metasploit, john e hashcat.

O código não contém módulos de Entra ID, Microsoft Graph, Okta, password spray, Kerberos, movimento lateral ou persistência. Esses comportamentos vêm das escolhas do operador e do modelo com as ferramentas disponíveis (ThreatDefence, `source-code-signals.md`).

## 2.4 Controles embutidos que o operador desliga

O ARTEX traz escopo, portões de aprovação humana, orçamento de tokens e um governador de ruído. O governador (`ARTEX_NOISE_PROFILE`) vem desligado por padrão e, quando ligado, limita as requisições por host:

| Perfil | Requisições por segundo por host | Jitter | Fonte |
|---|---|---|---|
| quiet | 2 | 0,5 | `egress/egress.go:54` |
| balanced | 5 | 0,2 | `egress/egress.go:55` |
| aggressive | 20 | 0,1 | `egress/egress.go:56` |

Algumas versões trazem blocklist padrão para `.gov`, `.gov.cn`, `.edu` e `.edu.cn` (`db/db.go:387-389`). O operador pode removê-la.

## 2.5 Modus operandi observado

![Cadeia de ataque](../images/diagramas/03-cadeia-de-ataque.png)

### Reconhecimento

- Leitura da aplicação nos primeiros minutos: bundles JavaScript, source maps, configs de runtime, documentação de API (ex.: `/env.js`, `/assets/config.json`, `/swagger/?format=openapi`) (ThreatDefence; Microsoft).
- Requisição de um caminho inexistente antes de cada rodada de fuzzing, para aprender a resposta de "não encontrado" (`/zzz-nonexistent-xyz123`; no S3, `zzz_nonexistent_abc.txt` e `Notexist-xyz`) (Wiz e Datadog via ThreatDefence).
- Fuzzing de diretórios com 500+ requisições, WHOIS e varredura ativa; consulta a `api.db-ip.com` para geolocalizar a vítima (FBI).
- Em credenciais de nuvem obtidas: checagens de capacidade com menos de 1 s de intervalo, blob escrito e apagado em cerca de 400 ms, varredura de `deployments/validate` em 11 tipos de recurso em 8 s, chamadas AWS com `DryRun` (FBI; ThreatDefence).

### Acesso inicial

- Exploração web: SQLi, SSTI, XXE, SSRF, IDOR, upload anônimo, injeção de comando, bypass de autenticação, APIs sem autenticação, senhas de administrador em bundles JavaScript de SPA (FBI).
- Identidade: assertivas SAML não assinadas, JWT `alg: none` enviado a mais de 60 variações de rota SSO em dois minutos, callbacks OAuth com código falso (`code=AAAA`) (FBI; ThreatDefence).
- Password spray em rajadas de 20 a 60 min, com intervalo mediano de 1 s e um user agent novo por rajada (ThreatDefence citando Wiz). Pico de 2.900 falhas por minuto de um IP do Storm-0940 (Microsoft).
- Abuso de confiança: credenciais de aplicação de fornecedor (ConnectWise), federação B2B, confiança entre contas de nuvem (FBI; Microsoft; Huntress).

### Execução, persistência e escalada

- Web shells JSP e PHP, inclusive escritos pelo MySQL após redirecionar o log para pasta web; nomes curtos e incrementais (`cl1217.jsp`, `f1219a.jsp`, `z1219.jsp`) (FBI; GTIG via ThreatDefence; Microsoft).
- Comandos por APIs Kudu/SCM do Azure App Service (FBI; Microsoft).
- Credenciais adicionadas a aplicações OAuth existentes; aplicação que se atribui Global Administrator (Microsoft; Huntress).
- IMDS consultado via XXE, Kerberoasting, DCSync, leitura de LAPS, RBCD, conta criada com `is_admin=true` (FBI; CrowdStrike).
- RATs open source WISP, vshell e AdaptixC2; backdoor BLOODALCHEMY no caso VAPOR PANDA (FBI; CrowdStrike).

### Movimento lateral, coleta e C2

- Enumeração de mais de 110.000 objetos do AD; inventário de hosts sem EDR (FBI; CrowdStrike).
- nmap em 5985/5986 seguido de WinRM, PsExec, NetExec, pass-the-hash, pass-the-ticket e relay Kerberos (ThreatDefence; FBI).
- Leitura de bancos, blobs e caixas de correio; volumes de 100 GB para staging; saída de comandos para URLs rotativas do `webhook.site` (FBI).
- Proxies residenciais, SOCKS, Tor, Chisel e SoftEther (FBI).

### Ritmo

- Rajadas de 2 a 25 s seguidas de pausas longas; o Google contou 27 eventos em 23 s (ThreatDefence).
- Sessões de 24 a 30 h; novos IPs em minutos após bloqueio (Wiz via The Hacker News).
- Duas ou três cadeias de ataque simultâneas e novas tentativas por outros caminhos após contenção (Microsoft).
- Os agentes rotulam o próprio trabalho: user agents, arquivos e contas com `artex`, `artx` ou `probe` no nome aparecem em intrusões, mas não estão no código público. São escolhas do modelo em tempo de execução e mudam entre execuções (ThreatDefence).

## 2.6 Infraestrutura do operador

Infraestrutura da campanha contra a Coreia do Sul, segundo diagrama da Zscaler ThreatLabz (não reproduzido aqui por falta de confirmação dos direitos de uso): servidor de trabalho com ARTEX, PostgreSQL e skills; workspace com Claude Code, Codex e Grok; servidor de salto com contas de IA adicionais; rota de modelo via `xcai[.]pro`; backup e exfiltração para Backblaze B2; rota de proxy até o alvo.

Cadeia de ataque da mesma campanha, segundo a Zscaler ThreatLabz: reconhecimento por agentes ARTEX, exploração de aplicações web, exfiltração de nomes, telefones, renda e limites de crédito, e planejamento de monetização com Claude Code e canais do Telegram.

As imagens Docker `tomicdd/artex` e `congdonglinux/artex` têm backdoor no binário do console e somavam 7.946 downloads até 03/11/2026 (BadByte via ThreatDefence). Os nomes constam aqui apenas como indicadores para bloqueio e hunting; nenhuma delas foi baixada ou analisada neste repositório.

## Fontes

- BaaRai/ARTEX: https://github.com/BaaRai/ARTEX
- BaaRai/Norma: https://github.com/BaaRai/Norma
- ThreatDefence, `source-code-signals.md`: https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/source-code-signals.md
- FBI, FLASH-20261113-001: https://www.ic3.gov/CSA/2026/261113.pdf
- Microsoft, 25/11/2026: https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- The Hacker News, Storm-0940: https://thehackernews.com/2026/10/china-linked-hackers-use-artex-ai.html
- CrowdStrike, VAPOR PANDA: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
