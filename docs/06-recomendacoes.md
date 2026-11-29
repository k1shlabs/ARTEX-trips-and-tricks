# 6. Recomendações defensivas

Consolidado de FBI, Microsoft, CrowdStrike, Huntress, CERT-In e FSC. Cada item indica a fonte.

## Reduzir a superfície externa

- Inventariar todas as aplicações expostas, incluindo portais de parceiros e fornecedores, backends móveis, aplicações de funcionários, sistemas legados e integrações de terceiros (FBI).
- Restringir a redes confiáveis a administração de nuvem, gestão de dispositivos de rede, endpoints Kudu/SCM, hipervisores e plataformas de backup (FBI).
- Desabilitar autenticação básica de publicação onde não for necessária e restringir o SCM a redes de gestão aprovadas (FBI).
- Exigir revisão de arquitetura antes de expor cargas ou interfaces de gestão à internet (FBI).
- Retirar da internet ambientes de UAT, staging e teste; isolar não produção de produção, sem credenciais ou caminhos de rede compartilhados (CERT-In CIAD-2026-0058).
- Remover source maps de produção e fechar cadastro aberto, tokens OAuth sem validação e rotas SSO mal protegidas (ThreatDefence).

## Identidade e aplicações

- Menor privilégio para permissões e consentimentos de aplicações multi-tenant (FBI; Microsoft).
- Monitorar adição de credenciais, atribuição de papéis e atividade app-only anômala, sobretudo em apps com escopos altos (FBI; Microsoft).
- Revisar sign-ins de service principal com sucesso e com falha separadamente; não limitar a revisão aos IPs publicados (FBI; Microsoft).
- Pesquisar apps por ID, não por nome de exibição (Microsoft).
- Desabilitar, sem excluir, apps de fornecedor comprometidos; excluir remove o consentimento e destrói evidência (Huntress; Microsoft).
- Políticas de gestão de aplicações para restringir segredos e limitar validade; restringir Application Administrator e Cloud Application Administrator; Conditional Access para workload identities (Huntress; Microsoft).
- MFA resistente a phishing para administradores, bloqueio de autenticação legada, Entra Password Protection e smart lockout (Microsoft).
- Rotacionar chaves de assinatura, chaves de pré-autenticação e credenciais de serviço após suspeita de exposição, incluindo backups antigos e exportações de diretório (CrowdStrike).
- Validar assinatura SAML e exigir IMDSv2 (CrowdStrike).

## Aplicações e APIs

- Rate limit, limite de destinatários, limites de transação e alertas quando a aplicação opera muito acima do volume normal (FBI).
- Em portais de parceiros e funcionários, alertar sobre buscas sequenciais e volume alto de registros por sessão; autorização no servidor; responder só com os campos necessários (FBI).
- Não devolver stack trace, mensagem de compilador, erro SQL, caminho interno ou detalhe de framework a usuário não autenticado (FBI).
- Varredura contínua de segredos em repositórios, imagens de contêiner, artefatos de build e pipelines; rotação imediata do que vazar (FBI; Microsoft).
- WAF em modo de prevenção, proteção contra bots e rate limiting na borda (Microsoft).
- Diretórios da aplicação somente leitura para o usuário de runtime e monitoramento de integridade de arquivos (CERT-In CIAD-2026-0058).
- Em sistemas de pagamento: maker-checker, limites por transação e diários, alerta para transação-teste de valor mínimo seguida de valor alto (CERT-In CIAD-2026-0046 e 0058).

## Servidores e rede

- EDR em todos os servidores expostos, inclusive Linux, com proteção contra adulteração (Microsoft; CrowdStrike; CERT-In).
- Restringir saída dos servidores web; egress negado por padrão com proxy de lista permitida (Microsoft; CERT-In).
- Monitorar uso e chaves de APIs de LLM, sobretudo em servidores; proibir ferramentas ofensivas de IA na infraestrutura corporativa fora de testes autorizados (CERT-In CIAD-2026-0058).
- Defender for Identity (ou equivalente) em todos os DCs, gMSA, Windows LAPS e acesso just-in-time (Microsoft).
- Monitoramento 24x7 com limiares mais baixos em feriados e fins de semana; assumir persistência após incidente (CERT-In CIAD-2026-0058).

## Engano e honeytokens

- Honeypots, painéis administrativos falsos e credenciais canário geram sinal de alta confiança contra agentes que testam tudo o que encontram (Microsoft; CERT-In). A Dragos registrou user agents ARTEX ao checar chaves AWS plantadas como canário (via ThreatDefence).
- SpikeStrip (Arcanum) insere comentários-isca reversíveis em HTML e JavaScript. O perfil `--mode artex` gera caminhos de API, chunks e entradas de rota falsos com uma chave única de 12 caracteres hexadecimais. Testes offline do autor contra dois forks mostraram que os extratores estáticos da skill `api-recon` aceitam esses candidatos: 6 APIs, 1 rota, 1 chunk e 1 entrada de mapa de rotas falsos. O projeto se declara experimental e não mede efeito em uma execução completa do ARTEX. Uso defensivo: buscar as chaves nos logs de acesso; uma requisição a um caminho-isca indica cliente automatizado que lê código-fonte.

## Resposta a incidente

- Preservar logs do Entra, Purview, SIEM e Graph sem atrasar a contenção (FBI; Microsoft).
- Remover credenciais, grants, owners e identidades não autorizados só depois de preservar evidência (FBI).
- Revisar a partir de 01/08/2026, data mais antiga de uso malicioso relatada (ThreatDefence; FBI).
- Reportar ao FBI (www.ic3.gov) com os dados listados em [05-sinais-de-deteccao.md](05-sinais-de-deteccao.md), seção 5.7. No Brasil, notificar o CTIR Gov (órgãos públicos federais) ou o CERT.br, conforme o tipo de organização (recomendação deste repositório, sem fonte nos relatórios acima).

## Fontes

- FBI, FLASH-20261113-001: https://www.ic3.gov/CSA/2026/261113.pdf
- Microsoft, 21/10/2026 e 25/11/2026 (links em [fontes.md](fontes.md))
- Huntress: https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access
- CrowdStrike, VAPOR PANDA: https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- CERT-In CIAD-2026-0046 e CIAD-2026-0058 (links em [fontes.md](fontes.md))
- SpikeStrip (commit 7681da3): https://github.com/Arcanum-Sec/SpikeStrip
