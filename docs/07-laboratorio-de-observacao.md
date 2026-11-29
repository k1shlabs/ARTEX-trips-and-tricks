# 7. Laboratório de observação

Objetivo: executar o ARTEX contra aplicações próprias, em ambiente isolado, para medir a telemetria que ele gera e calibrar as regras da fase 2. Não é um guia de ataque. Use apenas contra sistemas que você administra e com autorização escrita.

## Regras do laboratório

1. **Fonte confiável.** Instale a partir do repositório ou do registro oficial do projeto e verifique os checksums publicados. As imagens `tomicdd/artex` e `congdonglinux/artex` têm backdoor no binário do console (BadByte via ThreatDefence).
2. **Isolamento de rede.** Rede dedicada, sem rota para produção nem para a internet. Se usar provedor de LLM externo, libere só o endpoint da API no firewall. Modelos locais (Ollama) eliminam essa saída.
3. **Console fechado.** Mantenha 8787 e 8788 em loopback ou atrás de autenticação. A ThreatDefence contou milhares de consoles expostos.
4. **Escopo explícito.** Cadastre só os alvos do laboratório nas regras de escopo e mantenha os portões de aprovação ligados para comandos destrutivos.
5. **Sem credenciais reais.** Nada de chaves de nuvem, contas de domínio ou segredos de produção no laboratório.
6. **Descarte.** Destrua o ambiente ao final e revogue as chaves de API de LLM usadas.

## Alvos sugeridos

Aplicações vulneráveis mantidas para treinamento, rodando em contêineres na mesma rede isolada, por exemplo OWASP Juice Shop e DVWA, mais um servidor Linux e um Windows com agente Wazuh para observar a pós-exploração.

## Telemetria a coletar

| Camada | O que habilitar | Para validar |
|---|---|---|
| Proxy reverso na frente dos alvos | Access log com timestamp em milissegundos, user agent, query string, status e bytes | Rajadas 4xx, famílias de user agent, ritmo, canários |
| Servidores alvo Linux | Agente Wazuh, auditd com regras de `execve`, FIM nas pastas web | Servidor web gerando shell, arquivos novos em pasta web |
| Servidores alvo Windows | Agente Wazuh, Sysmon, auditoria de criação de processo com linha de comando | Mesmo que acima, mais PowerShell e w3wp.exe |
| Host ARTEX | Agente Wazuh, auditd, logs de DNS e firewall | Portas 8787/8788, `__artex-exec-drop`, resolvedores públicos, chamadas a APIs de LLM |
| Rede | Zeek ou Suricata no segmento | Fingerprint TLS da pilha Go, DNS direto, HTTP em claro dos alvos |

## Medições úteis

- Tempo entre a primeira requisição e a primeira exploração confirmada.
- Requisições por minuto por origem e distribuição dos intervalos entre requisições, com e sem `ARTEX_NOISE_PROFILE`.
- User agents vistos e quantos mudam entre execuções.
- Quantas tentativas o agente faz antes de abandonar uma técnica.
- Diferença de comportamento entre modelos (por exemplo, um modelo local e um provedor comercial).

Os resultados alimentam os limiares das regras Wazuh da fase 2. Registrar versão do ARTEX (commit), modelo, perfil de ruído e alvo em cada execução.
