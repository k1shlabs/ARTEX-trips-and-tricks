# Política de segurança

Este repositório contém material defensivo sobre o ARTEX: documentação, indicadores, mapeamento ATT&CK, testes atômicos de emulação no formato Atomic Red Team e um decoder do Wazuh. Não contém o ARTEX, exploits nem imagens Docker com backdoor.

## Versões suportadas

Não há branches de release. Só o último commit da `main` é mantido.

| Componente | Testado em | Suportado |
|---|---|---|
| Wazuh manager e agente | 4.14.8 | Sim |
| Windows Server | 2022 Datacenter (build 20348) | Sim |
| Sysmon | 15.22 | Sim |
| Atomics | Invoke-AtomicRedTeam 2.1.0, PowerShell 7.7.0 | Sim |

## O que reportar

- Bypass ou falso negativo em um decoder ou regra deste repositório.
- Expressão regular que permita consumo excessivo de CPU (ReDoS) ou injeção de log contra o manager do Wazuh.
- Teste atômico que saia do escopo de laboratório: tráfego para um alvo diferente do informado nos `input_arguments` ou alteração não revertida pelo `cleanup_command`.
- Indicador incorreto ou que aponte para infraestrutura legítima.
- Dado sensível publicado por engano, como chaves, tokens ou endereços reais.

## Como reportar

Abra uma issue sem detalhes exploráveis e peça um canal privado, ou use o recurso Private vulnerability reporting do GitHub, se estiver habilitado no repositório.

## Uso responsável

Os testes atômicos são para laboratório próprio. Em nuvem, siga a política de testes do provedor. A política da AWS, por exemplo, proíbe flooding e exige formulário prévio para atividades de red team.
