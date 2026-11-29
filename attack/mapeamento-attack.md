# Mapeamento MITRE ATT&CK do ARTEX

Validado contra MITRE ATT&CK Enterprise v13.1, a versão carregada pelo Wazuh 4.14.10 (`ruleset/mitre/enterprise-attack.json`, idêntico ao release oficial `mitre/cti` ATT&CK-v13.1). Gerado por `tools/build_attack.py` a partir de `mapeamento-attack.csv`. Técnicas com mais de uma tática aparecem em cada tática. A coluna 'ID na fonte' mostra o ID citado pela fonte quando ele não existe na v13.1 e foi substituído pelo equivalente disponível.

Códigos de fonte:

- `FBI`: FBI FLASH-20261113-001 (13/11/2026)
- `MS-1021`: Microsoft, Storm-0940 e ConnectWise (21/10/2026)
- `MS-1125`: Microsoft, What defenders need to know about ARTEX (25/11/2026)
- `CS-KR`: CrowdStrike, campanha contra finanças da Coreia do Sul (07/10/2026)
- `CS-VP`: CrowdStrike, VAPOR PANDA (out/2026)
- `HUN`: Huntress, Vendor credential enables unauthorized access (out/2026)

## Reconnaissance

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1594](https://attack.mitre.org/techniques/T1594/) | Search Victim-Owned Websites | Leitura de bundles JavaScript, source maps, configs de runtime e documentação de API | MS-1125 | - |
| [T1595](https://attack.mitre.org/techniques/T1595/) | Active Scanning | Varredura ativa e mapeamento WHOIS de ativos | FBI, MS-1021 | - |
| [T1595.001](https://attack.mitre.org/techniques/T1595/001/) | Active Scanning: Scanning IP Blocks | Varredura de blocos IP e portas | MS-1125 | - |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning | Varredura de vulnerabilidades (CVEs conhecidos) | MS-1125 | - |
| [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | Active Scanning: Wordlist Scanning | Fuzzing de diretórios web com 500+ requisições | FBI, MS-1125 | - |

## Resource Development

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1583.003](https://attack.mitre.org/techniques/T1583/003/) | Acquire Infrastructure: Virtual Private Server | VPS para hospedar a instância ARTEX (38.244.50[.]120) e proxies | CS-KR | - |
| [T1588.002](https://attack.mitre.org/techniques/T1588/002/) | Obtain Capabilities: Tool | Uso de ferramentas de pentest comuns (nmap, sqlmap, hydra, nuclei, ffuf, Metasploit) pelos agentes; Uso do ARTEX e de LLMs (DeepSeek, GLM, Grok, Claude) para conduzir a intrusão | MS-1125, CS-KR, CS-VP | T1588.007 |

## Initial Access

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Credenciais vazadas e configurações de VPN roubadas | FBI, MS-1125, CS-VP | - |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Uso de credencial de aplicação ConnectWise para autenticar em tenants de clientes | FBI, MS-1021, MS-1125, HUN | - |
| [T1133](https://attack.mitre.org/techniques/T1133/) | External Remote Services | Acesso à rede interna por VPN com configuração e chave vazadas | FBI, CS-VP | - |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | SQLi, SSTI, XXE, SSRF, IDOR, upload anônimo, injeção de comando e bypass de autenticação | FBI, MS-1125, CS-VP | - |
| [T1195](https://attack.mitre.org/techniques/T1195/) | Supply Chain Compromise | Comprometimento da cadeia de suprimentos da ConnectWise | FBI, MS-1021 | - |
| [T1199](https://attack.mitre.org/techniques/T1199/) | Trusted Relationship | Abuso de confiança entre tenants e federação B2B | FBI, MS-1021, MS-1125 | - |

## Execution

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | Execução de comandos por web shell e APIs Kudu | FBI, MS-1125 | - |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell | Scripts iterativos de enumeração em PowerShell contra controladores de domínio | FBI | - |
| [T1651](https://attack.mitre.org/techniques/T1651/) | Cloud Administration Command | Comandos administrativos de nuvem (Kudu, cloud systems manager, scripts em VMs Azure) | MS-1125, CS-VP | - |

## Persistence

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Credenciais vazadas e configurações de VPN roubadas | FBI, MS-1125, CS-VP | - |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Uso de credencial de aplicação ConnectWise para autenticar em tenants de clientes | FBI, MS-1021, MS-1125, HUN | - |
| [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | Account Manipulation: Additional Cloud Credentials | Segredos adicionados a aplicações OAuth existentes | FBI, MS-1021, MS-1125, HUN | - |
| [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | Account Manipulation: Additional Cloud Roles | Aplicação se atribui o papel Global Administrator | FBI, MS-1021, MS-1125, HUN | - |
| [T1133](https://attack.mitre.org/techniques/T1133/) | External Remote Services | Acesso à rede interna por VPN com configuração e chave vazadas | FBI, CS-VP | - |
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Server Software Component: Web Shell | Web shells JSP e PHP (inclusive via log do MySQL redirecionado para pasta web) | FBI, MS-1125, CS-VP | - |
| [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | Hijack Execution Flow: DLL Search Order Hijacking | DLL do BLOODALCHEMY carregada por binário GameHook renomeado | FBI, CS-VP | - |

## Privilege Escalation

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Credenciais vazadas e configurações de VPN roubadas | FBI, MS-1125, CS-VP | - |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Uso de credencial de aplicação ConnectWise para autenticar em tenants de clientes | FBI, MS-1021, MS-1125, HUN | - |
| [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Access Token Manipulation: Token Impersonation/Theft | Abuso de delegação restrita baseada em recurso (RBCD) | FBI, CS-VP | - |
| [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | Hijack Execution Flow: DLL Search Order Hijacking | DLL do BLOODALCHEMY carregada por binário GameHook renomeado | FBI, CS-VP | - |

## Defense Evasion

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Masquerading: Match Legitimate Name or Location | Binário GameHook renomeado para svchost.exe | FBI, CS-VP | - |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Credenciais vazadas e configurações de VPN roubadas | FBI, MS-1125, CS-VP | - |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Uso de credencial de aplicação ConnectWise para autenticar em tenants de clientes | FBI, MS-1021, MS-1125, HUN | - |
| [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Access Token Manipulation: Token Impersonation/Theft | Abuso de delegação restrita baseada em recurso (RBCD) | FBI, CS-VP | - |
| [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Use Alternate Authentication Material: Pass the Hash | Pass-the-Hash (bloqueado por proteção de endpoint) | FBI | - |
| [T1550.003](https://attack.mitre.org/techniques/T1550/003/) | Use Alternate Authentication Material: Pass the Ticket | Pass-the-Ticket | FBI | - |
| [T1574.001](https://attack.mitre.org/techniques/T1574/001/) | Hijack Execution Flow: DLL Search Order Hijacking | DLL do BLOODALCHEMY carregada por binário GameHook renomeado | FBI, CS-VP | - |

## Credential Access

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | OS Credential Dumping: DCSync | DCSync para obter a chave krbtgt | MS-1125 | - |
| [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | OS Credential Dumping: /etc/passwd and /etc/shadow | Leitura de /etc/shadow | MS-1125 | - |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Adivinhação de senhas fracas | MS-1125 | - |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | Password spray com pico de 2.900 falhas por minuto | MS-1125, CS-VP | - |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | Obtenção de tokens de aplicação (Microsoft Graph) | MS-1021 | - |
| [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | Unsecured Credentials: Credentials In Files | Senhas de administrador em bundles JavaScript de SPA, arquivos .env e configs | FBI, MS-1125 | - |
| [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | Unsecured Credentials: Cloud Instance Metadata API | Consulta ao serviço de metadados da nuvem via XXE | FBI, MS-1125, CS-VP | - |
| [T1552.006](https://attack.mitre.org/techniques/T1552/006/) | Unsecured Credentials: Group Policy Preferences | Credenciais em Group Policy Preferences | FBI | - |
| [T1555](https://attack.mitre.org/techniques/T1555/) | Credentials from Password Stores | Leitura de senhas LAPS; Leitura de segredos em Azure Key Vault | FBI, CS-VP, MS-1021 | T1555.006 |
| [T1557.001](https://attack.mitre.org/techniques/T1557/001/) | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay | Relay Kerberos e SMB | FBI | - |
| [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Steal or Forge Kerberos Tickets: Kerberoasting | Kerberoasting | FBI, MS-1125 | - |
| [T1606](https://attack.mitre.org/techniques/T1606/) | Forge Web Credentials | Token de administrador forjado com chave de autenticação não rotacionada | FBI, CS-VP | - |
| [T1606.002](https://attack.mitre.org/techniques/T1606/002/) | Forge Web Credentials: SAML Tokens | Assertivas SAML não assinadas | FBI, CS-VP | - |

## Discovery

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1069.003](https://attack.mitre.org/techniques/T1069/003/) | Permission Groups Discovery: Cloud Groups | Descoberta de grupos e permissões de nuvem | FBI | - |
| [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | Account Discovery: Domain Account | Enumeração de mais de 110.000 objetos do Active Directory | FBI, MS-1125 | - |
| [T1087.004](https://attack.mitre.org/techniques/T1087/004/) | Account Discovery: Cloud Account | Enumeração de contas de nuvem e service principals | FBI, MS-1021, MS-1125 | - |
| [T1518.001](https://attack.mitre.org/techniques/T1518/001/) | Software Discovery: Security Software Discovery | Inventário de hosts Windows sem o sensor EDR | FBI, CS-VP | - |
| [T1526](https://attack.mitre.org/techniques/T1526/) | Cloud Service Discovery | Descoberta de serviços de nuvem acessíveis com a credencial obtida | FBI | - |
| [T1580](https://attack.mitre.org/techniques/T1580/) | Cloud Infrastructure Discovery | Mapeamento de permissões de credenciais Azure e AWS (DryRun, validação ARM, escrita e exclusão de blob de teste) | FBI, MS-1021, MS-1125 | - |

## Lateral Movement

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1021](https://attack.mitre.org/techniques/T1021/) | Remote Services | Movimento lateral com reuso de credenciais | MS-1125 | - |
| [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Remote Services: Windows Remote Management | Tentativa de movimento lateral por WinRM | FBI | - |
| [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Use Alternate Authentication Material: Pass the Hash | Pass-the-Hash (bloqueado por proteção de endpoint) | FBI | - |
| [T1550.003](https://attack.mitre.org/techniques/T1550/003/) | Use Alternate Authentication Material: Pass the Ticket | Pass-the-Ticket | FBI | - |

## Collection

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System | Coleta de dados do sistema local | FBI | - |
| [T1074.001](https://attack.mitre.org/techniques/T1074/001/) | Data Staged: Local Data Staging | Staging local de dados | FBI | - |
| [T1074.002](https://attack.mitre.org/techniques/T1074/002/) | Data Staged: Remote Data Staging | Volumes novos de 100 GB para preparar exfiltração | FBI | - |
| [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Email Collection: Remote Email Collection | Leitura de caixas de correio em servidor comprometido | FBI, CS-VP | - |
| [T1213](https://attack.mitre.org/techniques/T1213/) | Data from Information Repositories | Consulta a bancos de dados de backend | MS-1125 | T1213.006 |
| [T1530](https://attack.mitre.org/techniques/T1530/) | Data from Cloud Storage | Leitura em massa de blobs em armazenamento de nuvem | FBI, MS-1125 | - |
| [T1557.001](https://attack.mitre.org/techniques/T1557/001/) | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay | Relay Kerberos e SMB | FBI | - |

## Command and Control

| ID | Técnica | Atividade observada | Fontes | ID na fonte |
|---|---|---|---|---|
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols | C2 do BLOODALCHEMY por protocolos web | FBI | - |
| [T1090](https://attack.mitre.org/techniques/T1090/) | Proxy | Proxies residenciais e SOCKS | FBI, MS-1125, CS-KR | - |
| [T1090.003](https://attack.mitre.org/techniques/T1090/003/) | Proxy: Multi-hop Proxy | Tor e relays comprometidos | FBI, CS-VP | - |
| [T1102.002](https://attack.mitre.org/techniques/T1102/002/) | Web Service: Bidirectional Communication | Saída de comandos enviada a URLs rotativas do webhook.site | MS-1125 | - |
| [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer | Transferência de RATs (WISP, vshell, AdaptixC2) | FBI | - |
| [T1572](https://attack.mitre.org/techniques/T1572/) | Protocol Tunneling | Túneis Chisel e SoftEther | FBI, CS-VP | - |
