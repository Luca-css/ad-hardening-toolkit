# ad-hardening-toolkit

Auditoria de higiene de contas do Active Directory em PowerShell, com relatório HTML/CSV.

![CI](https://github.com/Luca-css/ad-hardening-toolkit/actions/workflows/ci.yml/badge.svg)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE?logo=powershell&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

`audit_ad.ps1` consulta o Active Directory (somente leitura) e reúne, em um único relatório, os achados mais comuns de higiene de identidades: contas habilitadas sem logon recente, contas com senha que nunca expira, contas bloqueadas e membros de grupos privilegiados. O resultado é exibido no console e exportado em HTML e/ou CSV.

## Funcionalidades

- **Contas inativas** — usuários habilitados cujo `LastLogonDate` é anterior a N dias (padrão: 90), ordenados do logon mais antigo para o mais recente.
- **Senha sem expiração** — usuários habilitados com `PasswordNeverExpires = $true`.
- **Contas bloqueadas** — via `Search-ADAccount -LockedOut`.
- **Membros de grupos privilegiados** — membros (recursivos) de `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account Operators` e `Backup Operators`. Grupos inexistentes no domínio são ignorados.
- **Relatório HTML** com uma seção por verificação, contagem de registros, nome do domínio e data de geração (valores escapados para HTML).
- **Exportação CSV** da lista de contas inativas.

## Como funciona

O script é dividido em três camadas:

| Camada | Funções | Responsabilidade |
|--------|---------|------------------|
| Coleta | `Confirm-ADModule`, `Get-ContaInativa`, `Get-ContaSenhaNaoExpira`, `Get-ContaBloqueada`, `Get-MembroPrivilegiado` | Consultas ao AD (`Get-ADUser`, `Search-ADAccount`, `Get-ADGroupMember`) |
| Transformação | `Get-DataLimiteInatividade`, `ConvertTo-MembroPrivilegiado` | Cálculo da data de corte e normalização dos membros |
| Relatório | `ConvertTo-HtmlSafe`, `ConvertTo-HtmlSection`, `Get-SecaoRelatorio`, `ConvertTo-HtmlReport` | Geração do HTML, sem acesso ao AD |

O fluxo principal fica em `Invoke-Main` e só é executado quando o script é chamado diretamente; ao ser carregado com dot-source (`. .\audit_ad.ps1`), apenas as funções são definidas — é assim que os testes funcionam.

Não há pontuação (score): o relatório lista os achados para revisão manual.

## Requisitos

- Windows PowerShell 5.1 ou PowerShell 7+ em Windows
- Módulo **ActiveDirectory** (RSAT: *Active Directory Domain Services and Lightweight Directory Services Tools*)
- Máquina ingressada no domínio e conta com permissão de **leitura** no AD (não é necessário ser Domain Admin)

## Uso

```powershell
# Relatório HTML (padrão), contas inativas há mais de 90 dias
.\audit_ad.ps1

# Inatividade de 60 dias, exportando HTML e CSV para outra pasta
.\audit_ad.ps1 -InativosApos 60 -Exportar Ambos -PastaSaida C:\Relatorios

# Apenas CSV (contas inativas)
.\audit_ad.ps1 -Exportar CSV
```

| Parâmetro | Tipo | Padrão | Descrição |
|-----------|------|--------|-----------|
| `-InativosApos` | int | `90` | Dias sem logon para considerar a conta inativa |
| `-Exportar` | `HTML` \| `CSV` \| `Ambos` | `HTML` | Formato de saída |
| `-PastaSaida` | string | pasta do script | Destino dos arquivos gerados |

Ao gerar HTML, o relatório é aberto automaticamente no navegador padrão.

## Exemplo de saída

```text
  AD HARDENING TOOLKIT
  02/12/2026 09:15

  Contas inativas (>90 dias): 14
  Senha sem expiração:                  6
  Contas bloqueadas:                    2
  Membros em grupos privilegiados:      9

  HTML: C:\Relatorios\ad_audit_20261202_091512.html
```

Arquivos gerados: `ad_audit_<yyyyMMdd_HHmmss>.html` e `ad_audit_<yyyyMMdd_HHmmss>.csv`.

## Testes

Os testes usam [Pester 5+](https://pester.dev) e não exigem Active Directory: os cmdlets do módulo são substituídos por stubs e `Mock`.

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Invoke-Pester -Path ./tests -Output Detailed

# Lint
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

O workflow [`ci.yml`](.github/workflows/ci.yml) executa lint e testes a cada push e pull request.

## Estrutura

```text
ad-hardening-toolkit/
├── audit_ad.ps1                  # script de auditoria
├── tests/
│   └── AuditAD.Tests.ps1         # testes Pester
├── PSScriptAnalyzerSettings.psd1 # regras de lint
├── .github/workflows/ci.yml      # pipeline de CI
├── LICENSE
└── README.md
```

## Aviso legal

Use esta ferramenta apenas em domínios que você administra ou que está formalmente autorizado a auditar. O script realiza somente consultas de leitura, mas o relatório contém informações sensíveis sobre contas — armazene-o com o mesmo cuidado.

## Licença

Distribuído sob a licença MIT. Veja [LICENSE](LICENSE).
