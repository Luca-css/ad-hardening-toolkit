<#
.SYNOPSIS
    Auditoria de segurança do Active Directory.
.DESCRIPTION
    Gera relatório HTML e/ou CSV com contas inativas, contas com senha sem
    expiração, contas bloqueadas e membros de grupos privilegiados.

    O script pode ser carregado com dot-source (. .\audit_ad.ps1) para expor
    as funções sem executar a auditoria (usado pelos testes Pester).
.PARAMETER InativosApos
    Número de dias sem logon para considerar uma conta habilitada como inativa.
.PARAMETER Exportar
    Formato de saída: HTML, CSV ou Ambos.
.PARAMETER PastaSaida
    Pasta onde os relatórios serão gravados (padrão: pasta do script).
.EXAMPLE
    .\audit_ad.ps1 -InativosApos 90 -Exportar HTML
#>
[CmdletBinding()]
param(
    [int]    $InativosApos = 90,
    [ValidateSet('HTML', 'CSV', 'Ambos')]
    [string] $Exportar     = 'HTML',
    [string] $PastaSaida   = $PSScriptRoot
)

# ---------------------------------------------------------------------------
# Coleta (depende do módulo ActiveDirectory)
# ---------------------------------------------------------------------------

function Confirm-ADModule {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw 'Módulo ActiveDirectory não encontrado. Instale o RSAT.'
    }
    Import-Module ActiveDirectory -ErrorAction Stop
}

function Get-DataLimiteInatividade {
    param(
        [Parameter(Mandatory)] [int] $Dias,
        [datetime] $Referencia = (Get-Date)
    )
    $Referencia.AddDays(-$Dias)
}

function Get-ContaInativa {
    param([Parameter(Mandatory)] [int] $Dias)

    $limite = Get-DataLimiteInatividade -Dias $Dias
    Get-ADUser -Filter { Enabled -eq $true -and LastLogonDate -lt $limite } `
               -Properties LastLogonDate, PasswordLastSet, Description |
        Select-Object Name, SamAccountName, LastLogonDate, PasswordLastSet, Description |
        Sort-Object LastLogonDate
}

function Get-ContaSenhaNaoExpira {
    Get-ADUser -Filter { PasswordNeverExpires -eq $true -and Enabled -eq $true } `
               -Properties PasswordNeverExpires, PasswordLastSet |
        Select-Object Name, SamAccountName, PasswordLastSet
}

function Get-ContaBloqueada {
    Search-ADAccount -LockedOut |
        Select-Object Name, SamAccountName, LockedOut, LastLogonDate
}

function ConvertTo-MembroPrivilegiado {
    <# Converte membros retornados por Get-ADGroupMember em linhas do relatório. #>
    param(
        [Parameter(Mandatory)] [string] $Grupo,
        [object[]] $Membros
    )
    foreach ($m in @($Membros)) {
        if ($null -eq $m) { continue }
        [PSCustomObject]@{
            Grupo = $Grupo
            Nome  = $m.Name
            Conta = $m.SamAccountName
            Tipo  = $m.objectClass
        }
    }
}

function Get-MembroPrivilegiado {
    param(
        [string[]] $Grupos = @(
            'Domain Admins', 'Enterprise Admins', 'Schema Admins',
            'Administrators', 'Account Operators', 'Backup Operators'
        )
    )

    foreach ($grupo in $Grupos) {
        try {
            $membros = Get-ADGroupMember -Identity $grupo -Recursive -ErrorAction Stop
            ConvertTo-MembroPrivilegiado -Grupo $grupo -Membros $membros
        } catch {
            Write-Verbose "Grupo '$grupo' ignorado: $($_.Exception.Message)"
        }
    }
}

# ---------------------------------------------------------------------------
# Relatório (funções puras, sem acesso ao AD)
# ---------------------------------------------------------------------------

function ConvertTo-HtmlSafe {
    param([AllowNull()] [object] $Valor)
    if ($null -eq $Valor) { return '' }
    [System.Net.WebUtility]::HtmlEncode([string]$Valor)
}

function ConvertTo-HtmlSection {
    param(
        [AllowNull()] [object[]] $Dados,
        [Parameter(Mandatory)] [string] $Titulo,
        [string] $Cor = '#1a237e'
    )
    $itens = @($Dados | Where-Object { $null -ne $_ })
    $tituloHtml = ConvertTo-HtmlSafe $Titulo
    if ($itens.Count -eq 0) {
        return "<h3 style='color:$Cor'>$tituloHtml</h3><p style='color:#888;margin-bottom:16px'>Nenhum registro.</p>"
    }
    $props   = $itens[0].PSObject.Properties.Name
    $headers = ($props | ForEach-Object { "<th>$(ConvertTo-HtmlSafe $_)</th>" }) -join ''
    $rows    = ($itens | ForEach-Object {
        $tds = $_.PSObject.Properties | ForEach-Object { "<td>$(ConvertTo-HtmlSafe $_.Value)</td>" }
        "<tr>$($tds -join '')</tr>"
    }) -join ''
    $count = $itens.Count
    @"
<h3 style='color:$Cor;margin:24px 0 10px'>$tituloHtml <span style='font-weight:400;color:#888;font-size:.85rem'>($count registros)</span></h3>
<div style='overflow-x:auto'><table><thead><tr>$headers</tr></thead><tbody>$rows</tbody></table></div>
"@
}

function ConvertTo-HtmlReport {
    param(
        [string[]] $Secoes,
        [Parameter(Mandatory)] [string] $Dominio,
        [string] $Gerado = (Get-Date -Format 'dd/MM/yyyy HH:mm:ss')
    )
    $dominioHtml = ConvertTo-HtmlSafe $Dominio
    @"
<!DOCTYPE html><html lang="pt-BR">
<head><meta charset="UTF-8"><title>AD Audit — $dominioHtml</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',sans-serif;background:#f0f2f5;color:#333}
header{background:linear-gradient(135deg,#1a237e,#283593);color:#fff;padding:24px 32px}
header h1{font-size:1.5rem}
header p{opacity:.75;margin-top:4px;font-size:.85rem}
.container{max-width:1100px;margin:28px auto;padding:0 16px}
section{background:#fff;border-radius:10px;padding:20px 24px;margin-bottom:20px;box-shadow:0 2px 8px rgba(0,0,0,.08)}
table{width:100%;border-collapse:collapse;font-size:.82rem;margin-bottom:8px}
th{background:#e8eaf6;text-align:left;padding:8px 10px;color:#3949ab}
td{padding:7px 10px;border-bottom:1px solid #f0f0f0}
tr:hover td{background:#fafafa}
footer{text-align:center;padding:20px;color:#999;font-size:.8rem}
</style></head>
<body>
<header>
  <h1>Auditoria Active Directory</h1>
  <p>Domínio: <strong>$dominioHtml</strong> &nbsp;|&nbsp; Gerado em: <strong>$Gerado</strong></p>
</header>
<div class='container'>
$($Secoes -join "`n")
</div>
<footer>AD Hardening Toolkit · github.com/Luca-css/ad-hardening-toolkit · $Gerado</footer>
</body></html>
"@
}

function Get-SecaoRelatorio {
    <# Monta as quatro seções HTML a partir dos resultados coletados. #>
    param(
        [object[]] $Inativas,
        [object[]] $SemExpiracao,
        [object[]] $Bloqueadas,
        [object[]] $Privilegiados,
        [int] $InativosApos
    )
    @(
        "<section>$(ConvertTo-HtmlSection -Dados $Inativas      -Titulo "Contas Inativas (> $InativosApos dias)" -Cor '#c62828')</section>"
        "<section>$(ConvertTo-HtmlSection -Dados $SemExpiracao  -Titulo 'Senha sem Expiração'                    -Cor '#e65100')</section>"
        "<section>$(ConvertTo-HtmlSection -Dados $Bloqueadas    -Titulo 'Contas Bloqueadas'                      -Cor '#c62828')</section>"
        "<section>$(ConvertTo-HtmlSection -Dados $Privilegiados -Titulo 'Membros em Grupos Privilegiados'        -Cor '#1a237e')</section>"
    )
}

# ---------------------------------------------------------------------------
# Fluxo principal
# ---------------------------------------------------------------------------

function Invoke-Main {
    param(
        [int]    $InativosApos,
        [string] $Exportar,
        [string] $PastaSaida
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $timestamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
    $arquivoHtml = Join-Path $PastaSaida "ad_audit_$timestamp.html"
    $arquivoCsv  = Join-Path $PastaSaida "ad_audit_$timestamp.csv"

    Write-Host "`n  AD HARDENING TOOLKIT" -ForegroundColor Cyan
    Write-Host "  $(Get-Date -Format 'dd/MM/yyyy HH:mm')`n"

    Confirm-ADModule

    $inativas      = @(Get-ContaInativa -Dias $InativosApos)
    $semExpiracao  = @(Get-ContaSenhaNaoExpira)
    $bloqueadas    = @(Get-ContaBloqueada)
    $privilegiados = @(Get-MembroPrivilegiado)

    Write-Host "  Contas inativas (>$InativosApos dias): $($inativas.Count)"
    Write-Host "  Senha sem expiração:                  $($semExpiracao.Count)"
    Write-Host "  Contas bloqueadas:                    $($bloqueadas.Count)"
    Write-Host "  Membros em grupos privilegiados:      $($privilegiados.Count)"

    $secoes = Get-SecaoRelatorio -Inativas $inativas -SemExpiracao $semExpiracao `
        -Bloqueadas $bloqueadas -Privilegiados $privilegiados -InativosApos $InativosApos

    if ($Exportar -in 'HTML', 'Ambos') {
        $dominio = (Get-ADDomain).DNSRoot
        ConvertTo-HtmlReport -Secoes $secoes -Dominio $dominio |
            Out-File -FilePath $arquivoHtml -Encoding UTF8
        Write-Host "`n  HTML: $arquivoHtml" -ForegroundColor Green
        Start-Process $arquivoHtml
    }

    if ($Exportar -in 'CSV', 'Ambos') {
        $inativas | Export-Csv -Path $arquivoCsv -Encoding UTF8 -NoTypeInformation -Append
        Write-Host "  CSV:  $arquivoCsv" -ForegroundColor Green
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main -InativosApos $InativosApos -Exportar $Exportar -PastaSaida $PastaSaida
}
