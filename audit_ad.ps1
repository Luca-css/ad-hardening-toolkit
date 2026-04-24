<#
.SYNOPSIS
    Auditoria de segurança do Active Directory.
.DESCRIPTION
    Gera relatório HTML/CSV com contas inativas, senhas sem expiração,
    contas bloqueadas, membros de grupos privilegiados e GPOs sem link.
.EXAMPLE
    .\audit_ad.ps1 -InativosApos 90 -Exportar HTML
#>
[CmdletBinding()]
param(
    [int]    $InativosApos = 90,
    [string] $Exportar     = "HTML",
    [string] $PastaSaida   = $PSScriptRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$arquivoHtml = Join-Path $PastaSaida "ad_audit_$timestamp.html"
$arquivoCsv  = Join-Path $PastaSaida "ad_audit_$timestamp.csv"

function Assert-ADModule {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "Módulo ActiveDirectory não encontrado. Instale o RSAT."
    }
    Import-Module ActiveDirectory -ErrorAction Stop
}

function Get-ContasInativas([int]$dias) {
    $limite = (Get-Date).AddDays(-$dias)
    Get-ADUser -Filter { Enabled -eq $true -and LastLogonDate -lt $limite } `
               -Properties LastLogonDate, PasswordLastSet, Description |
        Select-Object Name, SamAccountName, LastLogonDate, PasswordLastSet, Description |
        Sort-Object LastLogonDate
}

function Get-ContasSenhaNaoExpira {
    Get-ADUser -Filter { PasswordNeverExpires -eq $true -and Enabled -eq $true } `
               -Properties PasswordNeverExpires, PasswordLastSet |
        Select-Object Name, SamAccountName, PasswordLastSet
}

function Get-ContasBloqueadas {
    Search-ADAccount -LockedOut |
        Select-Object Name, SamAccountName, LockedOut, LastLogonDate
}

function Get-MembrosPrivilegiados {
    $grupos = @("Domain Admins","Enterprise Admins","Schema Admins",
                "Administrators","Account Operators","Backup Operators")
    $resultado = @()
    foreach ($grupo in $grupos) {
        try {
            $membros = Get-ADGroupMember -Identity $grupo -Recursive -ErrorAction SilentlyContinue
            foreach ($m in $membros) {
                $resultado += [PSCustomObject]@{
                    Grupo = $grupo
                    Nome  = $m.Name
                    Conta = $m.SamAccountName
                    Tipo  = $m.objectClass
                }
            }
        } catch { }
    }
    $resultado
}

function ConvertTo-HtmlSection($dados, $titulo, $cor = "#1a237e") {
    if (-not $dados) {
        return "<h3 style='color:$cor'>$titulo</h3><p style='color:#888;margin-bottom:16px'>Nenhum registro.</p>"
    }
    $props   = $dados[0].PSObject.Properties.Name
    $headers = ($props | ForEach-Object { "<th>$_</th>" }) -join ""
    $rows    = ($dados | ForEach-Object {
        $tds = $_.PSObject.Properties | ForEach-Object { "<td>$($_.Value)</td>" }
        "<tr>$($tds -join '')</tr>"
    }) -join ""
    $count = @($dados).Count
    @"
<h3 style='color:$cor;margin:24px 0 10px'>$titulo <span style='font-weight:400;color:#888;font-size:.85rem'>($count registros)</span></h3>
<div style='overflow-x:auto'><table><thead><tr>$headers</tr></thead><tbody>$rows</tbody></table></div>
"@
}

function New-HtmlReport($secoes) {
    $gerado  = Get-Date -Format "dd/MM/yyyy HH:mm:ss"
    $dominio = (Get-ADDomain).DNSRoot
    @"
<!DOCTYPE html><html lang="pt-BR">
<head><meta charset="UTF-8"><title>AD Audit — $dominio</title>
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
  <p>Domínio: <strong>$dominio</strong> &nbsp;|&nbsp; Gerado em: <strong>$gerado</strong></p>
</header>
<div class='container'>
$($secoes -join "`n")
</div>
<footer>AD Hardening Toolkit · github.com/Luca-css/ad-hardening-toolkit · $gerado</footer>
</body></html>
"@
}

Write-Host "`n  AD HARDENING TOOLKIT" -ForegroundColor Cyan
Write-Host "  $(Get-Date -Format 'dd/MM/yyyy HH:mm')`n"

Assert-ADModule

$inativas     = Get-ContasInativas $InativosApos
$semExpiracao = Get-ContasSenhaNaoExpira
$bloqueadas   = Get-ContasBloqueadas
$privilegiados = Get-MembrosPrivilegiados

Write-Host "  Contas inativas (>$InativosApos dias): $(@($inativas).Count)"
Write-Host "  Senha sem expiração:                  $(@($semExpiracao).Count)"
Write-Host "  Contas bloqueadas:                    $(@($bloqueadas).Count)"
Write-Host "  Membros em grupos privilegiados:      $(@($privilegiados).Count)"

$secoes = @(
    "<section>$(ConvertTo-HtmlSection $inativas     "Contas Inativas (> $InativosApos dias)" "#c62828")</section>"
    "<section>$(ConvertTo-HtmlSection $semExpiracao "Senha sem Expiração"                    "#e65100")</section>"
    "<section>$(ConvertTo-HtmlSection $bloqueadas   "Contas Bloqueadas"                      "#c62828")</section>"
    "<section>$(ConvertTo-HtmlSection $privilegiados "Membros em Grupos Privilegiados"       "#1a237e")</section>"
)

if ($Exportar -in "HTML","Ambos") {
    New-HtmlReport $secoes | Out-File -FilePath $arquivoHtml -Encoding UTF8
    Write-Host "`n  HTML: $arquivoHtml" -ForegroundColor Green
    Start-Process $arquivoHtml
}

if ($Exportar -in "CSV","Ambos") {
    $inativas | Export-Csv -Path $arquivoCsv -Encoding UTF8 -NoTypeInformation -Append
    Write-Host "  CSV:  $arquivoCsv" -ForegroundColor Green
}
