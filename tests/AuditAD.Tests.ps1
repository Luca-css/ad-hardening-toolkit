BeforeAll {
    # Stubs para cmdlets do módulo ActiveDirectory (ausente no runner de CI).
    function Get-ADUser {
        [CmdletBinding()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stub substituído por Mock')]
        param($Filter, $Properties)
    }
    function Get-ADGroupMember {
        [CmdletBinding()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stub substituído por Mock')]
        param([string] $Identity, [switch] $Recursive)
    }
    function Search-ADAccount {
        [CmdletBinding()]
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stub substituído por Mock')]
        param([switch] $LockedOut)
    }

    . "$PSScriptRoot/../audit_ad.ps1"
}

Describe 'audit_ad.ps1' {

    Context 'Carregamento' {
        It 'expõe as funções sem executar a auditoria ao ser dot-sourced' {
            Get-Command Invoke-Main -CommandType Function | Should -Not -BeNullOrEmpty
            Get-Command ConvertTo-HtmlSection -CommandType Function | Should -Not -BeNullOrEmpty
        }
    }

    Context 'Get-DataLimiteInatividade' {
        It 'subtrai os dias da data de referência' {
            $ref = [datetime]'2026-03-31'
            Get-DataLimiteInatividade -Dias 90 -Referencia $ref | Should -Be ([datetime]'2025-12-31')
        }
    }

    Context 'Confirm-ADModule' {
        It 'lança erro quando o módulo ActiveDirectory não está disponível' {
            Mock Get-Module { $null }
            { Confirm-ADModule } | Should -Throw '*RSAT*'
        }
    }

    Context 'Get-ContaInativa' {
        BeforeAll {
            Mock Get-ADUser {
                [pscustomobject]@{ Name = 'B'; SamAccountName = 'b.user'; LastLogonDate = [datetime]'2025-06-01'; PasswordLastSet = $null; Description = ''; Extra = 'x' }
                [pscustomobject]@{ Name = 'A'; SamAccountName = 'a.user'; LastLogonDate = [datetime]'2025-01-01'; PasswordLastSet = $null; Description = ''; Extra = 'x' }
            }
        }

        It 'ordena por LastLogonDate (mais antiga primeiro)' {
            $r = @(Get-ContaInativa -Dias 90)
            $r.Count | Should -Be 2
            $r[0].SamAccountName | Should -Be 'a.user'
        }

        It 'retorna apenas as colunas do relatório' {
            $r = @(Get-ContaInativa -Dias 90)
            $r[0].PSObject.Properties.Name | Should -Be @('Name', 'SamAccountName', 'LastLogonDate', 'PasswordLastSet', 'Description')
        }
    }

    Context 'Get-ContaSenhaNaoExpira' {
        It 'consulta contas habilitadas com PasswordNeverExpires' {
            Mock Get-ADUser { [pscustomobject]@{ Name = 'svc'; SamAccountName = 'svc.app'; PasswordLastSet = $null } } `
                -ParameterFilter { $Filter.ToString() -match 'PasswordNeverExpires' }
            $r = @(Get-ContaSenhaNaoExpira)
            $r.Count | Should -Be 1
            $r[0].SamAccountName | Should -Be 'svc.app'
            Should -Invoke Get-ADUser -Times 1 -Exactly
        }
    }

    Context 'Get-ContaBloqueada' {
        It 'retorna as contas bloqueadas de Search-ADAccount' {
            Mock Search-ADAccount { [pscustomobject]@{ Name = 'X'; SamAccountName = 'x'; LockedOut = $true; LastLogonDate = $null } }
            $r = @(Get-ContaBloqueada)
            $r[0].LockedOut | Should -BeTrue
            Should -Invoke Search-ADAccount -ParameterFilter { $LockedOut } -Times 1 -Exactly
        }
    }

    Context 'ConvertTo-MembroPrivilegiado' {
        It 'mapeia membros para linhas do relatório e ignora nulos' {
            $membros = @(
                [pscustomobject]@{ Name = 'Admin'; SamAccountName = 'admin'; objectClass = 'user' }
                $null
            )
            $r = @(ConvertTo-MembroPrivilegiado -Grupo 'Domain Admins' -Membros $membros)
            $r.Count | Should -Be 1
            $r[0].Grupo | Should -Be 'Domain Admins'
            $r[0].Conta | Should -Be 'admin'
            $r[0].Tipo  | Should -Be 'user'
        }
    }

    Context 'Get-MembroPrivilegiado' {
        It 'ignora grupos que geram erro e continua nos demais' {
            Mock Get-ADGroupMember { throw 'grupo inexistente' }
            Mock Get-ADGroupMember { [pscustomobject]@{ Name = 'Admin'; SamAccountName = 'admin'; objectClass = 'user' } } `
                -ParameterFilter { $Identity -eq 'Domain Admins' }

            $r = @(Get-MembroPrivilegiado -Grupos 'Domain Admins', 'Schema Admins')
            $r.Count | Should -Be 1
            $r[0].Grupo | Should -Be 'Domain Admins'
            Should -Invoke Get-ADGroupMember -Times 2 -Exactly
        }

        It 'consulta os seis grupos privilegiados por padrão' {
            Mock Get-ADGroupMember { }
            Get-MembroPrivilegiado | Out-Null
            Should -Invoke Get-ADGroupMember -Times 6 -Exactly
        }
    }

    Context 'ConvertTo-HtmlSection' {
        It 'mostra "Nenhum registro." quando não há dados' {
            ConvertTo-HtmlSection -Dados $null -Titulo 'Vazio' | Should -Match 'Nenhum registro\.'
        }

        It 'gera uma linha por item e informa a contagem' {
            $dados = @(
                [pscustomobject]@{ Nome = 'a'; Valor = 1 }
                [pscustomobject]@{ Nome = 'b'; Valor = 2 }
            )
            $html = ConvertTo-HtmlSection -Dados $dados -Titulo 'Teste'
            ([regex]::Matches($html, '<tr>')).Count | Should -Be 3   # cabeçalho + 2 linhas
            $html | Should -Match '\(2 registros\)'
            $html | Should -Match '<th>Nome</th><th>Valor</th>'
        }

        It 'codifica HTML nos valores' {
            $dados = @([pscustomobject]@{ Descricao = '<script>alert(1)</script>' })
            $html = ConvertTo-HtmlSection -Dados $dados -Titulo 'XSS'
            $html | Should -Not -Match '<script>'
            $html | Should -Match '&lt;script&gt;'
        }
    }

    Context 'ConvertTo-HtmlReport e Get-SecaoRelatorio' {
        It 'monta quatro seções, com o limite de dias no título' {
            $s = @(Get-SecaoRelatorio -InativosApos 45)
            $s.Count | Should -Be 4
            $s[0] | Should -Match 'Contas Inativas \(&gt; 45 dias\)'
        }

        It 'inclui domínio e seções no documento final' {
            $html = ConvertTo-HtmlReport -Secoes @('<section>S1</section>') -Dominio 'corp.example' -Gerado '01/01/2026 10:00:00'
            $html | Should -Match '<!DOCTYPE html>'
            $html | Should -Match 'corp\.example'
            $html | Should -Match '<section>S1</section>'
            $html | Should -Match '01/01/2026 10:00:00'
        }
    }
}
