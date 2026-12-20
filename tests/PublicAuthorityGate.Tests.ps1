BeforeAll {
    $repoRoot = (Resolve-Path "$PSScriptRoot/..").Path
    if (-not (Test-Path "$repoRoot/.git")) {
        $repoRoot = (Get-Location).Path
    }

    function Get-CleanRepoFiles {
        param(
            [string]$RootPath,
            [string[]]$SkipDirs = @('.git', '.githooks', 'node_modules', '.wrangler', '.next', '.open-next', 'dist', 'tmp-export', 'output', '.venv', 'coverage')
        )
        $results = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
        $stack = [System.Collections.Generic.Stack[System.IO.DirectoryInfo]]::new()
        $stack.Push([System.IO.DirectoryInfo]::new($RootPath))
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            foreach ($f in $dir.EnumerateFiles()) {
                $results.Add($f)
            }
            foreach ($sub in $dir.EnumerateDirectories()) {
                if ($sub.Name -notin $SkipDirs) {
                    $stack.Push($sub)
                }
            }
        }
        return $results
    }
}

Describe "Public Authority Repository - 16-Test Governance & Security Gate" {

    Context "Zero-Leak Static Analysis" {
        It "1. Must not contain references to private internal domain, repo names, or private skill metadata" {
            $domFull = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('bXZwZm91bmRyeS5hbGVyYXNvdWwubmV0'))
            $foundryToken = $domFull.Split('.')[0]
            $shwToken = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('c2h3ZWJzaXRlcw=='))
            $privDate = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('MzAgTm92ZW1iZXIgMjAyNg=='))
            $privSkillPack = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('c292ZXJlaWduLWVzdGF0ZS1za2lsbHM='))
            $isPrivateSovereign = Test-Path "$repoRoot/.agents/skills.json"
            $privPattern = if ($isPrivateSovereign) {
                "(?i)\b(?:$([regex]::Escape($foundryToken))|$([regex]::Escape($shwToken)))\b|$([regex]::Escape($privSkillPack))"
            } else {
                "(?i)\b(?:$([regex]::Escape($foundryToken))|$([regex]::Escape($shwToken)))\b|$([regex]::Escape($privDate))|$([regex]::Escape($privSkillPack))"
            }
            $matches = Get-CleanRepoFiles -RootPath $repoRoot -SkipDirs @('.git', '.githooks', '.agents', 'node_modules', '.wrangler', '.next', '.open-next', 'dist', 'tmp-export', 'output', '.venv', 'coverage') |
                Where-Object { $_.Name -notmatch '\.(png|jpg|jpeg|ico|svg|webp|pdf|woff2?)$|PublicAuthorityGate\.Tests\.ps1' } |
                Select-String -Pattern $privPattern
            $matches | Should -BeNullOrEmpty
        }

        It "2. Must not contain references to internal VPS dedicated IP" {
            $ipOctets = ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('MTkyLjE0Mi40MS40Mw=='))).Split('.')
            $ipRegex = ($ipOctets | ForEach-Object { [regex]::Escape($_) }) -join '\\?\.'
            $matches = Get-CleanRepoFiles -RootPath $repoRoot |
                Where-Object { $_.Name -notmatch '\.(png|jpg|jpeg|ico|svg|webp|pdf|woff2?)$|PublicAuthorityGate\.Tests\.ps1' } |
                Select-String -Pattern $ipRegex
            $matches | Should -BeNullOrEmpty
        }

        It "3. Must not expose Entra ID JWT tokens or bearer tokens" {
            $matches = Get-CleanRepoFiles -RootPath $repoRoot |
                Where-Object { $_.Name -notmatch '\.(png|jpg|jpeg|ico|svg|webp|pdf|woff2?)$|PublicAuthorityGate\.Tests\.ps1' } |
                Select-String -Pattern 'ey[A-Za-z0-9_-]{30,}\.ey[A-Za-z0-9_-]{30,}'
            $matches | Should -BeNullOrEmpty
        }

        It "4. Must not contain raw private keys or certificates" {
            $matches = Get-CleanRepoFiles -RootPath $repoRoot |
                Where-Object { $_.Name -notmatch '\.(png|jpg|jpeg|ico|svg|webp|pdf|woff2?)$|PublicAuthorityGate\.Tests\.ps1' } |
                Select-String -Pattern '-{5}BEGIN (?:[A-Z0-9-]+\s+)*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK|(?:RSA|EC|DSA|OPENSSH) KEY)-{5}|\bAGE-SECRET-KEY-(?:PQ-)?1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{50,}\b'
            $matches | Should -BeNullOrEmpty
        }
    }

    Context "Centralized Governance & De-Autonomisation" {
        It "5. Must not contain standalone .github/dependabot.yml or dependabot.yaml" {
            Test-Path "$repoRoot/.github/dependabot.yml" | Should -Be $false
            Test-Path "$repoRoot/.github/dependabot.yaml" | Should -Be $false
        }

        It "6. Must not contain renovate.json or .renovaterc" {
            Test-Path "$repoRoot/renovate.json" | Should -Be $false
            Test-Path "$repoRoot/.github/renovate.json" | Should -Be $false
            Test-Path "$repoRoot/.renovaterc" | Should -Be $false
        }

        It "7. Must not contain unauthorized autonomous scheduled cron workflows" {
            $workflowFiles = Get-ChildItem -Path "$repoRoot/.github/workflows" -Filter "*.yml" -ErrorAction SilentlyContinue
            foreach ($wf in $workflowFiles) {
                $content = Get-Content $wf.FullName -Raw
                if ($wf.Name -ne "weekly-fleet-conductor.yml") {
                    $hasCron = $content -match "schedule\s*:"
                    $hasCron | Should -Be $false -Because "Target repository workflows must not run unsanctioned independent crons; central control-plane owns schedules."
                }
            }
        }
    }

    Context "Baseline Compliance" {
        It "8. Must have canonical .editorconfig in root" {
            Test-Path "$repoRoot/.editorconfig" | Should -Be $true
        }

        It "9. Must have Zero-Leak pre-commit hook installed" {
            $hookExists = (Test-Path "$repoRoot/.githooks/gitleaks-pre-commit.ps1") -or (Test-Path "$repoRoot/.git/hooks/pre-commit")
            $hookExists | Should -Be $true
        }

        It "10. Workflows must not reference legacy action versions (checkout@v1-v3)" {
            $workflowFiles = Get-ChildItem -Path "$repoRoot/.github/workflows" -Filter "*.yml" -ErrorAction SilentlyContinue
            foreach ($wf in $workflowFiles) {
                $content = Get-Content $wf.FullName -Raw
                $content | Should -Not -Match "actions/checkout@(v1|v2|v3)\b"
                $content | Should -Not -Match "actions/setup-node@(v1|v2|v3)\b"
            }
        }

        It "11. Workflows must specify explicit permissions block" {
            $workflowFiles = Get-ChildItem -Path "$repoRoot/.github/workflows" -Filter "*.yml" -ErrorAction SilentlyContinue
            foreach ($wf in $workflowFiles) {
                $content = Get-Content $wf.FullName -Raw
                $content | Should -Match "permissions\s*:"
            }
        }
    }

    Context "Repository Hygiene & Identity" {
        It "12. Must have a populated README.md and valid executable Markdown code blocks & links" {
            Test-Path "$repoRoot/README.md" | Should -Be $true
            (Get-Item "$repoRoot/README.md").Length | Should -BeGreaterThan 50

            $allCleanFiles = Get-CleanRepoFiles -RootPath $repoRoot
            $zeroByteFiles = @($allCleanFiles | Where-Object {
                $_.Length -eq 0 -and $_.Name -notin @('.gitkeep', '__init__.py')
            })
            $zeroByteFiles | Should -BeNullOrEmpty -Because "Zero-byte tracked files are prohibited"

            # Index declared PowerShell parameters across non-test repo scripts/modules
            $repoFuncParams = @{}
            $repoFuncHasRemaining = @{}
            $commonParams = @('Verbose','Debug','ErrorAction','WarningAction','InformationAction','ProgressAction','ErrorVariable','WarningVariable','InformationVariable','OutVariable','OutBuffer','PipelineVariable','WhatIf','Confirm')
            $psSourceFiles = @($allCleanFiles | Where-Object {
                ($_.Extension -in @('.ps1', '.psm1')) -and $_.Name -notlike '*.Tests.ps1'
            })
            foreach ($pf in $psSourceFiles) {
                $t = $null; $e = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($pf.FullName, [ref]$t, [ref]$e)
                $scriptKey = [System.IO.Path]::GetFileNameWithoutExtension($pf.Name).ToLowerInvariant()
                if ($ast.ParamBlock) {
                    $pNames = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
                    $hasRem = [bool]($ast.ParamBlock.Parameters | Where-Object { $_.Attributes.NamedArguments.ArgumentName -contains 'ValueFromRemainingArguments' })
                    $repoFuncParams[$scriptKey] = $pNames
                    $repoFuncHasRemaining[$scriptKey] = $hasRem
                }
                $fnAsts = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
                foreach ($fn in $fnAsts) {
                    $pList = @()
                    if ($fn.Parameters) { $pList += $fn.Parameters }
                    if ($fn.Body -and $fn.Body.ParamBlock) { $pList += $fn.Body.ParamBlock.Parameters }
                    $fnKey = $fn.Name.ToLowerInvariant()
                    $repoFuncParams[$fnKey] = @($pList | ForEach-Object { $_.Name.VariablePath.UserPath })
                    $repoFuncHasRemaining[$fnKey] = [bool]($pList | Where-Object { $_.Attributes.NamedArguments.ArgumentName -contains 'ValueFromRemainingArguments' })
                }
            }

            $fenceRx = [regex]::new('```([a-zA-Z0-9_+-]*)\r?\n(.*?)```', [System.Text.RegularExpressions.RegexOptions]::Singleline)
            $linkRx = [regex]::new('!?\[[^\]]*\]\(([^)#?\s]+)(?:[#?][^)]*)?\)')
            $relRefRx = [regex]::new('(?:(?<=\s)|(?<=["''\(])|^)(\.[\\/][A-Za-z0-9_.\-/\\]+\.(?:ps1|psm1|psd1|kql|bicep|py|mjs|js|ts|sh|yml|yaml|json|svg|png))\b')

            $mdViolations = [System.Collections.Generic.List[string]]::new()
            $mdFiles = @($allCleanFiles | Where-Object { $_.Extension -eq '.md' })

            foreach ($md in $mdFiles) {
                $relMd = $md.FullName.Substring($repoRoot.Length).TrimStart('\', '/')
                $mdDir = Split-Path -Path $md.FullName -Parent
                $rawMd = Get-Content -LiteralPath $md.FullName -Raw

                # 1. Verify relative Markdown links/images outside fenced code blocks
                $strippedMd = $fenceRx.Replace($rawMd, '')
                foreach ($lm in $linkRx.Matches($strippedMd)) {
                    $target = $lm.Groups[1].Value.Trim()
                    if ($target -match '^(?:https?://|mailto:|file://|#|/|\.\./\.\./|output/|\./output/)') { continue }
                    $resolved = [System.IO.Path]::GetFullPath((Join-Path $mdDir $target))
                    if (-not (Test-Path -LiteralPath $resolved)) {
                        $mdViolations.Add("Broken relative link in ${relMd}: '$target'")
                    }
                }

                # 2. Verify fenced code blocks (PowerShell AST, parameter signatures, relative script refs, JSON)
                $blockIdx = 0
                foreach ($fm in $fenceRx.Matches($rawMd)) {
                    $blockIdx++
                    $lang = $fm.Groups[1].Value.Trim().ToLowerInvariant()
                    $code = $fm.Groups[2].Value

                    if ($lang -in @('powershell', 'pwsh', 'ps1')) {
                        $tokens = $null; $parseErrors = $null
                        $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$parseErrors)
                        if ($parseErrors -and $parseErrors.Count -gt 0) {
                            $errText = ($parseErrors | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; '
                            $mdViolations.Add("PowerShell AST error in ${relMd} [block #$blockIdx]: $errText")
                            continue
                        }

                        if ($code -match 'Invoke-Pester\b[^\r\n]*-Configuration\b[^\r\n]*-PassThru\b|Invoke-Pester\b[^\r\n]*-PassThru\b[^\r\n]*-Configuration\b') {
                            $mdViolations.Add("Pester 5/6 anti-pattern (-Configuration with -PassThru) in ${relMd} [block #$blockIdx]")
                        }

                        $cmdAsts = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
                        foreach ($c in $cmdAsts) {
                            $cmdName = $c.GetCommandName()
                            if (-not $cmdName) { continue }
                            $cmdKey = [System.IO.Path]::GetFileNameWithoutExtension(($cmdName -replace '\\', '/')).ToLowerInvariant()
                            if ($repoFuncParams.ContainsKey($cmdKey) -and -not $repoFuncHasRemaining[$cmdKey]) {
                                $validParams = @($repoFuncParams[$cmdKey]) + $commonParams
                                foreach ($el in $c.CommandElements) {
                                    if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                                        $usedParam = $el.ParameterName
                                        $matched = $validParams | Where-Object { $_.ToLowerInvariant().StartsWith($usedParam.ToLowerInvariant()) }
                                        if (-not $matched) {
                                            $mdViolations.Add("Invalid parameter '-$usedParam' for '$cmdName' in ${relMd} [block #$blockIdx] (valid: $($repoFuncParams[$cmdKey] -join ', '))")
                                        }
                                    }
                                }
                            }
                        }

                        $lines = $code -split "`r?`n"
                        for ($li = 0; $li -lt $lines.Count; $li++) {
                            $line = $lines[$li]
                            foreach ($rm in $relRefRx.Matches($line)) {
                                $refRaw = $rm.Groups[1].Value.Trim()
                                $refNorm = ($refRaw -replace '\\', '/').Substring(2)
                                if ($refNorm -match '[\$\*<\{]|^(?:output|out|temp|tmp)/|\.local\.json$|example|contoso|sample-output|results\.|report\.') { continue }
                                $priorText = if ($li -gt 0) { ($lines[0..($li - 1)] -join "`n") } else { '' }
                                if ($priorText -match '(?:New-Item|Out-File|Set-Content|Export-)' -and $priorText -match [regex]::Escape([System.IO.Path]::GetFileName($refNorm))) { continue }
                                $refFull = Join-Path $repoRoot ($refNorm -replace '/', [System.IO.Path]::DirectorySeparatorChar)
                                if (-not (Test-Path -LiteralPath $refFull)) {
                                    $mdViolations.Add("Missing referenced file '$refRaw' in ${relMd} [block #$blockIdx]")
                                }
                            }
                        }
                    }
                    elseif ($lang -eq 'json') {
                        if ($code -notmatch '(?m)^\s*//' -and $code -notmatch '\.\.\.') {
                            try {
                                $null = $code | ConvertFrom-Json -ErrorAction Stop
                            } catch {
                                $mdViolations.Add("Invalid JSON block in ${relMd} [block #$blockIdx]: $($_.Exception.Message)")
                            }
                        }
                    }
                }
            }

            $mdViolations | Should -BeNullOrEmpty -Because ($mdViolations -join "`n")
        }

        It "13. Public authority repo must have a LICENSE file" {
            $hasLicense = (Test-Path "$repoRoot/LICENSE") -or (Test-Path "$repoRoot/LICENSE.md") -or (Test-Path "$repoRoot/LICENSE.txt")
            $hasLicense | Should -Be $true
        }

        It "14. Must not commit environment files (.env, .env.local)" {
            $trackedEnv = @()
            if (Test-Path "$repoRoot/.git") {
                $gitEnv = @(& git -C $repoRoot ls-files -- '.env' '.env.*' '**/.env' '**/.env.*' 2>$null | Where-Object { $_ -and $_ -notmatch '\.(?:example|template)' })
                if ($LASTEXITCODE -eq 0) {
                    $trackedEnv = $gitEnv
                } else {
                    $trackedEnv = @(Get-CleanRepoFiles -RootPath $repoRoot | Where-Object { $_.Name -like '.env*' -and $_.Name -notlike '*.example*' -and $_.Name -notlike '*.template*' })
                }
            } else {
                $trackedEnv = @(Get-CleanRepoFiles -RootPath $repoRoot | Where-Object { $_.Name -like '.env*' -and $_.Name -notlike '*.example*' -and $_.Name -notlike '*.template*' })
            }
            $trackedEnv | Should -BeNullOrEmpty
        }

        It "15. Must not track editor backup files (*.bak, *.swp, *~)" {
            $bakFiles = @(Get-CleanRepoFiles -RootPath $repoRoot | Where-Object { $_.Name -like '*.bak' -or $_.Name -like '*.swp' -or $_.Name -like '*~' })
            $bakFiles | Should -BeNullOrEmpty
        }

        It "16. Must contain centralized sovereign-repo-conductor header in managed workflows" {
            $workflowFiles = Get-ChildItem -Path "$repoRoot/.github/workflows" -Filter "*.yml" -ErrorAction SilentlyContinue
            foreach ($wf in $workflowFiles) {
                $header = Get-Content $wf.FullName -TotalCount 5
                ($header -join "`n") | Should -Match "Managed centrally by ShahradGH/sovereign-repo-conductor"
            }
        }
    }
}

