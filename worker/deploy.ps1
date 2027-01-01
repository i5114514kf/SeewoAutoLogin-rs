#requires -Version 5.1
<#
.SYNOPSIS
    一键部署 SeewoAutoLogin 云端账号池 Worker。

.DESCRIPTION
    读取环境变量 CLOUDFLARE_API_TOKEN、CLOUDFLARE_ACCOUNT_ID（必需），
    可选读取 ADMIN_TOKEN。
    1) 检测 wrangler 是否可用；
    2) 若 wrangler.toml 中 KV namespace id 仍为占位符，则自动创建 POOL namespace 并回填；
    3) 执行 wrangler deploy，输出部署地址；
    4) 若设置了 ADMIN_TOKEN，则通过 stdin 非交互写入 Worker secret。
#>

$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Fail {
    param([string]$Message, [int]$Code = 1)
    Write-Host "[失败] $Message" -ForegroundColor Red
    exit $Code
}

function Remove-Ansi {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return ($Text -replace '\x1B\[[0-9;]*[A-Za-z]', '')
}

function Invoke-Wrangler {
    <#
    .SYNOPSIS
        调用 wrangler，同时捕获 stdout/stderr 与退出码。
        $ErrorActionPreference 在函数内临时降为 Continue，
        避免 Windows PowerShell 5.1 把 stderr 当作终止错误。
    #>
    param(
        [Parameter(Mandatory = $true)][string[]]$WranglerArgs,
        [string]$StdinText
    )

    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $global:LASTEXITCODE = 0
        if ($PSBoundParameters.ContainsKey('StdinText')) {
            $raw = $StdinText | & $script:WranglerExe @WranglerArgs 2>&1
        }
        else {
            $raw = & $script:WranglerExe @WranglerArgs 2>&1
        }
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
    }
    catch {
        $raw = @($_.Exception.Message)
        $code = 1
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }

    $text = (($raw | ForEach-Object { "$_" }) -join [Environment]::NewLine)
    return [pscustomobject]@{ Output = $text; ExitCode = [int]$code }
}

# ------------------------------------------------------------------
# 1. 检查环境变量（缺任一则直接退出，不交互提问）
# ------------------------------------------------------------------
$apiToken = $env:CLOUDFLARE_API_TOKEN
$accountId = $env:CLOUDFLARE_ACCOUNT_ID
$adminToken = $env:ADMIN_TOKEN

$missing = @()
if ([string]::IsNullOrWhiteSpace($apiToken)) { $missing += 'CLOUDFLARE_API_TOKEN' }
if ([string]::IsNullOrWhiteSpace($accountId)) { $missing += 'CLOUDFLARE_ACCOUNT_ID' }

if ($missing.Count -gt 0) {
    Write-Host "[错误] 缺少环境变量：$($missing -join '、')" -ForegroundColor Red
    Write-Host '请先在当前 PowerShell 会话中设置后再运行本脚本：' -ForegroundColor Yellow
    Write-Host "  `$env:CLOUDFLARE_API_TOKEN  = '<Cloudflare API Token>'"
    Write-Host "  `$env:CLOUDFLARE_ACCOUNT_ID = '<Cloudflare Account ID>'"
    Write-Host "  `$env:ADMIN_TOKEN           = '<可选：管理口令>'"
    Write-Host '  .\deploy.ps1'
    exit 1
}

# ------------------------------------------------------------------
# 2. 检测 wrangler
# ------------------------------------------------------------------
$wranglerCmd = Get-Command -Name wrangler -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $wranglerCmd) {
    Write-Host '[错误] 未找到 wrangler，请先执行：npm i -g wrangler' -ForegroundColor Red
    exit 1
}

$script:WranglerExe = $wranglerCmd.Source
# npm 全局安装同时生成 wrangler.cmd 与 wrangler.ps1；
# 优先使用 .cmd shim，避免 PowerShell 执行策略限制运行 wrangler.ps1。
$cmdShim = Get-Command -Name 'wrangler.cmd' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -ne $cmdShim) { $script:WranglerExe = $cmdShim.Source }
if ([string]::IsNullOrEmpty($script:WranglerExe)) { $script:WranglerExe = 'wrangler' }
Write-Host "使用 wrangler：$script:WranglerExe"

$workerDir = $PSScriptRoot
if ([string]::IsNullOrEmpty($workerDir)) { $workerDir = (Get-Location).Path }
$tomlPath = Join-Path $workerDir 'wrangler.toml'
if (-not (Test-Path -LiteralPath $tomlPath -PathType Leaf)) {
    Fail "未找到 wrangler.toml：$tomlPath"
}

$placeholder = 'REPLACE_WITH_KV_NAMESPACE_ID'
$deployUrl = $null

Push-Location -LiteralPath $workerDir
try {
    # ------------------------------------------------------------------
    # 3. KV namespace：占位符仍在时自动创建并回填 wrangler.toml
    # ------------------------------------------------------------------
    $tomlText = Get-Content -LiteralPath $tomlPath -Raw -Encoding UTF8

    if ($tomlText.Contains($placeholder)) {
        Write-Step 'wrangler.toml 中的 KV namespace id 仍是占位符，正在创建 POOL namespace ...'
        $result = Invoke-Wrangler -WranglerArgs @('kv', 'namespace', 'create', 'POOL')
        $clean = Remove-Ansi -Text $result.Output

        if ($result.ExitCode -ne 0) {
            Write-Host $clean
            Fail "创建 KV namespace 失败（wrangler 退出码：$($result.ExitCode)）" $result.ExitCode
        }

        $id = $null
        $match = [regex]::Match($clean, 'id\s*=\s*"([0-9a-fA-F]{32})"')
        if ($match.Success) {
            $id = $match.Groups[1].Value
        }
        else {
            # 退路：取第一个 32 位 hex，但跳过输出中可能出现的 Account ID
            foreach ($candidate in [regex]::Matches($clean, '\b[0-9a-fA-F]{32}\b')) {
                if ($candidate.Value.ToLowerInvariant() -ne $accountId.ToLowerInvariant()) {
                    $id = $candidate.Value
                    break
                }
            }
        }

        if (-not $id) {
            Write-Host $clean
            Fail '未能从 wrangler 输出中解析出 KV namespace id。请手动创建 namespace 并写入 wrangler.toml 后重试。'
        }

        $id = $id.ToLowerInvariant()
        $newText = $tomlText.Replace($placeholder, $id)
        # UTF-8 无 BOM 写回
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($tomlPath, $newText, $utf8NoBom)
        Write-Host "已更新 wrangler.toml：POOL 的 id = $id" -ForegroundColor Green
    }
    else {
        Write-Host 'wrangler.toml 已配置 KV namespace id，跳过创建。'
    }

    # ------------------------------------------------------------------
    # 4. 部署
    # ------------------------------------------------------------------
    Write-Step '正在部署 Worker（wrangler deploy）...'
    $result = Invoke-Wrangler -WranglerArgs @('deploy')
    $clean = Remove-Ansi -Text $result.Output
    Write-Host $clean

    if ($result.ExitCode -ne 0) {
        Fail "部署失败（wrangler 退出码：$($result.ExitCode)）" $result.ExitCode
    }

    # 实际地址形如 https://<worker 名>.<账号子域>.workers.dev，允许多级子域
    $urlMatches = [regex]::Matches($clean, 'https://[a-z0-9-]+(?:\.[a-z0-9-]+)*\.workers\.dev')
    if ($urlMatches.Count -gt 0) {
        $deployUrl = $urlMatches[0].Value
    }

    Write-Host ''
    Write-Host '================ 部署结果 ================' -ForegroundColor Green
    if ($deployUrl) {
        Write-Host "Worker 地址 : $deployUrl" -ForegroundColor Green
        Write-Host "账号池 API  : $deployUrl/api/pool" -ForegroundColor Green
    }
    else {
        Write-Host '已部署成功，但未从输出中解析到 workers.dev 地址。' -ForegroundColor Yellow
        Write-Host '请查看上方 wrangler 输出中的 URL 并手动复制。' -ForegroundColor Yellow
    }
    Write-Host '==========================================' -ForegroundColor Green

    # ------------------------------------------------------------------
    # 5. 可选的 ADMIN_TOKEN：从 stdin 非交互写入 secret
    # ------------------------------------------------------------------
    if (-not [string]::IsNullOrWhiteSpace($adminToken)) {
        Write-Step '正在写入 ADMIN_TOKEN secret（stdin 非交互）...'
        $result = Invoke-Wrangler -WranglerArgs @('secret', 'put', 'ADMIN_TOKEN') -StdinText $adminToken
        $clean = Remove-Ansi -Text $result.Output

        if ($result.ExitCode -ne 0) {
            Write-Host $clean
            Fail "写入 ADMIN_TOKEN 失败（wrangler 退出码：$($result.ExitCode)）" $result.ExitCode
        }
        Write-Host 'ADMIN_TOKEN 已写入 Worker secret。' -ForegroundColor Green
    }
    else {
        Write-Host '未设置 ADMIN_TOKEN，跳过 secret 写入（此时 POST/PUT /api/pool 不校验 X-Admin-Token）。'
    }

    Write-Host ''
    Write-Host '一键部署完成。' -ForegroundColor Green
}
finally {
    Pop-Location
}
