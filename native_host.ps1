param(
    [string]$Url = 'http://127.0.0.1:8787/',
    [string]$Icon = ''
)
$DllDir = Join-Path $env:LOCALAPPDATA 'SilverFoxSentinel\webview2'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$env:PATH = $DllDir + ';' + $env:PATH
[System.Reflection.Assembly]::LoadFrom((Join-Path $DllDir 'Microsoft.Web.WebView2.Core.dll')) | Out-Null
[System.Reflection.Assembly]::LoadFrom((Join-Path $DllDir 'Microsoft.Web.WebView2.WinForms.dll')) | Out-Null
try {
    Add-Type -Namespace Win32 -Name Shell -MemberDefinition '[DllImport("shell32.dll", SetLastError=true)] public static extern int SetCurrentProcessExplicitAppUserModelID(string AppID);'
    [Win32.Shell]::SetCurrentProcessExplicitAppUserModelID('SilverFox.Sentinel') | Out-Null
} catch {}

$port = 8787
try { $u = [Uri]$Url; if ($u.Port -gt 0) { $port = $u.Port } } catch {}

$startingHtml = @'
<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:#f5f7fb;font-family:"Microsoft YaHei UI","Segoe UI",sans-serif;color:#1f2937}
.box{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px}
.spin{width:26px;height:26px;border:3px solid #d9e0ee;border-top-color:#2563eb;border-radius:50%;animation:r .9s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}
h1{font-size:16px;font-weight:600;margin:6px 0 0}p{font-size:13px;color:#6b7280;margin:0}
</style></head><body><div class="box"><div class="spin"></div><h1>正在启动服务…</h1><p>车干的检测工具正在启动后台服务，通常几秒钟就好</p></div></body></html>
'@

function Test-ServicePort {
    $c = $null
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $ar = $c.BeginConnect('127.0.0.1', $port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne(150)) {
            try { $c.EndConnect($ar); return $true } catch { return $false }
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($c) { try { $c.Close() } catch {} }
    }
}

[System.Windows.Forms.Application]::EnableVisualStyles()
$script:form = New-Object System.Windows.Forms.Form
$script:form.Text = '车干的检测工具'
$script:form.Width = 1520
$script:form.Height = 960
$script:form.StartPosition = 'Manual'
try {
    # 双屏时 CenterScreen 会按鼠标所在显示器居中，副屏坐标带负偏移时会跑出屏幕；显式居中到主屏工作区
    $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $px = $wa.X + [Math]::Max(0, [int](($wa.Width - $script:form.Width) / 2))
    $py = $wa.Y + [Math]::Max(0, [int](($wa.Height - $script:form.Height) / 2))
    $script:form.Location = New-Object System.Drawing.Point($px, $py)
} catch {}
$script:form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$script:form.BackColor = [System.Drawing.Color]::White
$script:form.ShowIcon = $true
if ($Icon -and (Test-Path $Icon)) { try { $script:form.Icon = New-Object System.Drawing.Icon($Icon) } catch {} }

$script:wv = New-Object Microsoft.Web.WebView2.WinForms.WebView2
$script:wv.Dock = 'Fill'
$script:wv.DefaultBackgroundColor = [System.Drawing.Color]::White
$script:form.Controls.Add($script:wv)
try { $script:wv.AllowExternalDrop = $true } catch {}

$script:showingStarting = $false
$script:localNav = $false
$script:pollTimer = New-Object System.Windows.Forms.Timer
$script:pollTimer.Interval = 400

function Show-Starting {
    if (-not $script:showingStarting) {
        $script:showingStarting = $true
        $script:localNav = $true
        try { $script:wv.CoreWebView2.NavigateToString($startingHtml) } catch { $script:localNav = $false }
    }
}

$script:wv.add_CoreWebView2InitializationCompleted({
    param($sender, $e)
    if (-not $e.IsSuccess) {
        # WebView2 初始化失败（运行库缺失/损坏、.NET 版本不够等）：关掉白窗，用浏览器兜底
        try { $script:form.Close() } catch {}
        try {
            $cands = @()
            if (${env:ProgramFiles(x86)}) { $cands += (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe') }
            if ($env:ProgramFiles) { $cands += (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe') }
            if ($env:ProgramFiles) { $cands += (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe') }
            if (${env:ProgramFiles(x86)}) { $cands += (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe') }
            $browser = $cands | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
            if ($browser) {
                Start-Process -FilePath $browser -ArgumentList @("--app=$Url", "--window-size=1520,960", "--no-first-run", "--no-default-browser-check")
            } else {
                Start-Process $Url
            }
        } catch {}
        return
    }
    if (Test-ServicePort) {
        $script:localNav = $false
        try { $sender.CoreWebView2.Navigate($Url) } catch {}
    } else {
        Show-Starting
        $script:pollTimer.Start()
    }
})

$script:wv.add_NavigationCompleted({
    param($sender, $e)
    if ($script:localNav) {
        # 本地"正在启动服务"页自己的导航完成事件，忽略（轮询定时器继续跑）
        $script:localNav = $false
        return
    }
    if ($e.IsSuccess) {
        $script:pollTimer.Stop()
        $script:showingStarting = $false
        return
    }
    # 服务还没起来，或后台被看门狗重启：回到启动页并持续重试，窗口不用手动刷新
    Show-Starting
    $script:pollTimer.Start()
})

$script:pollTimer.Add_Tick({
    if (Test-ServicePort) {
        $script:pollTimer.Stop()
        $script:showingStarting = $false
        $script:localNav = $false
        try { $script:wv.CoreWebView2.Navigate($Url) } catch {}
    }
})

$script:form.Add_Shown({
    try {
        $props = New-Object Microsoft.Web.WebView2.WinForms.CoreWebView2CreationProperties
        $props.UserDataFolder = (Join-Path $env:LOCALAPPDATA 'SilverFoxSentinel\webview2-data')
        $script:wv.CreationProperties = $props
        $script:wv.EnsureCoreWebView2Async($null) | Out-Null
    } catch {}
})
[System.Windows.Forms.Application]::Run($script:form)
