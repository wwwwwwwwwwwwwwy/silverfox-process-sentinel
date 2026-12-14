param(
    [string]$Url = 'http://127.0.0.1:8787/',
    [string]$Icon = ''
)

# 原生窗口：WinForms + WebView2（Edge 内核），没有浏览器地址栏/标签栏，
# 也没有 Edge --app 模式那条黑边。窗口控制交给 Windows 原生标题栏。
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$candidates = @(
    (Join-Path $here 'webview2'),
    (Join-Path $env:LOCALAPPDATA 'SilverFoxSentinel\webview2')
)
$DllDir = $null
foreach ($c in $candidates) {
    if (Test-Path (Join-Path $c 'Microsoft.Web.WebView2.WinForms.dll')) { $DllDir = $c; break }
}
if (-not $DllDir) { exit 2 }

$logDir = Join-Path $env:LOCALAPPDATA 'SilverFoxSentinel'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'native-host.log'
function L($m) { Add-Content -Path $log -Value ("{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) -Encoding UTF8 }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$env:PATH = $DllDir + ';' + $env:PATH
try {
    [System.Reflection.Assembly]::LoadFrom((Join-Path $DllDir 'Microsoft.Web.WebView2.Core.dll')) | Out-Null
    [System.Reflection.Assembly]::LoadFrom((Join-Path $DllDir 'Microsoft.Web.WebView2.WinForms.dll')) | Out-Null
} catch { L ("load ERR: " + $_.Exception.Message); exit 3 }

$data = Join-Path $logDir 'webview2-data'
New-Item -ItemType Directory -Force -Path $data | Out-Null

[System.Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object System.Windows.Forms.Form
$form.Text = '银狐进程监视器'
$form.Width = 1520
$form.Height = 960
$form.StartPosition = 'CenterScreen'
$form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$form.BackColor = [System.Drawing.Color]::White
if ($Icon -and (Test-Path $Icon)) {
    try { $form.Icon = New-Object System.Drawing.Icon($Icon) } catch {}
}

$wv = New-Object Microsoft.Web.WebView2.WinForms.WebView2
$wv.Dock = 'Fill'
$wv.DefaultBackgroundColor = [System.Drawing.Color]::White
$form.Controls.Add($wv)

$wv.add_CoreWebView2InitializationCompleted({
    param($sender, $e)
    L ("init=" + $e.IsSuccess + " " + $e.InitializationException)
    if ($e.IsSuccess) {
        try { $sender.CoreWebView2.Navigate($Url); L ("nav " + $Url) }
        catch { L ("nav ERR " + $_.Exception.Message) }
    }
})

$wv.add_NavigationCompleted({
    param($sender, $e)
    L ("navdone ok=" + $e.IsSuccess + " status=" + $e.HttpStatusCode)
})

$form.Add_Shown({
    try {
        $props = New-Object Microsoft.Web.WebView2.WinForms.CoreWebView2CreationProperties
        $props.UserDataFolder = $data
        $wv.CreationProperties = $props
        $wv.EnsureCoreWebView2Async($null) | Out-Null
    } catch { L ("ensure ERR: " + $_.Exception.Message) }
})

[System.Windows.Forms.Application]::Run($form)
