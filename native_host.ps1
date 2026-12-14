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

[System.Windows.Forms.Application]::EnableVisualStyles()
$form = New-Object System.Windows.Forms.Form
$form.Text = '银狐进程监视器'
$form.Width = 1520
$form.Height = 960
$form.StartPosition = 'CenterScreen'
$form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$form.BackColor = [System.Drawing.Color]::White
$form.ShowIcon = $true
if ($Icon -and (Test-Path $Icon)) { try { $form.Icon = New-Object System.Drawing.Icon($Icon) } catch {} }

$wv = New-Object Microsoft.Web.WebView2.WinForms.WebView2
$wv.Dock = 'Fill'
$wv.DefaultBackgroundColor = [System.Drawing.Color]::White
$form.Controls.Add($wv)

$wv.add_CoreWebView2InitializationCompleted({
    param($sender, $e)
    if ($e.IsSuccess) { try { $sender.CoreWebView2.Navigate($Url) } catch {} }
})
$form.Add_Shown({
    try {
        $props = New-Object Microsoft.Web.WebView2.WinForms.CoreWebView2CreationProperties
        $props.UserDataFolder = (Join-Path $env:LOCALAPPDATA 'SilverFoxSentinel\webview2-data')
        $wv.CreationProperties = $props
        $wv.EnsureCoreWebView2Async($null) | Out-Null
    } catch {}
})
[System.Windows.Forms.Application]::Run($form)
