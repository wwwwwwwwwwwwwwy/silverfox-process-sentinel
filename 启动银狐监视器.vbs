' SilverFox Process Sentinel - windowless launcher (no console window)
Option Explicit
Dim fso, sh, base, launcher, cfg, pyw, p, cand, ts
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
base = fso.GetParentFolderName(WScript.ScriptFullName)
launcher = fso.BuildPath(base, "launcher.pyw")
If Not fso.FileExists(launcher) Then WScript.Quit 1
pyw = ""
cfg = fso.BuildPath(base, "python_path.txt")
If fso.FileExists(cfg) Then
  On Error Resume Next
  Set ts = fso.OpenTextFile(cfg, 1, False)
  If Err.Number = 0 Then
    p = Trim(ts.ReadLine)
    ts.Close
    p = Replace(p, """", "")
    If fso.FileExists(p) Then
      If LCase(fso.GetFileName(p)) = "pythonw.exe" Then
        pyw = p
      Else
        cand = fso.BuildPath(fso.GetParentFolderName(p), "pythonw.exe")
        If fso.FileExists(cand) Then
          pyw = cand
        Else
          pyw = p
        End If
      End If
    End If
  End If
  Err.Clear
  On Error GoTo 0
End If
If pyw = "" Then pyw = "pythonw.exe"
On Error Resume Next
sh.Run """" & pyw & """ """ & launcher & """", 0, False
If Err.Number <> 0 And pyw = "pythonw.exe" Then
  Err.Clear
  sh.Run "pyw.exe -3 """ & launcher & """", 0, False
End If
On Error GoTo 0
