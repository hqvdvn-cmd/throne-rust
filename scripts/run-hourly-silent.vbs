Option Explicit
Dim shell, fso, scriptDir, repoRoot, nodeExe, cliPath, cmd, i, arg, rc, outDir, logPath, ts, f, errDesc

Function QuoteArg(val)
  Dim idx, ch, bsCount, out
  bsCount = 0
  out = """"
  For idx = 1 To Len(val)
    ch = Mid(val, idx, 1)
    If ch = "\" Then
      bsCount = bsCount + 1
    ElseIf ch = """" Then
      out = out & String(bsCount * 2, "\") & "\"""
      bsCount = 0
    Else
      If bsCount > 0 Then
        out = out & String(bsCount, "\")
        bsCount = 0
      End If
      out = out & ch
    End If
  Next
  If bsCount > 0 Then
    out = out & String(bsCount * 2, "\")
  End If
  QuoteArg = out & """"
End Function

Function Pad2(n)
  If n < 10 Then
    Pad2 = "0" & CStr(n)
  Else
    Pad2 = CStr(n)
  End If
End Function

Function IsoNow()
  Dim d
  d = Now
  IsoNow = Year(d) & "-" & Pad2(Month(d)) & "-" & Pad2(Day(d)) & "T" & Pad2(Hour(d)) & ":" & Pad2(Minute(d)) & ":" & Pad2(Second(d))
End Function

Sub LogLaunchError(dirPath, msg)
  On Error Resume Next
  If Not fso.FolderExists(dirPath) Then
    fso.CreateFolder(dirPath)
  End If
  logPath = fso.BuildPath(dirPath, "hourly-check.log")
  Set f = fso.OpenTextFile(logPath, 8, True)
  If Err.Number = 0 Then
    f.WriteLine "---"
    f.WriteLine "[" & IsoNow() & "] ERROR: " & msg
    f.Close
  End If
  On Error GoTo 0
End Sub

Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoRoot = fso.GetParentFolderName(scriptDir)
cliPath = fso.BuildPath(repoRoot, "src\cli.mjs")
outDir = fso.BuildPath(repoRoot, "generated")

If WScript.Arguments.Count >= 1 Then
  nodeExe = WScript.Arguments(0)
Else
  nodeExe = "node.exe"
End If

shell.CurrentDirectory = repoRoot
cmd = QuoteArg(nodeExe) & " --disable-warning=ExperimentalWarning " & QuoteArg(cliPath) & " hourly"

For i = 1 To WScript.Arguments.Count - 1
  arg = WScript.Arguments(i)
  If (arg = "--out" Or arg = "-o") And i + 1 <= WScript.Arguments.Count - 1 Then
    outDir = WScript.Arguments(i + 1)
  End If
  cmd = cmd & " " & QuoteArg(arg)
Next

' WindowStyle = 0 (hidden, no console popup), bWaitOnReturn = True
On Error Resume Next
rc = shell.Run(cmd, 0, True)
If Err.Number <> 0 Then
  errDesc = Err.Description & " (0x" & Hex(Err.Number) & ")"
  On Error GoTo 0
  LogLaunchError outDir, "VBS failed to launch " & nodeExe & ": " & errDesc
  WScript.Quit 127
End If
On Error GoTo 0
WScript.Quit rc
