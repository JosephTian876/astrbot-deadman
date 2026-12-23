' Silent Windows launcher for popup_confirm.ps1 (astrbot-deadman, MIT).
' Starts PowerShell with hidden console window and forwards its exact exit code.
Option Explicit

Dim fso, shell, scriptDir, psScript, i, arg, cmd, exitCode

Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
psScript = fso.BuildPath(scriptDir, "popup_confirm.ps1")

If Not fso.FileExists(psScript) Then
    WScript.Quit 99
End If

' Quote an argument following Windows CommandLineToArgvW escaping rules.
Function QuoteArg(ByVal value)
    Dim result, idx, ch, backslashes
    result = """"
    backslashes = 0
    For idx = 1 To Len(value)
        ch = Mid(value, idx, 1)
        If ch = "\" Then
            backslashes = backslashes + 1
        ElseIf ch = """" Then
            result = result & String(backslashes * 2 + 1, "\") & """"
            backslashes = 0
        Else
            If backslashes > 0 Then
                result = result & String(backslashes, "\")
                backslashes = 0
            End If
            result = result & ch
        End If
    Next
    If backslashes > 0 Then
        result = result & String(backslashes * 2, "\")
    End If
    QuoteArg = result & """"
End Function

cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File " & QuoteArg(psScript)

Dim expectValue, lowerArg
expectValue = False

For i = 0 To WScript.Arguments.Count - 1
    arg = WScript.Arguments(i)
    lowerArg = LCase(arg)
    If expectValue Then
        cmd = cmd & " " & QuoteArg(arg)
        expectValue = False
    ElseIf lowerArg = "-title" Or lowerArg = "-subtitle" Or lowerArg = "-seconds" Or lowerArg = "-lang" Then
        cmd = cmd & " " & arg
        expectValue = True
    ElseIf lowerArg = "-dryrun" Then
        cmd = cmd & " " & arg
    Else
        cmd = cmd & " " & QuoteArg(arg)
    End If
Next

exitCode = shell.Run(cmd, 0, True)
WScript.Quit exitCode
