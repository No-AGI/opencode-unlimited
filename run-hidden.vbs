' run-hidden.vbs - launches a PowerShell script with NO visible console window.
'
' Why: on Windows 11 the default console host is Windows Terminal, and it
' IGNORES the -WindowStyle Hidden switch - every scheduled run opens a visible
' terminal tab. wscript.exe is a GUI application (it has no console of its
' own), and it starts the child with window style 0 (hidden), so the task
' runs completely in the background.
'
' Usage:  wscript.exe //B //nologo run-hidden.vbs "<engine.exe>" "<script.ps1>"
'
' PATCH #9 (2026-12-09):
'   * the wrapper WAITS for the child (bWaitOnReturn = True). The scheduler
'     keeps tracking the whole chain and its ExecutionTimeLimit still
'     applies - with a detached child a hung run survived forever and held
'     the heal mutex, so the auto-repair of dead channels was dead for 27 h.
'   * every failure is silent: no error dialog may ever pop up on the
'     desktop. The task action passes //B (batch mode) and the error handler
'     below only returns an exit code.
'
' The exit code: 0 = the child ran, 2 = bad arguments, 3 = engine/script not
' found, 4 = the child could not be started.

Option Explicit
Dim shell, fso, engine, script, cmd, rc, outFile

On Error Resume Next

If WScript.Arguments.Count < 2 Then
    WScript.Quit 2
End If

engine = WScript.Arguments(0)
script = WScript.Arguments(1)

Set fso = CreateObject("Scripting.FileSystemObject")
If Not fso.FileExists(engine) Then
    WScript.Quit 3
End If
If Not fso.FileExists(script) Then
    WScript.Quit 3
End If

Set shell = CreateObject("WScript.Shell")
cmd = """" & engine & """ -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & script & """"

' 0 = hidden window, True = wait for the child (the scheduler keeps control)
rc = shell.Run(cmd, 0, True)

If rc = 0 Then
    WScript.Quit 0
End If

' The child ran but returned a non-zero exit code - report it through the
' exit code, never through a dialog.
WScript.Quit (rc And &HFF)
