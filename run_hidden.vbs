' ============================================================
' CampusNetAutoLogin - guardian launcher (watchdog supervisor)
'
' Features:
'   1) Resolve all paths from this VBS's own folder (portable).
'   2) Judge liveness by heartbeat file freshness + live PID
'      running campus_login.py (no false positive on other pythonw).
'   3) Terminate a stale/hung watchdog holding the lock before relaunch.
'   4) Prefer project-local .venv, then fall back to PATH.
'   5) Write pure-ASCII ISO timestamps to avoid locale encoding mojibake.
' ============================================================
Option Explicit

' Watchdog sleeps at most 120s and a worst-case network probe round takes < 80s;
' 300s safely avoids false positives while still catching a hung process.
Const HEARTBEAT_MAX_AGE = 300

Dim ws, fso, base, pythonw, script, workdir, logfile, heartbeat
Dim cmd, candidate, lastLaunch, canLaunch

Set ws = CreateObject("Wscript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

base = fso.GetParentFolderName(WScript.ScriptFullName)
script = base & "\campus_login.py"
workdir = base
logfile = base & "\watchdog_restart.log"
heartbeat = base & "\watchdog_heartbeat.txt"

' Prefer the project-local venv, but only if its dependencies are importable.
' A half-created .venv must not cause a 5-second relaunch loop.
pythonw = ""
If fso.FileExists(base & "\.venv\Scripts\pythonw.exe") Then
    candidate = base & "\.venv\Scripts\pythonw.exe"
    If CanImportDeps(candidate) Then
        pythonw = candidate
    Else
        AppendLog "project .venv is unusable (missing requests/bs4/psutil); falling back to PATH"
    End If
End If
If pythonw = "" Then
    pythonw = FindOnPath("pythonw.exe")
End If

If pythonw = "" Then
    AppendLog "no usable pythonw.exe found: create .venv or add Python to PATH; guardian aborts"
    WScript.Quit 1
End If
AppendLog "using interpreter: " & pythonw

If Not fso.FileExists(script) Then
    AppendLog "campus_login.py not found in " & base & ", guardian aborts"
    WScript.Quit 1
End If

ws.CurrentDirectory = workdir
cmd = """" & pythonw & """ """ & script & """ --watch"

' ---- FormatIsoNow: pure ASCII YYYY-MM-DD HH:MM:SS (avoids locale mojibake) ----
Function FormatIsoNow()
    Dim dt
    dt = Now()
    FormatIsoNow = Year(dt) & "-" & Right("0" & Month(dt), 2) & "-" & Right("0" & Day(dt), 2) & _
                   " " & Right("0" & Hour(dt), 2) & ":" & Right("0" & Minute(dt), 2) & ":" & Right("0" & Second(dt), 2)
End Function

' ---- CanImportDeps: run pythonw -c "import ..." and check the exit code. ----
Function CanImportDeps(exePath)
    Dim q, rc
    CanImportDeps = False
    q = Chr(34)
    On Error Resume Next
    rc = ws.Run(q & exePath & q & " -c " & q & "import requests, bs4, psutil" & q, 0, True)
    If Err.Number = 0 And rc = 0 Then CanImportDeps = True
    On Error GoTo 0
End Function

' ---- FindOnPath: resolve an executable via "where", return "" if absent. ----
Function FindOnPath(exeName)
    FindOnPath = ""
    On Error Resume Next
    Dim exec, out, firstLine
    Set exec = ws.Exec(ws.ExpandEnvironmentStrings("%ComSpec%") & " /c where " & exeName)
    If Err.Number = 0 Then
        out = exec.StdOut.ReadAll
        firstLine = Trim(Split(out, vbCrLf)(0))
        If Len(firstLine) > 0 And fso.FileExists(firstLine) Then FindOnPath = firstLine
    End If
    On Error GoTo 0
End Function

' ---- IsWatchdogAlive: heartbeat updated within HEARTBEAT_MAX_AGE => alive. ----
' If heartbeat is stale but the recorded campus_login.py process is still alive,
' terminate it so the new instance will not contend on campus_login.lock.
Function IsWatchdogAlive()
    IsWatchdogAlive = False
    If Not fso.FileExists(heartbeat) Then
        Exit Function
    End If
    On Error Resume Next
    Dim f, age, pid, parts, wmi, col, proc, line, cmdline
    Set f = fso.GetFile(heartbeat)
    age = DateDiff("s", f.DateLastModified, Now())
    If Err.Number <> 0 Then
        On Error GoTo 0
        Exit Function
    End If

    Set f = fso.OpenTextFile(heartbeat, 1)
    line = f.ReadLine
    f.Close
    parts = Split(Trim(line), " ")
    pid = ""
    If UBound(parts) >= 0 Then pid = parts(0)

    If IsNumeric(pid) Then
        Set wmi = GetObject("winmgmts:\\.\root\cimv2")
        Set col = wmi.ExecQuery("SELECT ProcessId, CommandLine FROM Win32_Process WHERE ProcessId=" & pid & " AND (Name='pythonw.exe' OR Name='python.exe')")
        For Each proc In col
            cmdline = LCase(proc.CommandLine & "")
            ' Only a real watchdog, not a manual --once / debug run.
            If InStr(cmdline, "campus_login.py") > 0 And InStr(cmdline, "--watch") > 0 Then
                If age > -60 And age < HEARTBEAT_MAX_AGE Then
                    IsWatchdogAlive = True
                ElseIf Abs(age) >= HEARTBEAT_MAX_AGE Then
                    proc.Terminate()
                    AppendLog "terminated stale watchdog (pid=" & pid & ", heartbeatAge=" & age & "s)"
                    WScript.Sleep 1000
                End If
            End If
        Next
    End If
    On Error GoTo 0
End Function

lastLaunch = 0
Do
    If Not IsWatchdogAlive() Then
        ' Launch WITHOUT blocking. A blocking ws.Run(..., True) would leave the
        ' guardian stuck forever if the watchdog hangs, making heartbeat-based
        ' stale-process recovery impossible. Poll every 5s instead.
        canLaunch = True
        If lastLaunch <> 0 Then
            If Abs(DateDiff("s", lastLaunch, Now())) < 20 Then canLaunch = False
        End If
        If canLaunch Then
            On Error Resume Next
            ws.Run cmd, 0, False
            If Err.Number <> 0 Then
                AppendLog "failed to start watchdog: " & Err.Description
                Err.Clear
            Else
                AppendLog "started watchdog (non-blocking)"
                lastLaunch = Now()
            End If
            On Error GoTo 0
        End If
    End If
    WScript.Sleep 5000
Loop

' ---- AppendLog: write a line, capping the file to the last 2000 lines ----
Sub AppendLog(msg)
    On Error Resume Next
    Dim f, txt, lines, i, keepFrom, outTxt
    If fso.FileExists(logfile) Then
        Set f = fso.OpenTextFile(logfile, 1)
        txt = f.ReadAll
        f.Close
        lines = Split(txt, vbCrLf)
        ' keep only the last 1999 lines + new one = max 2000
        If UBound(lines) > 1998 Then
            keepFrom = UBound(lines) - 1998
            outTxt = ""
            For i = keepFrom To UBound(lines)
                If Len(lines(i)) > 0 Then outTxt = outTxt & lines(i) & vbCrLf
            Next
            Set f = fso.OpenTextFile(logfile, 2)
            f.Write outTxt
            f.Close
        End If
    End If
    Set f = fso.OpenTextFile(logfile, 8, True)
    f.WriteLine(FormatIsoNow() & "  " & msg)
    f.Close
    On Error GoTo 0
End Sub
