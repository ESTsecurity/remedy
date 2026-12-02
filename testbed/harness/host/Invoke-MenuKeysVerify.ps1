#Requires -Version 5.1
# 하네스 표: Windows(이 기계 · 러너) · 가상 콘솔(ConPTY) | 메뉴의 고르는 화면이 정한 창(기본 80칸 × 24줄)에서 방향키 화면으로 뜨는가 — 룰 고르기 · 동작 고르기 · 돌아온 룰 고르기
<#
.SYNOPSIS
    메뉴의 **고르는 화면이 방향키 화면인가**를 정한 크기의 가상 콘솔(ConPTY)에서 잰다 — 목표
    remedy_첫인상_README_메뉴_배너 기준 F1. 리눅스 짝은 `testbed/harness/linux/menu-keys-verify.sh` 다.

.DESCRIPTION
    메뉴는 표준 입력과 출력이 모두 터미널이고 목록이 창에 다 들어갈 때만 방향키 화면이다(`term.rs` 의
    `choose` · `fits` — 창 폭 이상인 줄이 하나라도 있으면 줄 입력으로 떨어진다). 메뉴 하네스
    (`guest\Verify-Menu.ps1`)는 화면을 파일로 받아 **늘 줄 입력 화면**만 본다 — 그래서 룰 이름이 길어져
    룰 고르기만 줄 입력으로 떨어진 것을 아무 하네스도 보지 못했다.

    여기서는 `CreatePseudoConsole` 로 정한 크기의 가상 콘솔을 만들어 꾸러미의 `remedy.exe` 를 인자 없이
    띄운다(표준 입력 · 출력이 그 콘솔이다). 키를 시간차를 두고 넣는다 — `3` Enter(셋째 줄의 룰 → 동작
    고르기) · `0` Enter(뒤로) · `0` Enter(그만두기) · Enter(창 붙잡기를 푼다). 가상 콘솔이 내보낸 화면에서
    이스케이프를 걷어 내고 화면마다 처음 선 표지를 차례대로 센다 — 방향키 화면은 안내 줄
    `로 고르고 Enter` 를, 줄 입력 화면은 `번호를 고르십시오` 를 낸다. 기대는 세 화면 모두 방향키다.

    **실검체는 없다.** 메뉴를 띄우고 고르기만 한다 — 검사 · 치료를 하지 않는다. 꾸러미는 임시 폴더에
    복사해 띄우고 끝에 지운다.

.PARAMETER Package
    `remedy.exe` 와 `plugins\` 가 든 꾸러미 폴더(공개본을 푼 `remedy-windows-x64\` 등).

.PARAMETER Cols
    가상 콘솔의 칸 수(기본 80).

.PARAMETER Rows
    가상 콘솔의 줄 수(기본 24).

.PARAMETER Out
    결과 폴더 — 화면 기록(screen-<칸>x<줄>.txt) · 표지 차례(modes-…) · checks.tsv.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)] [string] $Package,
    [int] $Cols = 80,
    [int] $Rows = 24,
    [string] $Out = ""
)
$ErrorActionPreference = "Stop"

$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
if (-not (Test-Path -LiteralPath (Join-Path $pkgRoot "remedy.exe")) -or -not (Test-Path -LiteralPath (Join-Path $pkgRoot "plugins"))) {
    throw "꾸러미에 remedy.exe 와 plugins 가 없다: $pkgRoot"
}
if (-not $Out) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
    $Out = Join-Path $repoRoot ("testbed\harness\results\menu-keys-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$outRoot = (Resolve-Path -LiteralPath $Out).Path
$checks = Join-Path $outRoot "checks.tsv"
[System.IO.File]::WriteAllText($checks, "")

function Write-Check {
    param([string] $Name, [bool] $Ok, [string] $Note)
    $mark = if ($Ok) { "  OK  " } else { "  실패" }
    Write-Output ("{0} {1,-34} {2}" -f $mark, $Name, $Note)
    $flag = if ($Ok) { "1" } else { "0" }
    [System.IO.File]::AppendAllText($checks, ($Name + "`t" + $flag + "`t" + $Note + "`n"), (New-Object System.Text.UTF8Encoding $false))
}

Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class RemedyPty {
    [StructLayout(LayoutKind.Sequential)] public struct COORD { public short X; public short Y; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars;
        public int dwYCountChars; public int dwFillAttribute; public int dwFlags; public short wShowWindow;
        public short cbReserved2; public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput;
        public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] public struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }

    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out SafeFileHandle r, out SafeFileHandle w, IntPtr sa, int size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern int CreatePseudoConsole(COORD size, SafeFileHandle input, SafeFileHandle output, uint flags, out IntPtr pc);
    [DllImport("kernel32.dll", SetLastError = true)] static extern void ClosePseudoConsole(IntPtr pc);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attr, IntPtr value, IntPtr size, IntPtr prev, IntPtr ret);
    [DllImport("kernel32.dll", SetLastError = true)] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);

    const uint ExtendedStartupInfoPresent = 0x00080000;
    static readonly IntPtr PseudoConsoleAttribute = (IntPtr)0x00020016;

    // 가상 콘솔에서 exe 를 띄우고 keys 를 delays 뒤에 하나씩 넣는다. 화면(UTF-8)을 돌려준다.
    public static string Run(string exe, string cwd, short cols, short rows, string[] keys, int[] delays, int timeoutMs, out int exitCode) {
        SafeFileHandle inRead, inWrite, outRead, outWrite;
        if (!CreatePipe(out inRead, out inWrite, IntPtr.Zero, 0)) throw new Exception("CreatePipe(in) " + Marshal.GetLastWin32Error());
        if (!CreatePipe(out outRead, out outWrite, IntPtr.Zero, 0)) throw new Exception("CreatePipe(out) " + Marshal.GetLastWin32Error());
        IntPtr pc;
        COORD size = new COORD(); size.X = cols; size.Y = rows;
        int hr = CreatePseudoConsole(size, inRead, outWrite, 0, out pc);
        if (hr != 0) throw new Exception("CreatePseudoConsole 0x" + hr.ToString("X8"));
        IntPtr listSize = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
        IntPtr list = Marshal.AllocHGlobal(listSize);
        if (!InitializeProcThreadAttributeList(list, 1, 0, ref listSize)) throw new Exception("InitializeProcThreadAttributeList " + Marshal.GetLastWin32Error());
        if (!UpdateProcThreadAttribute(list, 0, PseudoConsoleAttribute, pc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) throw new Exception("UpdateProcThreadAttribute " + Marshal.GetLastWin32Error());
        STARTUPINFOEX si = new STARTUPINFOEX();
        si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
        // 표준 핸들을 비운 채 STARTF_USESTDHANDLES 를 켠다 — 켜지 않으면 부모(이 셸)의 표준 핸들이 파이프일 때 자식이
        // 그 파이프를 물려받아 가상 콘솔이 아닌 곳으로 쓴다(2026-12-02 첫 회차 — 메뉴가 부르는 셸에 찍혔다).
        si.StartupInfo.dwFlags = 0x00000100;
        si.lpAttributeList = list;
        PROCESS_INFORMATION pi;
        StringBuilder cmd = new StringBuilder("\"" + exe + "\"");
        if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, ExtendedStartupInfoPresent, IntPtr.Zero, cwd, ref si, out pi)) {
            throw new Exception("CreateProcess " + Marshal.GetLastWin32Error());
        }
        // 가상 콘솔이 쥔 쪽의 끝은 닫는다 — 남기면 자식이 끝나도 읽기가 끝나지 않는다.
        inRead.Dispose();
        outWrite.Dispose();
        MemoryStream screen = new MemoryStream();
        // 화면을 쉬지 않고 읽는다 — 읽지 않으면 가상 콘솔이 쓰기에서 멈춘다.
        Thread reader = new Thread(delegate () {
            FileStream fs = new FileStream(outRead, FileAccess.Read);
            byte[] b = new byte[4096];
            try {
                int n;
                while ((n = fs.Read(b, 0, b.Length)) > 0) { lock (screen) { screen.Write(b, 0, n); } }
            } catch (IOException) { }
        });
        reader.IsBackground = true;
        reader.Start();
        FileStream input = new FileStream(inWrite, FileAccess.Write);
        for (int i = 0; i < keys.Length; i++) {
            Thread.Sleep(delays[i]);
            byte[] k = Encoding.UTF8.GetBytes(keys[i]);
            input.Write(k, 0, k.Length);
            input.Flush();
        }
        if (WaitForSingleObject(pi.hProcess, (uint)timeoutMs) != 0) { TerminateProcess(pi.hProcess, 99); }
        uint code;
        GetExitCodeProcess(pi.hProcess, out code);
        exitCode = (int)code;
        Thread.Sleep(500);
        ClosePseudoConsole(pc);
        reader.Join(5000);
        input.Dispose();
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        DeleteProcThreadAttributeList(list);
        Marshal.FreeHGlobal(list);
        lock (screen) { return Encoding.UTF8.GetString(screen.ToArray()); }
    }
}
'@

# 꾸러미를 임시 폴더에 복사해 띄운다 — 꾸러미 자리에 아무것도 남기지 않는다.
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("remedy-menu-keys-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
Copy-Item -Recurse -LiteralPath $pkgRoot -Destination $work
$label = "{0}x{1}" -f $Cols, $Rows
$prevLang = $env:REMEDY_LANG
$prevNoColor = $env:NO_COLOR
try {
    $env:REMEDY_LANG = "ko"
    Remove-Item Env:NO_COLOR -ErrorAction SilentlyContinue
    $exitCode = 0
    $keys = [string[]] @("3`r", "0`r", "0`r", "`r")
    $delays = [int[]] @(4000, 3000, 3000, 2000)
    # 관리자가 아니면 메뉴 앞에 권한 묻기 화면이 선다(방향키 화면) — `2`(이대로 열기)로 지나가고 그 표지는 세지 않는다.
    # 러너는 관리자라 그 화면이 없다.
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) {
        $keys = [string[]] (@("2`r") + $keys)
        $delays = [int[]] (@(4000) + $delays)
    }
    $screen = [RemedyPty]::Run((Join-Path $work "remedy.exe"), $work, [int16] $Cols, [int16] $Rows, $keys, $delays, 30000, [ref] $exitCode)
} finally {
    $env:REMEDY_LANG = $prevLang
    if ($null -ne $prevNoColor) { $env:NO_COLOR = $prevNoColor }
    Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
}

$utf8 = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText((Join-Path $outRoot "screen-$label.txt"), $screen, $utf8)
# 이스케이프(CSI · OSC)를 걷어 낸 글자에서 표지를 차례대로 찾는다.
$plain = [regex]::Replace($screen, "\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]", "")
# 줄 입력 표지는 그 화면의 물음 `번호를 고르십시오 (0-N):` 이다 — 방향키 화면이 범위 밖 번호에 내는
# `0-2 사이의 번호를 고르십시오.` 와 가른다.
$marks = [regex]::Matches($plain, "로 고르고 Enter|번호를 고르십시오 \(\d+-\d+\)")
$modes = @($marks | ForEach-Object { if ($_.Value.StartsWith("번호를")) { "줄" } else { "방향키" } })
if (-not $elevated -and $modes.Count -gt 0) {
    $modes = @($modes | Select-Object -Skip 1)
}
[System.IO.File]::WriteAllText((Join-Path $outRoot "modes-$label.txt"), ($modes -join " "), $utf8)

$names = @("룰 고르기(첫 화면)", "동작 고르기", "룰 고르기(돌아온 화면)")
Write-Check "화면 셋을 지났다" ($modes.Count -eq 3) ("창 $label · 표지 " + $modes.Count + "개: " + ($modes -join " ") + " · 종료 $exitCode")
for ($i = 0; $i -lt 3; $i++) {
    $m = if ($i -lt $modes.Count) { $modes[$i] } else { "표지 없음" }
    Write-Check $names[$i] ($m -eq "방향키") ("창 $label · $m")
}
$tsvLines = @(Get-Content -LiteralPath $checks -Encoding UTF8 | Where-Object { $_ })
$pass = @($tsvLines | Where-Object { ($_ -split "`t")[1] -eq "1" }).Count
Write-Output ("── 합: {0} / {1} ──" -f $pass, $tsvLines.Count)
if ($pass -ne $tsvLines.Count) { exit 1 }
exit 0
