#Requires -Version 5.1
<#
.SYNOPSIS
    작업 메뉴를 **진짜 콘솔에서 번호를 눌러** 작업 열일곱(목록이 있으면 스물하나)을 끝까지
    돌린다 (목표 remedy_cli 기준 6 · remedy_제품화 기준 5(b)).

.DESCRIPTION
    메뉴는 `stdin` 이 터미널일 때만 열린다 (불변식 I7). WinRM 세션에는 콘솔이
    없고 `RedirectStandardInput` 을 쓰면 `is_terminal()` 이 거짓이 되므로
    **메뉴 경로는 통째로 시험 밖에 남아 있었다** — 스물한 줄을 만들어 놓고 그
    화면을 한 번도 보지 못한 채였다.

    `Approve-Interactive.ps1` 과 같은 방법으로 푼다: `AllocConsole` 로 콘솔을
    만들고 `WriteConsoleInput` 으로 번호를 밀어 넣는다.

    # 번호를 미리 넣는다 — 그것이 타이밍 문제를 없앤다

    콘솔 입력 버퍼는 **프로세스가 아니라 콘솔의 것**이다. 그래서 프로그램이
    아직 묻지 않았어도 넣어 둔 줄이 버퍼에 남고, `read_line` 이 올 때 순서대로
    하나씩 소비된다 (사람이 미리 치는 것과 같다). 검사가 10초를 끌든 승인
    질문이 늦게 뜨든 **얼마나 기다릴지 재지 않아도 된다.**

    # 마지막 줄은 늘 빈 줄이다

    인자 없는 호출은 끝에서 **창을 붙잡는다** (`wait_before_closing` — 더블클릭
    한 사람이 화면을 읽을 수 있어야 한다). 그래서 작업마다 Enter 하나가 더
    든다. 이것을 빼면 모든 회차가 시간 초과로 보인다.

    # 번호를 박아 두지 않는다

    2026-11-05 부터 메뉴는 기계 상태와 상관없이 스물한 줄을 같은 번호로 세운다 —
    지금 고를 수 없는 줄은 까닭을 단다(`N. 이름 — 까닭`). 그래도 번호를 박지
    않는다: 줄이 더해지면 번호가 바뀐다. 작업마다 먼저 `0`(그만두기)으로 띄워
    메뉴를 읽고, 라벨로 번호를 찾아 그 번호를 누른다. 까닭이 달린 줄은 고를
    줄로 세지 않는다. 찾은 번호와 실제로 돌아간 명령이 같은지는 화면으로 다시 본다.

    # 이 스크립트가 별도 프로세스인 이유

    `Approve-Interactive.ps1` 과 같다 — `AllocConsole` 이 표준 핸들을 갈아
    끼우고, 되돌려도 PowerShell 호스트가 화면 버퍼를 다시 잡지 못해 이후
    `Write-Host` 가 죽는다. **그래서 아래에는 화면 출력이 하나도 없다.**
    결과는 JSON 과 전사 파일로 낸다.

.PARAMETER Bin
    시험할 remedy.exe — **검증을 통과하는 꾸러미 안의 것**이어야 한다. 옆에
    `plugins\<이름>\plugin.yaml` 이 있고 그 서명을 이 바이너리에 박힌 앵커가
    확인할 수 있어야 메뉴에 묶음 B 다섯 줄이 선다.

.PARAMETER PayloadDir
    감염 페이로드 폴더. 작업마다 기계 상태를 여기서 잰다.

.PARAMETER OutFile
    결과 JSON. BOM 없이 쓴다.

.PARAMETER TranscriptFile
    화면 전사. 시연 대본이 인용할 수 있게 남긴다.
#>
# **위치 인자를 받지 않는다.** 받으면 떨어진 낱말이 선언 차례대로 `$Lead` 에 조용히 붙어,
# 모든 회차가 메뉴 번호 앞에 그 글자를 친다 — 2026-11-06 에 그렇게 접은 화면이 열리지
# 않았다. 받지 않으면 그 자리에서 실패한다. 부르는 쪽 셋은 모두 이름을 붙인다.
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)][string] $Bin,
    [Parameter(Mandatory = $true)][string] $PayloadDir,
    [Parameter(Mandatory = $true)][string] $OutFile,
    [Parameter(Mandatory = $true)][string] $TranscriptFile,
    # 메뉴 번호 **앞에** 먼저 넣을 줄. 룰 묶음이 여럿이면 `guided::choose` 가
    # 메뉴보다 먼저 *"어느 것을 검사할까요"* 를 묻는다 (`guided.rs` — `choose`
    # 가 `menu::run` 앞에 선다). 한 벌이면 묻지 않으므로 비워 둔다.
    [string[]] $Lead = @(),
    # 룰이 여럿인 꾸러미에서 고를 룰 — 고르는 화면의 이름 일부(`EvilAI`). 주고 `$Lead` 가
    # 비었으면 먼저 한 번 띄워 그 화면을 읽고, 이름이 든 줄의 번호를 `$Lead` 로 쓴다. 번호를
    # 밖에서 정하지 않는 것은 그 차례가 꾸러미의 룰 수에 따라 바뀌기 때문이다(리눅스 하네스가
    # Ebury 의 번호를 화면에서 읽는 것과 같다). 고르는 화면이 서지 않으면(룰 하나) 비운 채 간다.
    [string] $Pick = "",
    # 재는 작업을 좁힌다. 비우면 전부. **비파괴로 확인할 때** `탐지` 만
    # 주면 기계를 감염 상태로 남긴 채 메뉴가 도는지 볼 수 있다. 어느 것과도
    # 맞지 않는 값(`없음` 등)을 주면 **첫 화면만** 띄우고 끝난다 — 콘솔 기준선
    # 캡처가 그 꼴로 쓴다(랩 상태를 바꾸지 않아야 뒤 절의 전제가 산다).
    [string[]] $Keys = @(),
    # 화면 언어. 기준선은 한국어·영어 두 벌이고 `Capture-Console.ps1` 이
    # 회차마다 하나를 준다.
    #
    # **판정 문구는 한국어만 읽는다.** 아래 `shown`·`held_window` 들과 작업 줄의 `needle` 이
    # 한국어 정규식 · 낱말이므로 `-Lang en` 회차의 판정은 거짓이 된다. 화면 언어를 따르는 것은
    # 콘솔 기준선 캡처가 지나는 길뿐이다 — 첫 화면의 더 보기 줄(`$AuthorLine`)과 고르는 화면의
    # 룰 이름(plugin.yaml 의 name 아래 그 언어 칸). 그래서 영어 회차는 **전사만** 쓰는 자리(콘솔
    # 기준선 캡처의 A10 · A11)를 위한 것이고, 판정을 보는 자리는 `Invoke-MenuVerify.ps1` 이며
    # 그것은 기본값 `ko` 로 부른다.
    [ValidateSet("ko", "en")][string] $Lang = "ko",
    # 실행 파일 옆에 서명된 목록 둘(`menu-allowlist.signed` · `menu-revocations.signed`)이
    # 있다 — 호스트가 꾸러미를 지은 일회용 키로 서명해 둔 회차에서만 준다. 주면 목록 넷
    # (확인 · 반입 × 허용 · 폐기)도 돈다. 내려받은 공개 꾸러미에는 그 목록이 없다(배포
    # 키로 서명한 허용 목록은 모든 고객 기계에서 탐지를 끌 수 있는 물건이라 만들지 않는다).
    [switch] $Lists,
    # 찾기만 하는 실험 룰의 폴더(호스트가 EvilAI 룰에서 remediate 절을 빼고 같은 일회용 키로
    # 서명한 것). 주면 **모두 검사만** 과 **찾기만 하는 룰의 메뉴**를 잰다 — 그 두 단계 동안만
    # 꾸러미의 plugins 옆에 두고 치운다(목표 remedy_출시_20261111 기준 3 · 4).
    [string] $Extra = "",
    # 디스크 전체를 걷는 룰의 폴더(호스트가 배포 룰 Log4j 점검을 같은 일회용 키로 서명한 것 · 목표 remedy_기본검사_룰관리
    # ①②). 주면 실험 룰과 같은 단계 동안 함께 둔다 — 고르는 화면 맨 위가 둘(1 빠른 검사 · 2 정밀 검사)이 되고 룰은 3번부터다.
    # 빠른 검사가 그 룰을 빼고 요약 · 다음 할 일에 적는지, 정밀 검사(`정밀 검사` 단계)가 그 룰까지 끝까지 도는지를 잰다.
    [string] $Disk = "",
    # 벤치만 돈다(룰 규모 시험대 — 목표 remedy_룰규모_장기운영 기준 S1). 첫 화면에서 그만두기 · 빠른 검사 · 정밀
    # 검사를 차례로 띄우고 찾기 키 수를 재 끝낸다(아래 '벤치' 절). 호스트는 `host\Invoke-ScanAllBench.ps1` 이다 —
    # 합성 룰 꾸러미를 지어 넘긴다.
    [switch] $Bench,
    # 벤치의 회수 — 첫 화면 · 빠른 검사 · 정밀 검사를 각각 몇 번 띄우나(차례대로 · 첫 빠른 검사가 그 기계의 첫 회차다).
    [int] $BenchRuns = 1,
    # 벤치의 찾기 키 수를 재는 낱말(제품 이름 — 받은 사람이 치는 꼴).
    [string] $BenchQuery = "php",
    # 벤치의 진단 칸(목표 remedy_룰규모_장기운영 차례 2 — 첫 회차와 룰마다의 시간이 어디로 가는가). 기계의 처음 상태
    # (가동 시간 · 디스크 · Defender), 검사 회차마다 기계 전체의 물리 디스크 읽기 · MsMpEng CPU 의 차를 더하고, 끝에 꾸러미
    # 룰의 걷는 루트를 다른 프로세스로 데운 채 다시 걸어 엔진의 걷기와 견준다.
    [switch] $BenchDiag,
    # 첫 회차 전에 꾸러미 룰의 걷는 루트(`scan_roots` · 디스크 전체 빼고)를 다른 프로세스로 먼저 걷는다 — 첫 회차의
    # 걷기가 엔진 탓인지 OS · 디스크가 차가운 탓인지 가른다(진단 칸과 함께 쓴다).
    [switch] $BenchPrewalk,
    [string] $TaskName = "Locust",
    [string] $TaskPath = "\Microsoft\Windows\",
    [string] $RunName  = "SystemSoftwareUpdater"
)

$ErrorActionPreference = "Stop"

Add-Type -Namespace RemedyLab -Name Menu -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool AllocConsole();
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetStdHandle(int n, IntPtr h);

[StructLayout(LayoutKind.Sequential)]
public struct SECURITY_ATTRIBUTES {
    public int nLength;
    public IntPtr lpSecurityDescriptor;
    [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle;
}
[DllImport("kernel32.dll", EntryPoint="CreateFileW", SetLastError=true, CharSet=CharSet.Unicode)]
public static extern IntPtr CreateFileSA(string name, uint access, uint share,
    ref SECURITY_ATTRIBUTES sec, uint disp, uint flags, IntPtr templ);

// 상속 가능한 콘솔 입력 핸들. **상속 가능해야 한다** — .NET 이 stdout·stderr 를
// 재지정하면 STARTF_USESTDHANDLES 가 켜지고, 그때 상속 불가 핸들은 자식에게
// 닿지 않는다.
static IntPtr OpenConin() {
    SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
    sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
    sa.lpSecurityDescriptor = IntPtr.Zero;
    sa.bInheritHandle = true;
    return CreateFileSA("CONIN$", 0xC0000000u, 3u, ref sa, 3u, 0u, IntPtr.Zero);
}

// 이 프로세스의 stdin 을 **콘솔 입력 버퍼로 못 박는다.**
//
// 순서가 중요하다. 먼저 `CONIN$` 를 열어 본다 — 그것이 "콘솔에 붙어 있는가" 의
// 진짜 답이다. `GetConsoleWindow` 로 물으면 창 없는 콘솔에서 거짓말을 하고,
// `AllocConsole` 부터 부르면 이미 붙어 있을 때 실패한다.
public static int EnsureConsoleStdin() {
    IntPtr conin = OpenConin();
    if (conin == new IntPtr(-1)) {
        if (!AllocConsole()) return -(1000 + Marshal.GetLastWin32Error());
        conin = OpenConin();
        if (conin == new IntPtr(-1)) return -(2000 + Marshal.GetLastWin32Error());
    }
    if (!SetStdHandle(-10, conin)) return -(3000 + Marshal.GetLastWin32Error());
    return 0;
}

[StructLayout(LayoutKind.Sequential)]
public struct KEY_EVENT_RECORD {
    [MarshalAs(UnmanagedType.Bool)] public bool bKeyDown;
    public ushort wRepeatCount;
    public ushort wVirtualKeyCode;
    public ushort wVirtualScanCode;
    public ushort UnicodeChar;
    public uint   dwControlKeyState;
}
[StructLayout(LayoutKind.Sequential)]
public struct INPUT_RECORD {
    public ushort EventType;
    public KEY_EVENT_RECORD KeyEvent;
}
[DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
public static extern IntPtr CreateFileW(string name, uint access, uint share,
    IntPtr sec, uint disp, uint flags, IntPtr templ);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool WriteConsoleInputW(IntPtr h, INPUT_RECORD[] recs, uint n, out uint written);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool FlushConsoleInputBuffer(IntPtr h);

// 앞 회차가 읽지 않고 남긴 줄을 버린다.
//
// **콘솔 입력 버퍼는 프로세스가 아니라 콘솔의 것이다** — 그것이 미리 넣어 두는
// 방식을 가능하게 하는 성질이고, 동시에 함정이다. 2026-10-29 에 복원이 승인을
// 묻지 않아(`--yes` 없이는 목록만 낸다) 넣어 둔 `예` 가 버퍼에 남았고, 그
// 줄이 **다음 회차의 첫 `read_line`** 으로 들어가 메뉴가 그만두기로 갔다.
// 회차마다 비우면 한 회차의 실패가 다음 회차로 번지지 않는다.
public static int FlushInput() {
    IntPtr conin = CreateFileW("CONIN$", 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
    if (conin == new IntPtr(-1)) return -1;
    bool ok = FlushConsoleInputBuffer(conin);
    CloseHandle(conin);
    return ok ? 0 : -2;
}

// 한 줄을 키 입력으로 밀어 넣는다. 콘솔은 줄 입력 모드라 개행까지 와야
// ReadConsoleW 가 돌아간다. **빈 문자열이면 Enter 하나다** — 창을 붙잡는
// 자리에서 그것만 필요하다. 음수는 실패다.
public static int TypeLine(string text) {
    IntPtr conin = CreateFileW("CONIN$", 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
    if (conin == new IntPtr(-1)) return -1;
    string all = text + "\r";
    INPUT_RECORD[] recs = new INPUT_RECORD[all.Length * 2];
    for (int i = 0; i < all.Length; i++) {
        for (int d = 0; d < 2; d++) {
            int k = i * 2 + d;
            recs[k].EventType = 1; // KEY_EVENT
            recs[k].KeyEvent.bKeyDown = (d == 0);
            recs[k].KeyEvent.wRepeatCount = 1;
            recs[k].KeyEvent.wVirtualKeyCode = (all[i] == '\r') ? (ushort)0x0D : (ushort)0;
            recs[k].KeyEvent.UnicodeChar = (ushort)all[i];
        }
    }
    uint written;
    bool ok = WriteConsoleInputW(conin, recs, (uint)recs.Length, out written);
    CloseHandle(conin);
    return ok ? (int)written : -2;
}
'@

# ── 기계 상태 — 작업마다 같은 넷을 잰다 ──────────────────────────────
#
# `InfectedState.ps1` 의 `Get-InfectedFingerprint` 와 **같은 자리**를 본다.
# 거기서 재지 않고 여기서 다시 재는 이유는 이 스크립트가 콘솔을 쥐고 있어
# 호스트가 작업 사이에 끼어들 수 없기 때문이다. 담는 것은 넷으로 좁혔다 —
# 전체 지문(SDDL · XML 전문)은 `Compare-State` 의 일이다.
function Get-Snapshot {
    $p = Join-Path $PayloadDir 'preload.js'
    $t = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
    $runVal = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' `
                 -ErrorAction SilentlyContinue).$RunName
    $excl = @()
    try { $excl = @((Get-MpPreference).ExclusionPath | Where-Object { $_ -like "*$PayloadDir*" }) } catch { }
    [ordered]@{
        payload = (Test-Path $p)
        task    = ($null -ne $t)
        run_key = [bool]$runVal
        excl    = ($excl.Count -gt 0)
    }
}

# **stdin 은 재지정하지 않는다.** 콘솔 핸들을 그대로 물려받아야 `is_terminal()`
# 이 참이 되고, 그래야 메뉴가 열린다.
function Start-WithRealConsole {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Bin
    $psi.Arguments = ""
    $psi.WorkingDirectory = (Split-Path -Parent $Bin)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.EnvironmentVariables["REMEDY_LANG"] = $Lang
    [System.Diagnostics.Process]::Start($psi)
}

# 번호들을 눌러 한 회차를 끝까지 돌린다. **마지막 빈 줄은 부르는 쪽이 넣는다** —
# 넣지 않으면 창을 붙잡는 자리에서 멈춘다.
function Invoke-MenuRun {
    # `-Peak` 는 도는 동안 0.2초마다 최대 작업 집합(PeakWorkingSet64)을 읽는다 — 끝난 프로세스에서는 그 값을
    # 읽을 수 없다. 리눅스 벤치의 VmHWM 과 같은 뜻이다. 끝은 `WaitForExit(200)` 으로 곧바로 알아챈다(벤치의 시간이
    # 폴링 간격에 묶이지 않게). `-NoSettle` 은 키를 넣기 전 · 사이의 기다림을 건너뛴다 — 벤치가 첫 화면까지의 시간을
    # 재므로(기다림이 그 시간의 바닥이 되지 않게). 넣은 줄은 콘솔 입력 버퍼에 남아 차례로 읽힌다.
    param([string[]] $Lines, [int] $TimeoutMs = 180000, [switch] $Peak, [switch] $NoSettle)
    # **앞 회차의 잔재를 먼저 버린다** — 까닭은 `FlushInput` 의 주석에 있다.
    $flushed = [RemedyLab.Menu]::FlushInput()
    $p = Start-WithRealConsole
    $o = $p.StandardOutput.ReadToEndAsync()
    $e = $p.StandardError.ReadToEndAsync()
    # 메뉴가 화면에 다 뜬 뒤에 넣는다. 타이밍이 틀려도 버퍼에 남으므로 판정이
    # 흔들리지는 않지만, 전사에 메뉴가 먼저 찍혀 있어야 사람이 읽을 수 있다.
    if (-not $NoSettle) { Start-Sleep -Milliseconds 1200 }
    $typed = @()
    foreach ($l in $Lines) {
        $typed += [RemedyLab.Menu]::TypeLine($l)
        if (-not $NoSettle) { Start-Sleep -Milliseconds 120 }
    }
    $peakWs = 0
    $cpuSecs = $null
    if ($Peak) {
        $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
        while ((-not $p.HasExited) -and ((Get-Date) -lt $deadline)) {
            try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peakWs) { $peakWs = $p.PeakWorkingSet64 } } catch { }
            # CPU 시간(사용자 + 커널) — 끝난 뒤에 못 읽으면 마지막으로 읽은 값이 남는다(벤치의 진단 칸이 벽시계와 견준다).
            try { $cpuSecs = $p.TotalProcessorTime.TotalSeconds } catch { }
            [void]$p.WaitForExit(200)
        }
        $done = $p.HasExited
        try { $cpuSecs = $p.TotalProcessorTime.TotalSeconds } catch { }
    } else {
        $done = $p.WaitForExit($TimeoutMs)
    }
    if (-not $done) { try { $p.Kill() } catch { }; $p.WaitForExit() }
    [ordered]@{
        lines     = $Lines
        typed     = $typed
        flushed   = $flushed
        timed_out = (-not $done)
        exit      = $p.ExitCode
        peak_ws   = $peakWs
        cpu_s     = $cpuSecs
        text      = ($o.Result + $e.Result)
    }
}

# 메뉴 줄을 라벨 -> 번호로 읽는다. `  3. 치료가 유지됐는지 다시 보기` 모양이다.
# 지금 고를 수 없는 줄은 `  6. 치료 전으로 복원하기 — 치료한 기록이 없습니다` 모양이고
# 그 번호를 누르면 까닭만 보이고 다시 묻는다 — 고를 줄로 세지 않는다(따로 센다).
$OffRow = '^\s\s\d+\.\s+.+? (—|-) '
function Get-MenuMap {
    param([string] $Text)
    $map = [ordered]@{}
    # 룰이 여럿이면 고르는 화면의 줄(*모두 검사만* · 룰 이름)이 작업 메뉴보다 앞에 선다 — 작업
    # 메뉴의 줄만 읽는다. 한 벌이면 그 앞에 번호 줄이 없어 그대로다.
    if ($Lead.Count -gt 0) {
        $at = $Text.IndexOf("무엇을 할까요")
        if ($at -gt 0) { $Text = $Text.Substring($at) }
        # 작업 메뉴의 `0` 은 고르는 화면으로 돌아가 그 화면이 다시 선다(코어 1.22.0) — 거기서 자른다. 자르지 않으면
        # 다시 선 고르는 화면의 줄까지 작업 메뉴의 줄로 센다.
        $back = $Text.IndexOf("무엇을 검사할까요")
        if ($back -gt 0) { $Text = $Text.Substring(0, $back) }
    }
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match $OffRow) { continue }
        if ($line -match '^\s\s(\d+)\.\s+(.+?)\s*$') {
            $label = $Matches[2]
            if (-not $map.Contains($label)) { $map[$label] = [int]$Matches[1] }
        }
    }
    $map
}

function Find-MenuNumber {
    param($Map, [string] $Needle)
    foreach ($k in $Map.Keys) {
        if ($k -like "*$Needle*") { return $Map[$k] }
    }
    return 0
}

# 꾸러미에서 `network: <종류>` 를 적은 룰의 name.ko 들 — 고르는 화면의 그 줄 이름이다(`-Lang ko`). 원격 점검 단계는
# 첫 `[네트워크 사용]` 줄이 아니라 이 이름의 줄을 고른다 — 원격 룰이 둘이면 새로 추가된 쪽이 맨 위에 선다.
function Get-NetRuleNames {
    param([string] $Kind)
    $netNames = @()
    $plugins = Join-Path (Split-Path -Parent $Bin) "plugins"
    foreach ($netYaml in @(Get-ChildItem -LiteralPath $plugins -Directory -ErrorAction SilentlyContinue |
                           ForEach-Object { Join-Path $_.FullName "plugin.yaml" } |
                           Where-Object { Test-Path -LiteralPath $_ })) {
        $ylines = [System.IO.File]::ReadAllLines($netYaml, [System.Text.Encoding]::UTF8)
        if (@($ylines | Where-Object { $_ -match "^network:\s*$Kind\s*(#.*)?$" }).Count -eq 0) { continue }
        $inName = $false
        foreach ($yl in $ylines) {
            if ($yl -match '^name:\s*$') { $inName = $true; continue }
            if (-not $inName) { continue }
            if ($yl -match '^\S') { break }
            if ($yl -match '^\s+ko:\s*"(.*)"\s*$') { $netNames += $Matches[1]; break }
        }
    }
    $netNames
}

# 첫 화면의 마지막 줄 — 더 보기를 연다(목표 remedy_사용자메뉴 결정 2). 그 화면에 기록 보기 ·
# 프로그램 · 룰 작성자 · 운영자 명령 열다섯이 묶음 제목 넷 아래 선다.
# 영어 화면의 그 줄은 `More (records, program, operators, rule authors)` 다(`menu.rs` 의 `more_label`).
$AuthorLine = $(if ($Lang -eq "en") { "More (" } else { "더 보기" })
$AuthorHead = "더 보기 —"

# 작업 뒤 화면이 섰다는 표지 — 고를 줄이 있으면 그 자리에서 고르는 번호 화면의 끝줄 `0. 메뉴로 돌아가기 (Enter)`, 없으면
# 전처럼 `Enter 를 누르면 메뉴로 돌아갑니다.` 다. 전에는 늘 뒤의 것이었다(목표 remedy_언어통일_콘솔안내 L6). 하위 화면(어느
# 회차 · 어느 파일)의 `0. 메뉴로 돌아가기` 에는 `(Enter)` 가 붙지 않아 걸리지 않는다. 두 꼴 모두 빈 줄 하나가 메뉴로
# 돌아가기다 — 번호 화면에서 빈 줄은 0 과 같다 — 그래서 아래 작업들의 입력 차례는 그대로다.
$BackDone = '메뉴로 돌아갑니다|메뉴로 돌아가기 \(Enter\)'

# 더 보기 화면만 잘라 읽는다 — 머리말부터 그 화면의 `0. 메뉴로 돌아가기` 앞까지. 뒤에 다시
# 선 첫 화면의 줄이 섞이지 않게. **끝 표지는 stdout 의 것이어야 한다** — 전사는 stdout 뒤에
# stderr 를 붙이므로 *번호를 고르십시오*(stderr)는 맨 끝에만 있다(2026-11-06 둘째 회차가
# 접은 화면을 22줄로 셌다 — 돌아온 첫 화면 14줄까지).
function Get-AuthorText {
    param([string] $Text)
    $at = $Text.IndexOf($AuthorHead)
    if ($at -lt 0) { return "" }
    $rest = $Text.Substring($at)
    $end = $rest.IndexOf("0. 메뉴로 돌아가기")
    if ($end -gt 0) { $rest = $rest.Substring(0, $end) }
    $rest
}


# 자식이 덧붙여 쓰는 중인 파일을 읽는다. `ReadAllText` 는 남의 쓰기 핸들이 열려 있으면
# 공유 위반으로 실패한다 — 쓰기를 허용하는 공유 모드로 연다.
function Read-Shared {
    param([string] $Path)
    try {
        $fs = New-Object System.IO.FileStream($Path, 'Open', 'Read', 'ReadWrite')
        try { (New-Object System.IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
    } catch { "" }
}

# **끝나지 않은 회차를 세운다** — `remedy-cli/tests/apply.rs` 의 `crash_and_resume` 과 같은
# 방법이다. 대상 400건짜리 계획을 `apply` 하고, 진행 이벤트에 첫 `action`(파괴 시작)이 보이면
# 죽인다. 늦게 보면 다 끝나 버리고(`finished`) 일찍 죽이면 파괴 전이라 네 번까지 다시 한다.
# 상태 폴더는 메뉴가 보는 자리(실행 파일 옆 `state`)여야 메뉴에 그 회차가 뜬다. 대상은 이
# 하네스가 만든 빈 파일이다.
function New-InterruptedRun {
    param([string] $Dir, [int] $Count = 400)
    $state = Join-Path (Split-Path -Parent $Bin) "state"
    $last = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        $runId = "run-menu-resume-$attempt"
        if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
        $actions = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $Count; $i++) {
            $t = Join-Path $Dir ("target-{0:D4}.dat" -f $i)
            [System.IO.File]::WriteAllText($t, "remedy-lab resume target $i")
            $actions.Add([ordered]@{ seq = $i + 1; op = "file.quarantine_only"; target = $t
                                     because = @("payload#0"); reversible = $true; risk = "low" })
        }
        $plan = [ordered]@{
            schema_version = 1; kind = "remedy.plan"; run_id = $runId; created = "2026-11-06T00:00:00Z"
            host = [ordered]@{ hostname = "lab"; os = "windows"; version = "10"; arch = "amd64" }
            core = [ordered]@{ version = "0"; build = "lab" }; plugins = @()
            actions = $actions.ToArray(); verdicts = @("g0")
            # 읽기 상한 — 계획기가 싣는 칸이다. 없으면 실행 전 다시 검사가 파일 대상을 막아(5 · 1.37.0~) 메뉴
            # '이어서 하기' 로 이을 회차가 서지 않는다.
            scan_roots = @($Dir)
        }
        $planFile = Join-Path $Dir "plan.json"
        $events = Join-Path $Dir "events.ndjson"
        [System.IO.File]::WriteAllText($planFile, ($plan | ConvertTo-Json -Depth 6),
                                       (New-Object System.Text.UTF8Encoding($false)))
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Bin
        $psi.Arguments = "apply --plan `"$planFile`" --state-dir `"$state`" --yes --events `"$events`""
        $psi.UseShellExecute = $false
        # 표준 입력을 재지정한다 — 터미널이 아니어야 메뉴 · 질문이 끼지 않는다.
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.EnvironmentVariables["REMEDY_LANG"] = "ko"
        $p = [System.Diagnostics.Process]::Start($psi)
        $null = $p.StandardOutput.ReadToEndAsync()
        $null = $p.StandardError.ReadToEndAsync()
        $deadline = (Get-Date).AddSeconds(30)
        $seen = "none"
        while ((Get-Date) -lt $deadline) {
            $txt = Read-Shared $events
            if ($txt -match '"event"\s*:\s*"finished"') { $seen = "finished"; break }
            if ($txt -match '"event"\s*:\s*"action"') { $seen = "action"; break }
            Start-Sleep -Milliseconds 2
        }
        try { $p.Kill() } catch { }
        $p.WaitForExit()
        $left = @(Get-ChildItem $Dir -Filter "target-*.dat").Count
        $last = [ordered]@{ attempt = $attempt; seen = $seen; left = $left; total = $Count; run_id = $runId }
        if ($seen -eq "action" -and $left -gt 0 -and $left -lt $Count) { return $last }
    }
    return $last
}

# ── 여기서부터 화면에 쓰지 않는다 ────────────────────────────────────
$rc = [RemedyLab.Menu]::EnsureConsoleStdin()

$report = [ordered]@{
    schema      = "remedy-lab.verify-menu/2"
    console_rc  = $rc
    bin         = $Bin
    payload_dir = $PayloadDir
    probe       = $null
    steps       = @()
    verdict     = $false
}
$tr = New-Object System.Collections.Generic.List[string]

if ($rc -ne 0) {
    [System.IO.File]::WriteAllText($OutFile, ($report | ConvertTo-Json -Depth 8),
                                   (New-Object System.Text.UTF8Encoding($false)))
    exit 1
}

# ── 벤치 — 룰 규모 시험대 (`-Bench` · 목표 remedy_룰규모_장기운영 기준 S1) ─────────────
#
# 차례대로 띄운다 — 첫 화면에서 그만두기(서명 확인 N 개 · 화면 그리기) × 회수 · 빠른 검사 × 회수 · 정밀 검사 × 회수(검사
# 줄이 둘일 때) · 찾기. 화면은 파일로 받아 고르는 화면이 줄 입력 꼴이다(첫 화면 꼴은 호스트가 가상 콘솔로 잰다). 첫 빠른
# 검사가 이 기계의 첫 회차다. 칸의 뜻은 리눅스 짝(`linux/bench-scan-all.sh`)과 같다 — 요약 줄은 머리줄부터 첫 빈 줄까지 ·
# 요약 + 다음 할 일은 머리줄부터 `0. 메뉴로 돌아가기` 줄까지(없으면 다시 선 고르는 화면 앞까지 · 물음 줄은 stderr 라 세지
# 않는다) · 덮는 항목 수는 줄로 적힌 룰 + 수 줄('나머지 N개' · '항목 N개')의 N('빼 둔 항목 N개' 는 돌리지 않은 룰이라 세지
# 않는다 · 룰 줄은 두 칸 들임 + 줄표만 — 그 밑 네 칸 줄은 꼭 할 일, 룰이 많을 때 요약 끝의 두 칸 줄 `결과 폴더 : …` 은
# 줄표가 없다). 키는 기다리지 않고 넣는다(`-NoSettle`).
if ($Bench) {
    # **`$bench` 로 쓰지 않는다** — PowerShell 변수는 대소문자를 가리지 않아 [switch] 매개변수 `$Bench` 와 같은
    # 변수가 되고, 사전을 넣는 순간 형 변환에 실패한다(2026-11-16 첫 회차가 거기서 죽었다).
    $benchOut = [ordered]@{ runs = $BenchRuns; query = $BenchQuery; diag_on = [bool]$BenchDiag; prewalk_on = [bool]$BenchPrewalk }
    $home0 = Split-Path -Parent $Bin
    $headRe = '^(빠른 검사 결과|정밀 검사 결과|모두 검사한 결과) — 항목 (\d+)개'

    function Get-OutSize {
        $f = @(Get-ChildItem -LiteralPath (Join-Path $home0 "out") -Recurse -File -ErrorAction SilentlyContinue)
        [pscustomobject]@{ bytes = [long](($f | Measure-Object -Property Length -Sum).Sum); files = $f.Count }
    }

    # 룰마다 검사 시간의 내역 — 회차 로그(`state\logs` · 룰마다 하나)의 '검사 시간' 줄과 5초마다의 심장박동 줄. 걷기 ·
    # 읽기 · 해시 · 서명은 그 프로세스 안에서 쌓이는 계수라(`progress.rs`) 앞 룰과의 차가 그 룰의 몫이고, '그 밖' 은 검사
    # 시간에서 네 몫을 뺀 것(레지스트리 · 프로세스 · 서비스 · 내용 수집 · 평가)이다. 회차(프로세스 하나)마다 그 회차가 새로 연
    # 로그만 읽는다 — 앞 회차의 로그와 섞이지 않고, 룰이 많아도 앞의 몇 개로 잘리지 않는다.
    $timeRe = '검사 시간 ([\d.]+)초 · 걷기 ([\d.]+)초 · 읽기 ([\d.]+)초 \(([\d.]+) (B|KB|MB|GB) · (\d+)개\) · 해시 ([\d.]+)초 · 서명 ([\d.]+)초 \((\d+)개\)'
    # 심장박동은 단계 이름만 센다 — 그 줄의 폴더 · 항목 수는 프로세스 안에서 쌓이는 5초 표본이라 룰마다 가를 수 없다(앞
    # 룰의 꼬리와 다음 룰의 머리가 섞이고, 5초 안에 끝난 룰들의 항목이 다음 룰에 얹힌다). 걷는 나무의 크기는 진단의 다른
    # 프로세스 걷기가 정확히 센다.
    $beatRe = '검사 중 · (.+?) · 폴더 \d+개'
    $timingRows = New-Object System.Collections.Generic.List[string]
    # 칸은 엔진이 0.1초 · 0.1 MB 로 반올림한 누적의 차다 — 룰마다 ±0.1초, 누적이 1 GiB 를 넘은 뒤의 read_mb 는 빈다.
    $timingRows.Add("run`trule`ttotal_s`twalk_s`tread_s`tread_mb`tread_files`thash_s`tsign_s`tother_s`tbeats")

    function Get-LogNames {
        @(Get-ChildItem -LiteralPath (Join-Path $home0 "state\logs") -Filter *.log -ErrorAction SilentlyContinue |
          ForEach-Object { $_.Name })
    }

    function Get-RunTiming {
        param([string] $Label, [string[]] $Before)
        $newLogs = @(Get-ChildItem -LiteralPath (Join-Path $home0 "state\logs") -Filter *.log -ErrorAction SilentlyContinue |
                     Where-Object { $Before -notcontains $_.Name } | Sort-Object CreationTimeUtc, Name)
        $rows = @()
        $prevCum = $null
        foreach ($lf in $newLogs) {
            $ruleId = ""
            $tm = $null
            $beats = [ordered]@{}
            foreach ($x in [System.IO.File]::ReadAllLines($lf.FullName, [System.Text.Encoding]::UTF8)) {
                if (-not $ruleId -and $x -match '\(([a-z0-9-]+) [0-9]+\.[0-9]+\.[0-9]+\)') { $ruleId = $Matches[1] }
                if ($x -match $timeRe) {
                    $mbOf = switch ($Matches[5]) { "GB" { 1024.0 } "MB" { 1.0 } "KB" { 1.0 / 1024 } default { 1.0 / 1048576 } }
                    $tm = [ordered]@{ total = [double]$Matches[1]; walk = [double]$Matches[2]; read = [double]$Matches[3]
                                      mb = [double]$Matches[4] * $mbOf; files = [int]$Matches[6]; hash = [double]$Matches[7]
                                      sign = [double]$Matches[8]; unit = $Matches[5] }
                } elseif ($x -match $beatRe) {
                    $st = $Matches[1]
                    $beats[$st] = 1 + $(if ($beats.Contains($st)) { $beats[$st] } else { 0 })
                }
            }
            if (-not $tm) { continue }
            $d = [ordered]@{ rule = $ruleId; total = $tm.total }
            foreach ($k in @("walk", "read", "mb", "files", "hash", "sign")) {
                $d[$k] = $tm[$k] - $(if ($prevCum) { $prevCum[$k] } else { 0 })
            }
            # 엔진은 읽은 양이 1 GiB 를 넘으면 `x.x GB`(한 칸 102.4 MB)로 적는다 — 그 구간의 룰마다 MB 는 비운다(회차 합은
            # 마지막 누적이라 그대로 맞는다 · 파일 수는 늘 정확하다).
            if ($tm.unit -eq "GB" -or ($prevCum -and $prevCum.unit -eq "GB")) { $d.mb = $null }
            # 첫 인자를 0.0 으로 — 5.1 은 `Max(0, 4.4)` 에 정수판을 골라 4 로 반올림한다.
            $d.other = [math]::Max(0.0, $d.total - $d.walk - $d.read - $d.hash - $d.sign)
            $d.beats = (@($beats.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ", ")
            $rows += [pscustomobject]$d
            $prevCum = $tm
        }
        $agg = [ordered]@{ t_rules = $rows.Count }
        foreach ($k in @("total", "walk", "read", "hash", "sign")) {
            $agg["t_$k"] = [math]::Round([double](($rows | Measure-Object -Property $k -Sum).Sum), 1)
        }
        # 회차 합 — 누적의 차는 앞뒤가 상쇄되므로 마지막 누적 값이다(룰마다 칸을 비운 MB 도 여기서는 맞다). 그 밖은 룰마다
        # 0 아래를 잘라 더하지 않고 검사 시간 합에서 네 몫의 합을 뺀다(0.1초 반올림이 한쪽으로 쌓이지 않게).
        $agg.t_mb = $(if ($prevCum) { [math]::Round($prevCum.mb, 1) } else { 0 })
        $agg.t_other = [math]::Round([math]::Max(0.0, $agg.t_total - $agg.t_walk - $agg.t_read - $agg.t_hash - $agg.t_sign), 1)
        # 룰 종류(합성 룰의 머리 `b0001-` 를 뗀 id)마다 합한 시간 — 큰 셋.
        $byType = @{}
        foreach ($rw in $rows) {
            $ty = $rw.rule -replace '^b\d{4}-', ''
            if (-not $byType.ContainsKey($ty)) { $byType[$ty] = @{ n = 0; total = 0.0; walk = 0.0 } }
            $byType[$ty].n++
            $byType[$ty].total += $rw.total
            $byType[$ty].walk += $rw.walk
        }
        $agg.t_top = (@($byType.GetEnumerator() | Sort-Object { - $_.Value.total } | Select-Object -First 3 | ForEach-Object {
            "{0} x{1} {2:F1}s (walk {3:F1})" -f $_.Key, $_.Value.n, $_.Value.total, $_.Value.walk }) -join "; ")
        $slowest = @($rows | Sort-Object { - $_.total } | Select-Object -First 1)
        $agg.t_slow = $(if ($slowest.Count) {
            "{0} {1:F1}s (walk {2:F1} · read {3:F1} · other {4:F1} · beats {5})" -f $slowest[0].rule,
                $slowest[0].total, $slowest[0].walk, $slowest[0].read, $slowest[0].other, $slowest[0].beats
        } else { "" })
        # 룰마다의 줄 — 진단이면 모두, 아니면 회차마다 앞의 40개(룰 1,000개의 회차 여섯이면 6천 줄이다).
        $cap = $(if ($BenchDiag) { $rows.Count } else { 40 })
        foreach ($rw in @($rows | Select-Object -First $cap)) {
            $timingRows.Add(("{0}`t{1}`t{2:F1}`t{3:F1}`t{4:F1}`t{5:F1}`t{6}`t{7:F1}`t{8:F1}`t{9:F1}`t{10}" -f $Label,
                $rw.rule, $rw.total, $rw.walk, $rw.read, $rw.mb, $rw.files, $rw.hash, $rw.sign, $rw.other, $rw.beats))
        }
        $agg
    }

    # 진단 칸의 기계 계수 — 기계 전체의 물리 디스크 읽은 바이트 · 읽기 수(부팅부터 쌓인 원시 계수)와 Defender 엔진
    # (MsMpEng)의 CPU 초. CIM 이 보호 프로세스의 시간도 읽는다(.NET 의 Process 는 열지 못한다). 못 읽은 칸은 빈다.
    function Get-DiagCounters {
        $c = [ordered]@{ disk_read = $null; disk_reads = $null; mp_cpu = $null }
        try {
            $pd = Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction Stop
            $c.disk_read = [double]$pd.DiskReadBytesPersec
            $c.disk_reads = [double]$pd.DiskReadsPersec
        } catch { }
        try {
            $mpCpu = 0.0
            foreach ($mpp in @(Get-CimInstance Win32_Process -Filter "Name='MsMpEng.exe'" -ErrorAction Stop)) {
                $mpCpu += ([double]$mpp.KernelModeTime + [double]$mpp.UserModeTime) / 1e7
            }
            $c.mp_cpu = $mpCpu
        } catch { }
        $c
    }

    function Add-DiagDelta {
        param($One, $C0, $C1)
        if ($null -ne $C0.disk_read -and $null -ne $C1.disk_read) {
            $One.disk_read_mb = [math]::Round(($C1.disk_read - $C0.disk_read) / 1MB, 1)
            $One.disk_reads = [long]($C1.disk_reads - $C0.disk_reads)
        }
        if ($null -ne $C0.mp_cpu -and $null -ne $C1.mp_cpu) { $One.mp_cpu_s = [math]::Round($C1.mp_cpu - $C0.mp_cpu, 1) }
    }

    # 한 번 띄운다 — 시간 · 종료 코드 · 최대 작업 집합 · CPU · 화면 줄 · 그 회차가 남긴 결과 파일 · 룰마다 시간 내역(진단이면
    # 기계 계수의 차까지). 화면은 전사에 싣는다.
    function Invoke-BenchRun {
        param([string] $Label, [string[]] $Typed, [int] $LimitMs)
        $before = Get-OutSize
        $logsBefore = Get-LogNames
        $c0 = $(if ($BenchDiag) { Get-DiagCounters } else { $null })
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $br = Invoke-MenuRun -Lines $Typed -TimeoutMs $LimitMs -Peak -NoSettle
        $sw.Stop()
        $c1 = $(if ($BenchDiag) { Get-DiagCounters } else { $null })
        $after = Get-OutSize
        $screen = @($br.text -split "`r?`n")
        $tr.Add("=== bench $Label ===")
        $tr.Add($br.text.TrimEnd())
        $one = [ordered]@{
            secs = [math]::Round($sw.Elapsed.TotalSeconds, 1); exit = $br.exit; timed_out = $br.timed_out
            peak_ws_kib = [math]::Round($br.peak_ws / 1KB); lines = $screen.Count
            out_bytes = $after.bytes - $before.bytes; out_files = $after.files - $before.files
            cpu_s = $(if ($null -ne $br.cpu_s) { [math]::Round($br.cpu_s, 1) } else { $null })
        }
        if ($BenchDiag) { Add-DiagDelta -One $one -C0 $c0 -C1 $c1 }
        $rt = Get-RunTiming -Label $Label -Before $logsBefore
        foreach ($k in $rt.Keys) { $one[$k] = $rt[$k] }
        [pscustomobject]@{ one = $one; screen = $screen }
    }

    # 꾸러미 룰이 걷는 루트(`scan_roots` · 디스크 전체 · 레지스트리 · 별표 루트 빼고) — `%ALLUSERPROFILES%` 는 C:\Users 아래
    # 폴더마다로 편다. 있는 폴더만 · 다른 루트 안에 든 것은 뺀다(미리 걷기로는 이미 데워진다).
    function Get-WalkRoots {
        $profileDirs = @(Get-ChildItem -LiteralPath "C:\Users" -Directory -Force -ErrorAction SilentlyContinue |
                         Where-Object { -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) } |
                         ForEach-Object { $_.FullName })
        $found = New-Object System.Collections.Generic.List[string]
        foreach ($py in @(Get-ChildItem -LiteralPath (Join-Path $home0 "plugins") -Directory -ErrorAction SilentlyContinue |
                          ForEach-Object { Join-Path $_.FullName "plugin.yaml" } | Where-Object { Test-Path -LiteralPath $_ })) {
            $inRoots = $false
            foreach ($yl in [System.IO.File]::ReadAllLines($py, [System.Text.Encoding]::UTF8)) {
                if ($yl -match '^scan_roots:\s*(#.*)?$') { $inRoots = $true; continue }
                if (-not $inRoots) { continue }
                if ($yl -match '^[A-Za-z_]') { break }
                $rootText = $null
                if ($yl -match "^\s+-\s+'([^']+)'") { $rootText = $Matches[1] }
                # 큰따옴표 YAML 은 `\\` 가 역슬래시 하나다 — 풀지 않으면 같은 폴더가 다른 루트로 선다.
                elseif ($yl -match '^\s+-\s+"([^"]+)"') { $rootText = $Matches[1] -replace '\\\\', '\' }
                elseif ($yl -match '^\s+-\s+([^\s#]+)') { $rootText = $Matches[1] }
                if (-not $rootText -or $rootText -match '%FIXED_DISKS%|^HK|[*?]') { continue }
                $expanded = @()
                if ($rootText -match '%ALLUSERPROFILES%') {
                    foreach ($pdir in $profileDirs) { $expanded += $rootText.Replace('%ALLUSERPROFILES%', $pdir) }
                } else {
                    $expanded += [Environment]::ExpandEnvironmentVariables($rootText)
                }
                foreach ($ex in $expanded) {
                    if ($ex -notmatch '%' -and (Test-Path -LiteralPath $ex -PathType Container)) { $found.Add($ex.TrimEnd('\')) }
                }
            }
        }
        $kept = New-Object System.Collections.Generic.List[string]
        foreach ($u in @($found | Sort-Object -Unique | Sort-Object Length)) {
            $inside = $false
            foreach ($kr in $kept) { if ($u.StartsWith($kr + '\', [System.StringComparison]::OrdinalIgnoreCase)) { $inside = $true; break } }
            if (-not $inside) { $kept.Add($u) }
        }
        @($kept)
    }

    # 다른 프로세스(이 셸)로 루트를 걷는다 — 폴더를 하나씩 열어 항목을 세고 재파스 지점(정션 · 링크)은 따라가지 않는다(엔진의
    # 걷기와 같은 꼴). 열지 못한 폴더는 따로 센다. 시간과 그동안의 기계 계수 차를 남긴다.
    function Measure-NativeWalk {
        param([string[]] $Roots)
        if (-not ("RemedyLab.Walk" -as [type])) {
            Add-Type -TypeDefinition @'
namespace RemedyLab {
    public static class Walk {
        public static long[] Count(string root) {
            long entries = 0, dirs = 0, denied = 0;
            var todo = new System.Collections.Generic.Stack<string>();
            todo.Push(root);
            while (todo.Count > 0) {
                string d = todo.Pop();
                dirs++;
                try {
                    foreach (var fi in new System.IO.DirectoryInfo(d).EnumerateFileSystemInfos()) {
                        entries++;
                        var a = fi.Attributes;
                        if ((a & System.IO.FileAttributes.Directory) != 0 && (a & System.IO.FileAttributes.ReparsePoint) == 0) {
                            todo.Push(fi.FullName);
                        }
                    }
                } catch (System.Exception) { denied++; }
            }
            return new long[] { entries, dirs, denied };
        }
    }
}
'@
        }
        $c0 = $(if ($BenchDiag) { Get-DiagCounters } else { $null })
        $sum = @(0L, 0L, 0L)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        foreach ($rt in $Roots) {
            $cnt = [RemedyLab.Walk]::Count($rt)
            for ($i = 0; $i -lt 3; $i++) { $sum[$i] += $cnt[$i] }
        }
        $sw.Stop()
        $w = [ordered]@{ secs = [math]::Round($sw.Elapsed.TotalSeconds, 1); entries = $sum[0]; dirs = $sum[1]
                         denied = $sum[2]; roots = @($Roots).Count }
        if ($BenchDiag) { Add-DiagDelta -One $w -C0 $c0 -C1 (Get-DiagCounters) }
        $w
    }

    # 진단 — 기계의 처음 상태(이 회차들보다 앞) · 걷는 루트 · 미리 걷기.
    $walkRoots = @()
    if ($BenchDiag -or $BenchPrewalk) {
        $machine = [ordered]@{}
        try {
            $osInfo = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $machine.uptime_s = [int]((Get-Date) - $osInfo.LastBootUpTime).TotalSeconds
            $machine.ram_gb = [math]::Round([double]$osInfo.TotalVisibleMemorySize / 1MB, 1)
        } catch { }
        try { $machine.cpus = [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).NumberOfLogicalProcessors } catch { }
        try {
            $cDisk = Get-Disk -Number (Get-Partition -DriveLetter C -ErrorAction Stop).DiskNumber -ErrorAction Stop
            $machine.disk = "{0} {1} {2}GB" -f $cDisk.FriendlyName, $cDisk.BusType, [math]::Round($cDisk.Size / 1GB)
        } catch { }
        try {
            $mpStatus = Get-MpComputerStatus -ErrorAction Stop
            $machine.mp_realtime = [bool]$mpStatus.RealTimeProtectionEnabled
            $machine.mp_mode = "$($mpStatus.AMRunningMode)"
        } catch { $machine.mp_realtime = "unknown" }
        try { $machine.mp_exclusions = (@((Get-MpPreference -ErrorAction Stop).ExclusionPath) -join ";") } catch { }
        $benchOut.machine = $machine
        $walkRoots = Get-WalkRoots
        $benchOut.walk_roots = ($walkRoots -join ";")
        if ($BenchPrewalk) { $benchOut.prewalk = Measure-NativeWalk -Roots $walkRoots }
    }

    # 검사 회차의 요약 칸 — 머리줄의 항목 수 · 덮는 항목 수 · 줄로 적힌 룰 · 요약 줄 · 요약 + 다음 할 일 줄.
    function Add-ScanStats {
        param($One, [string[]] $Screen)
        foreach ($k in @("items", "covered", "listed", "summary_lines", "after_lines")) { $One[$k] = 0 }
        $at = -1
        for ($i = 0; $i -lt $Screen.Count; $i++) { if ($Screen[$i] -match $headRe) { $at = $i; break } }
        if ($at -lt 0) { return }
        $One.items = [int]([regex]::Match($Screen[$at], $headRe).Groups[2].Value)
        $n = 0
        $rest = 0
        $sumLines = 1
        for ($i = $at + 1; $i -lt $Screen.Count; $i++) {
            if ($Screen[$i] -match '^\s*$') { break }
            $sumLines++
            if ($Screen[$i] -match '^\s\s빼 둔 항목 \d+개 (—|-) ') { continue }
            if ($Screen[$i] -match '^\s\s(나머지|항목) (\d+)개 (—|-) ') { $rest = [int]$Matches[2]; continue }
            if ($Screen[$i] -match '^\s\s\S.* (—|-) ') { $n++ }
        }
        $One.covered = $n + $rest
        $One.listed = $n
        $One.summary_lines = $sumLines
        # 화면은 stdout 다음에 stderr 를 이어 붙인 글자다 — 끝을 stdout 에 있는 표지로 잡는다(물음 줄은 stderr).
        $c = 0
        for ($i = $at; $i -lt $Screen.Count; $i++) {
            if ($c -gt 0 -and $Screen[$i] -match '^(ESTsecurity |무엇을 검사할까요)') { break }
            if ($Screen[$i] -match '번호를 고르십시오|Enter 를 누르면') { continue }
            $c++
            if ($Screen[$i] -match '^\s+0\. 메뉴로 돌아가기') { break }
        }
        $One.after_lines = $c
    }

    # 0 = 고르는 화면에서 그만두기 — 서명 확인 N 개 · 화면 그리기까지의 시간이다.
    $starts = @()
    $first = @()
    for ($r = 1; $r -le $BenchRuns; $r++) {
        $x = Invoke-BenchRun -Label "start-$r" -Typed @("0") -LimitMs 600000
        $starts += $x.one
        if ($r -eq 1) { $first = $x.screen }
    }
    $benchOut.start = $starts
    $two = @($first | Where-Object { $_ -match '^\s+2\. 정밀 검사 ' }).Count -gt 0
    $benchOut.scan_lines = $(if ($two) { 2 } else { 1 })
    $benchOut.menu_rows = @($first | Where-Object { $_ -match '^\s+\d+\.\s' }).Count
    # 검사마다 기대하는 항목 수 — 고르는 화면의 그 검사 줄에 적힌 수(판정이 요약 머리줄의 수와 견준다).
    $benchOut.expect_quick = 0
    $benchOut.expect_full = 0
    foreach ($l in $first) {
        if ($l -match '^\s+1\. (빠른 검사 \(권장 · 항목 (\d+)개|(\d+)개 모두 검사만 하기)') {
            $benchOut.expect_quick = [int]("$($Matches[2])$($Matches[3])")
        }
        if ($l -match '^\s+2\. 정밀 검사 \(항목 (\d+)개') { $benchOut.expect_full = [int]$Matches[1] }
    }
    # 1 = 빠른 검사(검사 줄이 하나면 모두 검사만) · 2 = 정밀 검사 · 빈 줄 = 작업 뒤 화면에서 돌아가기 · 0 = 그만두기.
    foreach ($kind in @([pscustomobject]@{ name = "quick"; key = "1" }, [pscustomobject]@{ name = "full"; key = "2" })) {
        if ($kind.name -eq "full" -and -not $two) { continue }
        $list = @()
        for ($r = 1; $r -le $BenchRuns; $r++) {
            $x = Invoke-BenchRun -Label "$($kind.name)-$r" -Typed @($kind.key, "", "0") -LimitMs 7200000
            Add-ScanStats -One $x.one -Screen $x.screen
            $list += $x.one
        }
        $benchOut[$kind.name] = $list
    }

    # 찾기 — 묶음 · 찾기 화면이면 낱말로 찾아 결과의 마지막 항목을, 목록 화면이면 마지막 번호를 고른다. 키 수 = 친 글자 +
    # Enter. 찾기 결과는 쪽 없이 한 목록이다(머리줄 '찾은 항목 — m개' · guided.rs 의 pick_from). 머리줄이 '… m개 가운데
    # a~b' 이면(쪽을 넘기는 옛 엔진) 쪽마다 20개이고 앞쪽들은 꽉 차 '다음 쪽 보기' 가 21 번이다. ok 는 고른 화면의 이름이
    # 마지막 목록의 마지막 항목과 같아야(한 목록이면 항목 수도 m 이어야) 참이다 — 아무 동작 화면이나 받으면 셈이 틀려도
    # 통과했다. 찾은 수를 읽지 못하면 키 수를 적지 않고(전에는 0 이 남아 통과처럼 보였다) 거짓이며, 판정도 실패한다.
    $find = [ordered]@{ screen = "list"; keys = $null; ok = $false; matches = $null; pages = $null }
    $sno = ""
    foreach ($l in $first) { if ($l -match '^\s+(\d+)\. 이름 · 제품 · CVE 로 찾기') { $sno = $Matches[1]; break } }
    $x = $null
    if (-not $sno) {
        $last = ""
        foreach ($l in $first) { if ($l -match '^\s+(\d+)\.\s' -and $Matches[1] -ne "0") { $last = $Matches[1] } }
        $find.keys = $last.Length + 1
        $x = Invoke-BenchRun -Label "find" -Typed @($last, "0", "0") -LimitMs 600000
    } else {
        $find.screen = "search"
        $probe = Invoke-BenchRun -Label "find-probe" -Typed @($sno, $BenchQuery, "0", "0") -LimitMs 600000
        $m = 0
        $paged = $false
        foreach ($l in $probe.screen) {
            if ($l -match '^\s*찾은 항목 — (\d+)개') { $m = [int]$Matches[1]; $paged = $l -match ' 가운데 '; break }
        }
        $find.matches = $m
        if ($m -gt 0) {
            $pages = $(if ($paged) { [int][math]::Floor(($m + 19) / 20) } else { 1 })
            $pos = $m - 20 * ($pages - 1)
            $seq = @($sno, $BenchQuery)
            $keyCount = $sno.Length + 1 + $BenchQuery.Length + 1
            for ($p = 1; $p -lt $pages; $p++) { $seq += "21"; $keyCount += 3 }
            $seq += "$pos"
            $keyCount += ("$pos").Length + 1
            $find.pages = $pages
            $find.keys = $keyCount
            $x = Invoke-BenchRun -Label "find" -Typed ($seq + @("0", "0", "0")) -LimitMs 600000
        }
    }
    if ($x -and $find.screen -eq "search") {
        # 마지막 머리줄 뒤의 항목 줄(다음 쪽 · 돌아가기 줄 빼고) — 그 수와 마지막 줄. 고른 화면 머리에는 꼬리표([네트워크
        # 사용] 등)가 없어 '같거나 그 이름 + 꼬리표' 로 견준다(앞머리만 보면 #28 이 #286 과 맞는다).
        $n = 0
        $want = ""
        $got = ""
        foreach ($l in $x.screen) {
            if ($l -match '^\s*찾은 항목 — \d+개') { $n = 0; continue }
            if ($l -match '^(.*) — 무엇을 할까요\?$') { $got = $Matches[1]; break }
            if ($l -notmatch '^\s+\d+\. (다음 쪽 보기|돌아가기)$' -and $l -match '^\s+\d+\. (.*)$') { $n++; $want = $Matches[1] }
        }
        $find.ok = [bool]$got -and ($pages -gt 1 -or $n -eq $m) -and ($want -eq $got -or $want.StartsWith("$got ["))
    } elseif ($x) {
        $find.ok = @($x.screen | Where-Object { $_ -match '^\s+1\. (검사만 하기|원격 점검하기) ' }).Count -gt 0
    }
    $benchOut.find = $find
    foreach ($d in @("out", "state")) {
        $files = @(Get-ChildItem -LiteralPath (Join-Path $home0 $d) -Recurse -File -ErrorAction SilentlyContinue)
        $benchOut["${d}_bytes"] = [long](($files | Measure-Object -Property Length -Sum).Sum)
    }
    $benchOut.out_dirs = @(Get-ChildItem -LiteralPath (Join-Path $home0 "out") -Directory -ErrorAction SilentlyContinue).Count
    # 진단 — 같은 루트를 다른 프로세스로 데운 채 다시 걷는다(엔진의 데워진 걷기와 견준다).
    if ($BenchDiag) { $benchOut.postwalk = Measure-NativeWalk -Roots $walkRoots }
    # 룰마다 검사 시간의 내역(회차마다 `Get-RunTiming` 이 모은 줄 · 탭으로 가른 표). VM 을 되돌린 직후나 새 러너의 첫 회차가
    # 왜 느린지를 룰 · 단계로 가른다(목표 remedy_기본검사_룰관리 기준 3 · remedy_룰규모_장기운영 차례 2).
    $benchOut.timing = @($timingRows)
    $tr.Add("=== bench timing ===")
    foreach ($x in $timingRows) { $tr.Add($x) }
    $report.bench = $benchOut
    # 끝까지 돌았는가 — 검사 회차가 모두 시한 안에 0 · 2 · 6 으로 끝나고, 요약 머리줄의 항목 수가 고르는 화면의 그 검사
    # 줄 수와 같으며(0 이 아니다 — 머리줄을 못 찾으면 실패), 요약이 그 항목 전부를 덮고, 찾기가 마지막 항목을 골랐다(위
    # find — 셈이 화면과 어긋나면 찾기 키가 틀린 값이 된다).
    $allDone = (@($benchOut.quick | Where-Object { $_ }).Count -gt 0) -and [bool]$find.ok
    foreach ($kind in @("quick", "full")) {
        $want = $benchOut["expect_$kind"]
        foreach ($one in @($benchOut[$kind] | Where-Object { $_ })) {
            if ($one.timed_out -or -not (@(0, 2, 6) -contains [int]$one.exit) -or $one.items -le 0 -or
                $one.items -ne $want -or $one.covered -ne $one.items) { $allDone = $false }
        }
    }
    $report.verdict = $allDone
    $dir = Split-Path -Parent $OutFile
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($OutFile, ($report | ConvertTo-Json -Depth 8),
                                   (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($TranscriptFile, ($tr -join "`r`n"),
                                   (New-Object System.Text.UTF8Encoding($false)))
    exit 0
}

# ── 0. 메뉴가 뜨는가 · 몇 줄인가 ─────────────────────────────────────
#
# `0` 은 그만두기이고 그 갈래의 종료 코드는 **0** 이다 (결정 8 · 2026-10-30).
#
# **빈 줄 없이 `0` 만 보낸다** (2026-11-05 · 목표 remedy_제품화 기준 4). 그만두기는
# 창을 붙잡지 않는다 — 끝내기를 고른 것이다. 붙잡으면 Enter 를 기다리다 시간이 다
# 되므로, **시간 초과가 없는 것이 곧 붙잡지 않았다는 증거**다.
# 전에는 2(발견·미치료)였다 — `NothingUsable`(도구가 검사하지 못했다)과 같은
# 결로 묶여 있었는데, 여기는 **사람이** 검사하지 않기로 한 것이고 화면이 그렇게
# 말한다. 치료 승인을 거절한 자리는 이 갈래가 아니라 `approved()` 를 지나 2 다.
#
# **룰이 여럿이면 고르는 화면부터 선다** — `$Pick` 의 이름이 든 줄을 거기서 읽어 `$Lead` 로 쓴다.
# 그 화면의 `0` 은 그만두기라 아무것도 돌지 않는다.
$chooser = $null
$chooserText = ""
if ($Pick -and $Lead.Count -eq 0) {
    $cprobe = Invoke-MenuRun -Lines @("0") -TimeoutMs 30000
    # 고르는 화면의 머리줄 — 코어 1.22.0 부터 *무엇을 검사할까요? (검사 항목 N개)* 다(전에는 *검사 항목 N개를 찾았습니다*).
    if ($cprobe.text -match "검사 항목 (\d+)개\)") {
        $chooserText = $cprobe.text
        $chooser = [ordered]@{ count = [int]$Matches[1]; pick = $Pick; number = 0; exit = $cprobe.exit }
        foreach ($line in ($cprobe.text -split "`r?`n")) {
            if ($line -match '^\s\s(\d+)\.\s+(.+?)\s*$' -and $Matches[2] -like "*$Pick*") {
                $chooser.number = [int]$Matches[1]
                break
            }
        }
        # 못 찾으면 여기서 멈춘다 — 그대로 가면 작업 메뉴의 번호가 고르는 화면에 들어가 다른
        # 룰(또는 모두 검사만)을 돌린다.
        if ($chooser.number -le 0) {
            $report.chooser = $chooser
            $report.error = "고르는 화면에 '$Pick' 이 든 줄이 없다"
            [System.IO.File]::WriteAllText($OutFile, ($report | ConvertTo-Json -Depth 8),
                                           (New-Object System.Text.UTF8Encoding($false)))
            exit 1
        }
        $Lead = @("$($chooser.number)")
        $tr.Add("=== 고르는 화면 — 룰 $($chooser.count)개 · '$Pick' 은 $($chooser.number)번 (그만두기로 끝냈다) ===")
        $tr.Add($cprobe.text.TrimEnd())
        $tr.Add("")
    }
}
$report.chooser = $chooser

# ── 원격 점검 — 네트워크 점검 룰이 든 꾸러미에서만 (코어 1.4.0) ──────────────────
#
# 고르는 화면에서 꾸러미의 `network: url` 룰 이름(name.ko)에 *네트워크 사용* 이 붙은 줄을 읽어 고르고, 작업 메뉴의
# 1 번(원격 점검하기)을 누른다. 첫 `[네트워크 사용]` 줄을 고르지 않는다 — 원격 룰이 둘이면 새로 추가된 쪽이 맨 위에 선다.
# 본체는 통신하지 않는다 — 그렇다고 알린 뒤 서명을 확인한 `remedy-net` 을 띄우고, 약관 동의와 주소는
# 그 프로그램이 같은 콘솔에서 묻는다. 주소는 이 기계의 닫힌 포트다(밖으로 나가는 요청이 없다) —
# 연결이 거부되어 *확인 필요*(6)로 끝나는 것이 정상이다. 기계를 바꾸지 않으므로 다른 작업보다 먼저 돈다.
$report.network = $null
if ($chooserText -and (($Keys.Count -eq 0) -or ($Keys -contains "원격 점검"))) {
    $urlNames = @(Get-NetRuleNames -Kind "url")
    $nno = 0
    $nname = ""
    foreach ($line in ($chooserText -split "`r?`n")) {
        # 꼬리표 뒤에 다른 꼬리표가 더 붙을 수 있다 — 새로 추가된 항목이면 *[11월 25일 추가]*(코어 1.25.0).
        if ($line -match '^\s\s(\d+)\.\s+(.+?) \[네트워크 사용\](?: \[[^\]]+\])*\s*$' -and $urlNames -contains $Matches[2]) {
            $nno = [int]$Matches[1]
            $nname = $Matches[2]
            break
        }
    }
    if ($nno -gt 0) {
        # 룰 번호 · 1 = 원격 점검하기 · y = 약관 동의 · 주소 · 빈 줄 = 주소 끝 · 빈 줄 = 작업 뒤의 멈춤 ·
        # 0 = 고르는 화면에서 그만두기.
        $nlines = @("$nno", "1", "y", "http://127.0.0.1:9/", "", "", "0")
        $nr = Invoke-MenuRun -Lines $nlines -TimeoutMs 120000
        $nt = $nr.text
        $told = $nt.IndexOf("이 점검은 네트워크를 씁니다")
        $terms = $nt.IndexOf("이용 조건")
        $net = [ordered]@{
            name = $nname; number = $nno; lines = $nlines; exit = $nr.exit; expect = 6; timed_out = $nr.timed_out
            # 작업 메뉴의 1 번이 원격 점검이고, 네트워크를 쓴다는 것이 그 줄에 적혀 있다.
            menu_line = [bool]($nt -match '  1\. 원격 점검하기 \(remedy-net 을 실행해 네트워크를 씁니다\)')
            # 띄우기 전에 알린다 — 알림이 약관(동반 프로그램의 첫 출력)보다 앞이다.
            told_first = ($told -ge 0) -and ($terms -gt $told)
            launched = [bool]($nt -match "remedy-net 을 실행해 맡깁니다")
            asked = $nt.Contains("주소 1: ")
            result = [bool]($nt -match "확인이 필요합니다\.")
            saved = [bool]($nt -match "결과 파일: \S*remedy-net-url-\S+\.json")
            back_menu = [bool]($nt -match $BackDone)
            ok = $false
        }
        $net.ok = (-not $net.timed_out) -and ($net.exit -eq 6) -and $net.menu_line -and $net.told_first -and
                  $net.launched -and $net.asked -and $net.result -and $net.saved -and $net.back_menu
        $report.network = $net
        $tr.Add("=== 원격 점검 — 고르는 화면 $nno 번 ($nname) · 닫힌 포트 127.0.0.1:9 ===")
        $tr.Add($nt.TrimEnd())
        $tr.Add("")
    }
    # 원격 키 교환 점검 — 꾸러미에 `network: kex` 룰이 있을 때만(코어 1.33.0). 그 룰 이름의 줄로 같은 차례를 누른다 —
    # 주소는 같은 닫힌 포트를 TLS 의 `호스트:포트` 꼴로 적는다(kex 는 http:// 를 받지 않는다). 연결이 거부되어
    # *다 보지 못해*(6)로 끝나는 것이 정상이다. 룰이 있는데 그 줄을 찾지 못해도 결과에 남긴다 — 호스트가 실패로 센다.
    $kexNames = @(Get-NetRuleNames -Kind "kex")
    if ($kexNames.Count -gt 0) {
        $kno = 0
        $kname = ""
        foreach ($line in ($chooserText -split "`r?`n")) {
            if ($line -match '^\s\s(\d+)\.\s+(.+?) \[네트워크 사용\](?: \[[^\]]+\])*\s*$' -and $kexNames -contains $Matches[2]) {
                $kno = [int]$Matches[1]
                $kname = $Matches[2]
                break
            }
        }
        $kex = [ordered]@{ name = $kname; number = $kno; rules = $kexNames.Count; ok = $false }
        if ($kno -gt 0) {
            # 룰 번호 · 1 = 원격 점검하기 · y = 약관 동의 · 주소 · 빈 줄 = 주소 끝 · 빈 줄 = 작업 뒤의 멈춤 ·
            # 0 = 고르는 화면에서 그만두기.
            $klines = @("$kno", "1", "y", "127.0.0.1:9", "", "", "0")
            $kr = Invoke-MenuRun -Lines $klines -TimeoutMs 120000
            $kt = $kr.text
            $kex = [ordered]@{
                name = $kname; number = $kno; lines = $klines; exit = $kr.exit; expect = 6; timed_out = $kr.timed_out
                incomplete = [bool]($kt -match "다 보지 못해")
                saved = [bool]($kt -match "결과 파일: \S*remedy-net-kex-\S+\.json")
                back_menu = [bool]($kt -match $BackDone)
                ok = $false
            }
            $kex.ok = (-not $kex.timed_out) -and ($kex.exit -eq 6) -and $kex.incomplete -and $kex.saved -and $kex.back_menu
            $tr.Add("=== 원격 점검(kex) — 고르는 화면 $kno 번 ($kname) · 닫힌 포트 127.0.0.1:9 ===")
            $tr.Add($kt.TrimEnd())
            $tr.Add("")
        }
        $report.network_kex = $kex
    }
}
# 작업 뒤 다시 서는 첫 화면 — 룰이 하나면 작업 메뉴, 여럿이면 고르는 화면이다(`$Lead` 가 그 표지).
$BackHead = $(if ($Lead.Count -gt 0) { "무엇을 검사할까요" } else { "무엇을 할까요" })
# 작업 메뉴에서 끝내는 줄 — 고르는 화면에서 들어왔으면 그 메뉴의 `0` 은 **고르는 화면으로 돌아가기**다(코어 1.22.0 ·
# 목표 remedy_시연전_안정화 A1). 그만두려면 고르는 화면에서 `0` 을 한 번 더 친다.
$Quit = $(if ($Lead.Count -gt 0) { @("0", "0") } else { @("0") })
$probe = Invoke-MenuRun -Lines (@() + $Lead + $Quit) -TimeoutMs 30000
$pmap = Get-MenuMap -Text $probe.text
# 더 보기 — 첫 화면의 마지막 줄을 눌러 열고, `0` 으로 돌아와 `0` 으로 그만둔다. 룰이 여럿이어도
# 더 보기의 `0` 은 **같은 룰의 작업 메뉴**로 돌아온다 — 고르는 화면이 아니다(2026-11-09 실측: 룰
# 넷인 꾸러미에서 고르는 화면의 번호를 한 번 더 넣었더니 작업 메뉴가 그것을 *검사만 하기* 로 받았다).
$authorNo = Find-MenuNumber -Map $pmap -Needle $AuthorLine
$aprobe = $null
$atext = ""
if ($authorNo -gt 0) {
    $aprobe = Invoke-MenuRun -Lines (@() + $Lead + @("$authorNo", "0") + $Quit) -TimeoutMs 30000
    $atext = Get-AuthorText -Text $aprobe.text
}
$amap = Get-MenuMap -Text $atext
$report.probe = [ordered]@{
    exit        = $probe.exit
    timed_out   = $probe.timed_out
    shown       = [bool]($probe.text -match "무엇을 할까요")
    item_count  = @($pmap.Keys | Where-Object { $pmap[$_] -gt 0 }).Count
    off_count   = @(($probe.text -split "`r?`n") | Where-Object { $_ -match $OffRow }).Count
    # 첫 화면의 마지막 줄이 더 보기를 연다 — 그 화면의 줄 수와 그 화면에서 돌아온 끝 코드.
    author_no    = $authorNo
    author_items = @($amap.Keys | Where-Object { $amap[$_] -gt 0 }).Count
    author_off   = @(($atext -split "`r?`n") | Where-Object { $_ -match $OffRow }).Count
    author_exit  = $(if ($null -ne $aprobe) { $aprobe.exit } else { $null })
    author_back  = $(if ($null -ne $aprobe) { [regex]::Matches($aprobe.text, "무엇을 할까요").Count -ge 2 } else { $false })
    held_window = ([bool]$probe.timed_out -or [bool]($probe.text -match "Enter 를 누르십시오"))
    nothing     = [bool]($probe.text -match "아무것도 하지 않았습니다")
    labels      = @($pmap.Keys)
    author_labels = @($amap.Keys)
}
$tr.Add("=== 0. 인자 없이 띄웠다 — 메뉴 (그만두기로 끝냈다) ===")
$tr.Add($probe.text.TrimEnd())
if ($null -ne $aprobe) {
    $tr.Add("")
    $tr.Add("=== 0-1. 더 보기 — 기록 · 프로그램 · 룰 작성자 · 운영자 (돌아와 그만두기) ===")
    $tr.Add($aprobe.text.TrimEnd())
}

# ── 작업 열일곱 · 목록이 있으면 스물하나 ────────────────────────────────
#
# 차례가 뜻을 만든다. 탐지가 `out\plan.json` 을 남겨 치료의 고를 거리가 되고,
# 치료가 회차를 만들어 신고·복원의 고를 거리가 된다. 복원이 감염을 되살리므로
# 마지막 탐지+치료가 할 일이 있다.
#
# `sub` 는 두 번째 화면(어느 회차 · 어느 파일)에서 누를 번호다. 이 흐름에서는
# 후보가 하나뿐이라 `1` 이고, 그 "하나뿐" 을 화면에서 다시 확인한다.
$steps = @(
    [ordered]@{ key = "탐지";      needle = "검사만 하기";            sub = $null; approve = $false; expect = 2; timeout = 300000 }
    [ordered]@{ key = "치료";      needle = "승인한 계획을 수행하기"; sub = "1";   approve = $true;  expect = 1; timeout = 300000 }
    [ordered]@{ key = "신고";      needle = "신고에 붙일 것 모으기";  sub = "1";   approve = $false; expect = 0; timeout = 300000 }
    [ordered]@{ key = "복원";      needle = "치료 전으로 복원하기";   sub = "1";   approve = $true;  expect = 0; timeout = 300000 }
    [ordered]@{ key = "탐지+치료"; needle = "검사하고 치료하기";      sub = $null; approve = $true;  expect = 1; timeout = 600000 }
    # 아래는 목표 remedy_제품화 기준 5(b) — **메뉴에서 고를 수 있는 나머지도 진짜 콘솔에서
    # 끝까지 돈다.** 치료가 끝난 깨끗한 기계에서 돌므로 기대 코드는 그 상태의 값이다.
    # `sub = "last"` 는 후보 목록을 먼저 읽고 **가장 새 파일**을 고른다 — 검사 · 검사+치료도
    # 같은 종류의 파일(artifacts · scan)을 회차 폴더에 남겨, '1' 은 감염 때의 것이다.
    [ordered]@{ key = "유지 확인";      needle = "치료가 유지됐는지 다시 보기";        sub = $null;  approve = $false; expect = 0; timeout = 300000 }
    [ordered]@{ key = "되돌릴 것 보기"; needle = "복원할 수 있는 치료 기록 보기";      sub = $null;  approve = $false; expect = 0; timeout = 60000 }
    [ordered]@{ key = "자체 점검";      needle = "프로그램 자체 점검";                 sub = $null;  approve = $false; expect = 0; timeout = 120000 }
    [ordered]@{ key = "판 보기";        needle = "버전 보기";                          sub = $null;  approve = $false; expect = 0; timeout = 60000 }
    [ordered]@{ key = "쓰는 법";        needle = "명령줄 사용법";                      sub = $null;  approve = $false; expect = 0; timeout = 60000 }
    [ordered]@{ key = "모든 명령";      needle = "모든 명령과 옵션";                   sub = $null;  approve = $false; expect = 0; timeout = 60000 }
    [ordered]@{ key = "번들 확인";      needle = "룰 서명 확인";                       sub = $null;  approve = $false; expect = 0; timeout = 60000 }
    [ordered]@{ key = "룰 검사";        needle = "룰 검사";                            sub = $null;  approve = $false; expect = 0; timeout = 120000 }
    [ordered]@{ key = "수집";           needle = "수집만 하기";                        sub = $null;  approve = $false; expect = 0; timeout = 300000 }
    [ordered]@{ key = "평가";           needle = "수집 결과를 평가하기";               sub = "last"; approve = $false; expect = 0; timeout = 300000 }
    [ordered]@{ key = "계획";           needle = "평가 결과로 계획 세우기";            sub = "last"; approve = $false; expect = 0; timeout = 300000 }
    # 기준 5(b) 의 나머지 다섯(2026-11-06). 이어 하기는 바로 앞에서 끊은 회차를 **그 id 로**
    # 고른다(`before = interrupt` 가 세우고 `id:` 가 고른다) — 회차가 여럿이라 번호를 짐작하지
    # 않는다. 남은 대상이 0 이어야 끝까지 돈 것이다. **이어 하기는 계획을 다시 보이고 승인을
    # 묻는다** — 승인 없이 넣었더니 빈 줄이 거절이 되어 아무것도 하지 않았다(2026-11-06 첫 회차).
    [ordered]@{ key = "이어 하기"; needle = "중단된 작업 이어서 하기"; sub = "id:"; approve = $true; expect = 1; timeout = 300000; before = "interrupt" }
)
# 목록 넷 — 호스트가 일회용 키로 서명한 목록을 둔 회차에서만. 후보 파일이 둘이라 이름으로
# 고른다. 내용은 이 기계에 없는 해시 · 쓰지 않는 플러그인이라 반입해도 뒤의 작업을 바꾸지 않는다.
if ($Lists) {
    $steps += @(
        [ordered]@{ key = "허용 목록 확인"; needle = "조직 허용 목록 확인"; sub = "id:menu-allowlist.signed";   approve = $false; expect = 0; timeout = 60000 }
        [ordered]@{ key = "허용 목록 반입"; needle = "조직 허용 목록 반입"; sub = "id:menu-allowlist.signed";   approve = $false; expect = 0; timeout = 60000 }
        [ordered]@{ key = "폐기 목록 확인"; needle = "폐기 목록 확인";      sub = "id:menu-revocations.signed"; approve = $false; expect = 0; timeout = 60000 }
        [ordered]@{ key = "폐기 목록 반입"; needle = "폐기 목록 반입";      sub = "id:menu-revocations.signed"; approve = $false; expect = 0; timeout = 60000 }
    )
}

# **중간에 죽어도 거기까지는 쓴다.** 2026-10-29 의 첫 회차가 다섯 작업을 전부
# 돌린 뒤 보고서 한 줄에서 죽어 **진단 정보를 통째로 잃었다** — 호스트는
# *"인수 형식이 일치하지 않습니다"* 한 줄만 받았다. 그래서 고리를 감싸고 사유를
# 결과에 담는다.
if ($Keys.Count -gt 0) { $steps = @($steps | Where-Object { $Keys -contains $_.key }) }

$results = New-Object System.Collections.Generic.List[object]
$failure = $null
# 모두 검사만 · 찾기만 하는 룰의 메뉴 — 실험 룰을 받은 회차에서만(`$Keys` 로 좁힐 때는 그 이름으로).
# 찾은 것 모두 치료는 그 뒤에 따로 이름이 있다 — 감염된 채 도는 장면이라, 깨끗한 랩에서 `-Keys "모두 검사"` 로
# 부르는 콘솔 캡처(A11)가 그 장면까지 돌면 고를 줄이 없는 번호를 쳐 뜻 없는 화면이 기준선에 들었다(2026-11-16).
$withExtra = [bool]$Extra -and (($Keys.Count -eq 0) -or ($Keys -contains "모두 검사"))
$withTreatAll = $withExtra -and (($Keys.Count -eq 0) -or ($Keys -contains "찾은 것 모두 치료"))
# 정밀 검사 — 디스크 전체 룰을 받은 회차에서만(그 룰이 없으면 고르는 화면에 그 줄이 없다).
$withFull = $withExtra -and [bool]$Disk -and (($Keys.Count -eq 0) -or ($Keys -contains "정밀 검사"))
$expected = $steps.Count + $(if ($withExtra) { 2 } else { 0 }) + $(if ($withTreatAll) { 1 } else { 0 }) +
            $(if ($withFull) { 1 } else { 0 })
try {
# ── 모두 검사만 · 찾기만 하는 룰의 메뉴 — 룰이 둘일 때만 서는 화면 (기준 3 · 4) ──
#
# 감염된 채 **맨 먼저** 돈다 — 두 룰이 같은 것을 보므로 둘 다 찾아야 하고, 하나는 치료하지
# 않는다. 그 두 단계 동안만 실험 룰을 꾸러미의 plugins 옆에 두고, 끝나면 치워 뒤 단계의
# 화면(룰 하나 — 고르는 화면이 없다)을 그대로 둔다.
if ($withExtra) {
    $xName = ""
    $xYaml = [System.IO.File]::ReadAllText((Join-Path $Extra "plugin.yaml"))
    # 고르는 화면은 화면 언어의 이름을 세운다(`guided::choose`) — name 아래 그 언어 칸을 읽는다(`$Lang` 은 ko · en 뿐).
    if ($xYaml -match ('(?m)^\s+' + $Lang + ':\s*"([^"]+)"')) { $xName = $Matches[1] }
    $xDst = Join-Path (Split-Path -Parent $Bin) ("plugins\" + (Split-Path -Leaf $Extra))
    Copy-Item $Extra -Destination $xDst -Recurse -Force
    $dDst = $null
    if ($Disk) {
        $dDst = Join-Path (Split-Path -Parent $Bin) ("plugins\" + (Split-Path -Leaf $Disk))
        Copy-Item $Disk -Destination $dDst -Recurse -Force
    }
    try {
        # 1 = 빠른 검사(디스크 전체 룰이 없으면 모두 검사만) · 빈 줄 = 작업 뒤 화면에서 메뉴로 돌아가기 · 0 = 고르는 화면에서
        # 그만두기.
        $before = Get-Snapshot
        $all = Invoke-MenuRun -Lines @("1", "", "0") -TimeoutMs 600000
        $after = Get-Snapshot
        $nRules = $(if ($Disk) { 3 } else { 2 })
        # 맨 위의 검사 줄 수 — 디스크 전체 룰이 함께 들면 둘(1 빠른 · 2 정밀)이고 룰은 그 뒤부터다. 고르는 화면의 줄
        # (`2. 정밀 검사 (항목 N개 · …`)만 센다 — 작업 뒤 화면의 `2. 정밀 검사 (디스크 전체까지 …` 가 이 셈을 채우지 않게.
        $scanLines = $(if ($all.text -match '(?m)^\s+2\. 정밀 검사 \(항목 ') { 2 } else { 1 })
        $sum = ""
        $sumHead = $(if ($Disk) { "빠른 검사 결과" } else { "모두 검사한 결과" })
        $at = $all.text.IndexOf($sumHead)
        if ($at -ge 0) { $sum = $all.text.Substring($at) }
        $hits = @(($sum -split "`r?`n") | Where-Object { $_ -match '^\s\s.+ (—|-) 위협 발견, 치료하지 않았습니다\.' }).Count
        # 룰마다 결과 폴더가 따로다 — 한 폴더면 뒤 룰의 scan.json 이 앞 룰의 것을 덮는다.
        $outs = @([regex]::Matches($all.text, '결과 폴더 : (\S+)') | ForEach-Object { $_.Groups[1].Value } |
                  Select-Object -Unique).Count
        $row = [ordered]@{
            key = "모두 검사"; needle = $(if ($Disk) { "빠른 검사" } else { "모두 검사만 하기" }); number = 1; via = ""
            lines = @("1", "", "0")
            found = $true; exit = $all.exit; expect = 2; timed_out = $all.timed_out
            # 요약 제목 — 돌린 항목 수와 결과별 수다. 전에는 '항목 2개 · 아무것도 바꾸지 않았습니다' 였고 '항목 2개' 만 봤는데,
            # 그 낱말은 돌아온 고르는 화면의 '빠른 검사 (권장 · 항목 2개 · …)' 에도 있어 제목이 없어도 맞았다. 이제 제목 줄
            # 통째로 본다 — 둘 다 찾았고 확인 필요는 없다(목표 remedy_언어통일_콘솔안내 L6 (a)).
            summary = [bool]($sum -match ('(?m)^' + $sumHead + ' (—|-) 항목 2개 (·|\|) 찾음 2 (·|\|) 확인 필요 0 (·|\|) 바꾼 것 없음[ \t]*\r?$'))
            found_both = ($hits -eq 2); out_dirs = $outs
            unchanged = (($before | ConvertTo-Json -Compress) -eq ($after | ConvertTo-Json -Compress))
            ended = [bool]($all.text -match "끝냅니다\.")
            # 작업 뒤 고르는 화면으로 돌아왔다 — 작업 뒤 화면이 섰고(찾았으면 번호 화면의 *메뉴로 돌아가기 (Enter)* · 빈 줄이
            # 그것을 고른다) 고르는 화면이 두 번 섰다.
            back_menu = [bool]($all.text -match $BackDone) -and
                        ([regex]::Matches($all.text, "검사 항목 ${nRules}개\)").Count -ge 2)
            # 디스크 전체 룰이 함께 들면 — 맨 위가 1 빠른 검사 · 2 정밀 검사이고, 빠른 검사는 그 룰을 빼고 요약에
            # *빼 둔 항목 1개 — 정밀 검사에서만* 으로 적고 작업 뒤 화면의 필요하면 끝줄이 정밀 검사다(목표 remedy_기본검사_룰관리
            # ①② · 전에는 그 룰 이름의 줄과 *디스크 전체까지 보려면 — 2. 정밀 검사* 였다). 없으면 지금 그대로 한 줄이다.
            scan_lines = $scanLines
            disk_skipped = [regex]::Matches($sum, '(?m)^\s\s빼 둔 항목 1개 (—|-) 정밀 검사에서만 합니다 \(디스크 전체를 봅니다\)').Count
            # 작업 뒤 화면 — 해야 할 일(1. 찾은 것 모두 치료하기) 뒤의 *필요하면* 에 정밀 검사가 2번으로 서고 바로 밑이 0 이다.
            # 고르는 화면의 정밀 검사 줄은 '(항목 N개 · …' 로 시작해 여기 걸리지 않는다.
            full_lead = [bool]($sum -match '(?m)^필요하면[ \t]*\r?\n\s\s2\. 정밀 검사 \(디스크 전체까지 (·|\|) 오래 걸릴 수 있습니다\)[ \t]*\r?\n\s\s0\. 메뉴로 돌아가기 \(Enter\)')
            before = $before; after = $after; ok = $false
        }
        $diskOk = $(if ($Disk) { ($scanLines -eq 2) -and ($row.disk_skipped -eq 1) -and $row.full_lead }
                    else { $scanLines -eq 1 })
        $row.ok = (-not $row.timed_out) -and ($row.exit -eq 2) -and $row.summary -and $row.found_both -and
                  ($outs -eq 2) -and $row.unchanged -and $row.ended -and $row.back_menu -and $diskOk
        $results.Add([pscustomobject]$row)
        $tr.Add("")
        $tr.Add("=== 모두 검사 — 고르는 화면 1 번 ($(if ($Disk) { '빠른 검사' } else { '2개 모두 검사만 하기' })) ===")
        $tr.Add($all.text.TrimEnd())

        # 정밀 검사 — 2 = 디스크 전체 룰까지 전부(목표 remedy_기본검사_룰관리 ②). 검사만 하므로 기계를 바꾸지 않는다.
        # 그 룰은 C: 를 끝까지 걷는다(랩 VM 의 깨끗한 C: 83초 · 2026-11-16) — 요약 제목이 항목 3개(빼 둔 것 없이 셋 다 돌았다)
        # 이고, *정밀 검사에서만* 과 작업 뒤 화면의 정밀 검사 줄은 서지 않는다. 이 장면이 남긴 결과 폴더는 치운다 — 뒤 단계의
        # 출발점을 지금처럼 둔다.
        if ($withFull) {
            $dName = ""
            $dYaml = [System.IO.File]::ReadAllText((Join-Path $Disk "plugin.yaml"))
            if ($dYaml -match ('(?m)^\s+' + $Lang + ':\s*"([^"]+)"')) { $dName = $Matches[1] }
            $fOutRoot = Join-Path (Split-Path -Parent $Bin) "out"
            $fOutsBefore = @(Get-ChildItem -LiteralPath $fOutRoot -Directory -ErrorAction SilentlyContinue |
                             Select-Object -ExpandProperty FullName)
            $fBefore = Get-Snapshot
            $full = Invoke-MenuRun -Lines @("2", "", "0") -TimeoutMs 900000
            $fAfter = Get-Snapshot
            $fAt = $full.text.IndexOf("정밀 검사 결과")
            $fSum = $(if ($fAt -ge 0) { $full.text.Substring($fAt) } else { "" })
            $fHits = @(($fSum -split "`r?`n") | Where-Object { $_ -match '^\s\s.+ (—|-) 위협 발견, 치료하지 않았습니다\.' }).Count
            # 디스크 전체 룰의 몫 — 요약이 결과별로 모여(목표 remedy_언어통일_콘솔안내 L6 (a)) 그 룰은 찾거나 확인이 필요할 때만
            # 제 이름의 줄로 서고, 깨끗하면 끝 수 줄 '나머지 k개 — 찾은 것 없음 …' 에 든다(전에는 늘 제 줄이 섰다). 줄로 선
            # 찾음이 EvilAI 둘이면 나머지 1 이 그 룰이다 — 빼 둔 룰은 그 수에 들지 않으므로 돌았다는 뜻이다.
            $fRest = 0
            if ($fSum -match '(?m)^\s\s나머지 (\d+)개 (—|-) 찾은 것 없음 ') { $fRest = [int]$Matches[1] }
            $fNamed = [bool]$dName -and [bool]($fSum -match ("(?m)^\s\s" + [regex]::Escape($dName) + " (—|-) (?!정밀 검사에서만)"))
            $row = [ordered]@{
                key = "정밀 검사"; needle = "정밀 검사"; number = 2; via = ""; lines = @("2", "", "0")
                found = ($scanLines -eq 2); exit = $full.exit; expect = 2; timed_out = $full.timed_out
                # 제목 줄 통째로 — 셋 다 돌았고 둘을 찾았다. 확인 필요는 디스크 전체 룰의 결과(다 보지 못함 등)에 따라 0 · 1 이다.
                summary = [bool]($fSum -match '^정밀 검사 결과 (—|-) 항목 3개 (·|\|) 찾음 2 (·|\|) 확인 필요 \d+ (·|\|) 바꾼 것 없음')
                found_both = ($fHits -eq 2)
                disk_ran = [bool]$dName -and ($fNamed -or (($fHits -eq 2) -and ($fRest -eq 1)))
                no_skip = -not [bool]($fSum -match "정밀 검사에서만")
                # 작업 뒤 화면은 섰고(찾았으니 *찾은 것 모두 치료하기* 와 0 줄) 그 안에 정밀 검사 줄이 없다. 전에는 *디스크 전체까지
                # 보려면* 이 없는지만 봤다 — 그 낱말은 이제 어디에도 없어 늘 참이 된다.
                no_lead = [bool]($fSum -match '(?m)^\s\s0\. 메뉴로 돌아가기 \(Enter\)') -and
                          (-not [bool]($fSum -match '(?m)^\s\s\d+\. 정밀 검사 \(디스크 전체까지'))
                unchanged = (($fBefore | ConvertTo-Json -Compress) -eq ($fAfter | ConvertTo-Json -Compress))
                ended = [bool]($full.text -match "끝냅니다\.")
                ok = $false
            }
            $row.ok = $row.found -and (-not $row.timed_out) -and ($row.exit -eq 2) -and $row.summary -and
                      $row.found_both -and $row.disk_ran -and $row.no_skip -and $row.no_lead -and $row.unchanged -and
                      $row.ended
            $results.Add([pscustomobject]$row)
            $tr.Add("")
            $tr.Add("=== 정밀 검사 — 고르는 화면 2 번 (디스크 전체까지) ===")
            $tr.Add($full.text.TrimEnd())
            Get-ChildItem -LiteralPath $fOutRoot -Directory -ErrorAction SilentlyContinue |
                Where-Object { $fOutsBefore -notcontains $_.FullName } |
                ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
        }

        # 찾기만 하는 룰을 고르면 머리말에 그 이름이 서고, 치료를 약속하는 줄(치료 · 유지 확인)은
        # 서지 않는다 — 1 번이 검사만 하기다(목표 remedy_사용자메뉴 기준 1).
        $xno = Find-MenuNumber -Map (Get-MenuMap -Text $all.text) -Needle $xName
        $dm = $null
        # 작업 메뉴의 `0` 은 고르는 화면으로 돌아간다 — 거기서 `0` 으로 그만둔다(코어 1.22.0).
        if ($xno -gt 0) { $dm = Invoke-MenuRun -Lines @("$xno", "0", "0") -TimeoutMs 60000 }
        $txt = $(if ($null -ne $dm) { $dm.text } else { "" })
        # 고르는 화면이 아니라 그 뒤의 작업 메뉴만 본다 — "무엇을 할까요?" 부터.
        $menuAt = $txt.IndexOf("무엇을 할까요")
        $menuTxt = $(if ($menuAt -ge 0) { $txt.Substring($menuAt) } else { "" })
        $row = [ordered]@{
            key = "탐지만 메뉴"; needle = $xName; number = $xno; via = ""; lines = @("$xno", "0", "0")
            found = ($xno -gt 0); exit = $(if ($null -ne $dm) { $dm.exit } else { $null }); expect = 0
            timed_out = $(if ($null -ne $dm) { $dm.timed_out } else { $true })
            # 고르는 화면에서 들어온 작업 메뉴의 머리줄 — *<이름> — 무엇을 할까요?* (코어 1.22.0 · 전에는 *검사 항목: <이름>*).
            named = [bool]($txt -match ([regex]::Escape($xName) + " (—|-) 무엇을 할까요"))
            treat_off = [bool]($menuTxt -match "  1\. 검사만 하기") -and
                        (-not [bool]($menuTxt -match "검사하고 치료하기"))
            verify_off = -not [bool]($menuTxt -match "치료가 유지됐는지 다시 보기")
            ok = $false
        }
        $row.ok = $row.found -and (-not $row.timed_out) -and ($row.exit -eq 0) -and $row.named -and
                  $row.treat_off -and $row.verify_off
        $results.Add([pscustomobject]$row)
        $tr.Add("")
        $tr.Add("=== 탐지만 메뉴 — 고르는 화면 $xno 번 ($xName) ===")
        $tr.Add($txt.TrimEnd())

        # 찾은 것 모두 치료하기 — 같은 룰들의 고르는 화면(목표 remedy_전체검사_운영기반 기준 5). 1(빠른 검사)
        # → 빈 줄 → 그 줄(룰 목록 뒤 — 검사 줄 수 + 룰 수 + 1) → y(승인 한 번) → 빈 줄 → 0. 치료하는 룰만 치료하고 찾기만
        # 하는 실험 룰은 할 일만 적는다. **뒤 단계가 같은 출발점에서 돌게 끝에 되돌린다** — 그 회차를 명령줄로
        # 복원하고(복원이 회차마다 지금처럼 되는지를 함께 잰다), 이 장면이 남긴 결과 폴더와 그 회차의 격리
        # 파일을 치운다. 남기면 뒤의 '치료' · '복원' 이 고르는 첫 후보가 이 장면의 것이 된다. 데모 감염에는
        # 도는 프로세스가 없어(`Set-InfectedState` — 폴더 · 예약 작업 · Run 값 · 백신 예외) 복원으로 다 돌아온다.
        if ($withTreatAll) {
        $tn = $nRules + $scanLines + 1
        if ($all.text -match "검사 항목 (\d+)개\)") { $tn = [int]$Matches[1] + $scanLines + 1 }
        $outRoot = Join-Path (Split-Path -Parent $Bin) "out"
        $stateDir = Join-Path (Split-Path -Parent $Bin) "state"
        $outsBefore = @(Get-ChildItem -LiteralPath $outRoot -Directory -ErrorAction SilentlyContinue |
                        Select-Object -ExpandProperty FullName)
        $rqBefore = @(Get-ChildItem -LiteralPath (Join-Path $stateDir "quarantine") -Filter *.rq -ErrorAction SilentlyContinue |
                      Select-Object -ExpandProperty BaseName)
        $tl = @("1", "", "$tn", "y", "", "0")
        $tBefore = Get-Snapshot
        $ta = Invoke-MenuRun -Lines $tl -TimeoutMs 900000
        $tAfter = Get-Snapshot
        $newRuns = @(Get-ChildItem -LiteralPath (Join-Path $stateDir "quarantine") -Filter *.rq -ErrorAction SilentlyContinue |
                     Where-Object { $rqBefore -notcontains $_.BaseName })
        $taRun = $(if ($newRuns.Count -eq 1) { $newRuns[0].BaseName } else { "" })
        $restoreExit = $null
        $restoreText = ""
        if ($taRun) {
            $rp = New-Object System.Diagnostics.ProcessStartInfo
            $rp.FileName = $Bin
            $rp.Arguments = "restore --run $taRun --state-dir `"$stateDir`" --yes"
            $rp.WorkingDirectory = (Split-Path -Parent $Bin)
            $rp.UseShellExecute = $false
            $rp.RedirectStandardInput = $true
            $rp.RedirectStandardOutput = $true
            $rp.RedirectStandardError = $true
            $rp.StandardOutputEncoding = [System.Text.Encoding]::UTF8
            $rp.StandardErrorEncoding = [System.Text.Encoding]::UTF8
            $rp.EnvironmentVariables["REMEDY_LANG"] = $Lang
            $rproc = [System.Diagnostics.Process]::Start($rp)
            $rproc.StandardInput.Close()
            $ro = $rproc.StandardOutput.ReadToEndAsync()
            $rerr = $rproc.StandardError.ReadToEndAsync()
            if (-not $rproc.WaitForExit(180000)) { try { $rproc.Kill() } catch { }; $rproc.WaitForExit() }
            $restoreExit = $rproc.ExitCode
            $restoreText = $ro.Result + $rerr.Result
        }
        $tRestored = Get-Snapshot
        $tAt = $ta.text.IndexOf("찾은 것 모두 치료한 결과")
        $tSum = $(if ($tAt -ge 0) { $ta.text.Substring($tAt) } else { "" })
        $row = [ordered]@{
            key = "찾은 것 모두 치료"; needle = "찾은 것 모두 치료하기"; number = $tn; via = ""; lines = $tl
            found = $true; exit = $ta.exit; expect = 1; timed_out = $ta.timed_out
            # 작업 뒤 화면이 두 번(빠른 검사 뒤 · 모두 치료 뒤) 섰고 고르는 화면이 세 번(처음 · 그 둘 뒤) 섰다. 둘 다 고를 줄이
            # 있어 *메뉴로 돌아가기 (Enter)* 이고, 빈 줄이 그것을 고른다(전에는 *메뉴로 돌아갑니다* 한 낱말이 있는지만 봤다).
            back_menu = ([regex]::Matches($ta.text, $BackDone).Count -ge 2) -and
                        ([regex]::Matches($ta.text, "검사 항목 ${nRules}개\)").Count -ge 3)
            # 빠른 검사 뒤 작업 뒤 화면의 해야 할 일 — 그 자리에서 고르는 1번이다. 전에는 다음 할 일이 고르는 화면의 번호를
            # 가리켰다(*찾은 것을 모두 치료하려면 — $tn. 찾은 것 모두 치료하기 (항목 1개 · …)* · 목표 remedy_언어통일_콘솔안내 L6).
            # 입력 차례(tl)는 그대로 고르는 화면의 줄을 거친다 — 작업 뒤 화면에서 고르는 길은 리눅스 메뉴 하네스가 밟는다.
            lead = [bool]($ta.text -match '(?m)^해야 할 일[ \t]*\r?\n\s\s1\. 찾은 것 모두 치료하기 \(항목 1개\)[ \t]*\r?$')
            # 고르는 화면의 그 줄은 한 번(빠른 검사 뒤 돌아온 화면 — 치료 뒤에는 거둔다). 작업 뒤 화면의 1번 줄과는 번호와
            # 꼬리(' · 바꿀 것을 먼저 보여 드립니다')가 달라 이 셈에 들지 않는다.
            line_once = ([regex]::Matches($ta.text, "(?m)^\s+$tn\. 찾은 것 모두 치료하기 \(항목 1개 (·|\|) ").Count -eq 1)
            prompt = [bool]($ta.text -match "위 계획 1개\(바꿀 것 \d+건\)를 모두 수행합니다")
            result = ([regex]::Matches($tSum, "(?m)^\s\s.+ (—|-) 위협 발견, 치료 완료 \(\d+건 수행 완료\)").Count -eq 1)
            rescan = [bool]($tSum -match "(?m)^\s{4}다시 검사: 위협이 발견되지 않았습니다\.")
            detect_only = [bool]($tSum -match ("(?m)^\s{4}" + [regex]::Escape($xName) + "\s*$"))
            treated = (-not $tAfter.payload) -and (-not $tAfter.task) -and (-not $tAfter.run_key)
            run_id = $taRun; restore_exit = $restoreExit
            restored = (($tBefore | ConvertTo-Json -Compress) -eq ($tRestored | ConvertTo-Json -Compress))
            # 빠른 검사 뒤 작업 뒤 화면의 차례 — 해야 할 일(1. 찾은 것 모두 치료하기)이 먼저, 필요하면의 정밀 검사가 끝줄(바로
            # 밑이 0)이다. 치료하는 룰이 하나라 룰마다의 '… 하나만 치료하기' 줄은 그 사이에 서지 않는다 — 그런 룰이 둘 이상일
            # 때만 선다(전에는 *하나씩 치료하려면* 이 늘 서서 그 줄이 정밀 검사 줄보다 앞인지를 봤다).
            full_last = (-not $Disk) -or [bool]($ta.text -match '(?m)^\s\s1\. 찾은 것 모두 치료하기 \(항목 1개\)[ \t]*\r?\n필요하면[ \t]*\r?\n\s\s2\. 정밀 검사 \(디스크 전체까지 (·|\|) 오래 걸릴 수 있습니다\)[ \t]*\r?\n\s\s0\. 메뉴로 돌아가기 \(Enter\)')
            before = $tBefore; after = $tAfter; ok = $false
        }
        $row.ok = (-not $row.timed_out) -and ($row.exit -eq 1) -and $row.lead -and $row.line_once -and
                  $row.prompt -and $row.result -and $row.rescan -and $row.detect_only -and $row.treated -and
                  [bool]$taRun -and ($restoreExit -eq 0) -and $row.restored -and $row.full_last -and $row.back_menu
        $results.Add([pscustomobject]$row)
        $tr.Add("")
        $tr.Add("=== 찾은 것 모두 치료 — 고르는 화면 $tn 번 (찾은 것 모두 치료하기) ===")
        $tr.Add($ta.text.TrimEnd())
        if ($restoreText) {
            $tr.Add("--- 명령줄 복원 ($taRun)")
            $tr.Add($restoreText.TrimEnd())
        }
        Get-ChildItem -LiteralPath $outRoot -Directory -ErrorAction SilentlyContinue |
            Where-Object { $outsBefore -notcontains $_.FullName } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
        foreach ($doneRq in $newRuns) { Remove-Item -LiteralPath $doneRq.FullName -Force -ErrorAction SilentlyContinue }
        }
    } finally {
        Remove-Item $xDst -Recurse -Force -ErrorAction SilentlyContinue
        if ($dDst) { Remove-Item $dDst -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
foreach ($s in $steps) {
    # 이어 하기는 그 직전에 끊은 회차가 있어야 고를 줄이 선다.
    $interrupt = $null
    $sub = $s.sub
    if ($s.before -eq "interrupt") {
        $interrupt = New-InterruptedRun -Dir "C:\remedy-lab\resume"
        $sub = "id:" + $interrupt.run_id
    }
    $before = Get-Snapshot

    # 작업마다 다시 읽는다 — 앞 작업이 만든 회차 · 파일로 고를 수 있는 줄이 바뀐다. 첫 화면에
    # 없으면 더 보기에서 찾고, 그때는 첫 화면의 마지막 줄을 먼저 누른다(`via`). 기록이 드는 줄
    # (복원 · 신고 · 유지 확인 · 이어서 하기)은 그 일이 생긴 뒤에만 첫 화면에 선다.
    $look = Invoke-MenuRun -Lines (@() + $Lead + @("0", "")) -TimeoutMs 60000
    $map = Get-MenuMap -Text $look.text
    $no = Find-MenuNumber -Map $map -Needle $s.needle
    $via = @()
    if ($no -eq 0) {
        $author = Find-MenuNumber -Map $map -Needle $AuthorLine
        if ($author -gt 0) {
            $peekA = Invoke-MenuRun -Lines (@() + $Lead + @("$author", "0", "0", "")) -TimeoutMs 60000
            $no = Find-MenuNumber -Map (Get-MenuMap -Text (Get-AuthorText -Text $peekA.text)) -Needle $s.needle
            if ($no -gt 0) { $via = @("$author") }
        }
    }

    if ($no -gt 0 -and $sub -eq "last") {
        # 고른 뒤 `0`(메뉴로 돌아가기)으로 후보 수만 읽는다. 결과 폴더는 스탬프 이름순 =
        # 시간순이라(`guided::candidate_files`) 마지막 번호가 가장 새 파일이다.
        $peek = Invoke-MenuRun -Lines (@() + $Lead + $via + @("$no", "0", "")) -TimeoutMs 60000
        $sub = $null
        if ($peek.text -match "어느 파일입니까\?\s*\((\d+)개\)") { $sub = $Matches[1] }
    } elseif ($no -gt 0 -and "$sub".StartsWith("id:")) {
        # 후보 목록을 먼저 읽고 **그 이름이 든 줄**의 번호를 누른다. 메뉴 줄은 그 이름을
        # 담지 않으므로 후보 줄만 걸린다.
        $want = $sub.Substring(3)
        $peek = Invoke-MenuRun -Lines (@() + $Lead + $via + @("$no", "0", "")) -TimeoutMs 60000
        $sub = $null
        foreach ($line in ($peek.text -split "`r?`n")) {
            if ($line -match '^\s+(\d+)\.\s+(.+?)\s*$' -and $Matches[2] -like "*$want*") { $sub = $Matches[1]; break }
        }
    }

    $lines = @()
    if ($no -gt 0) {
        $lines += $Lead
        $lines += $via
        $lines += "$no"
        if ($null -ne $sub) { $lines += $sub }
        if ($s.approve) { $lines += "예" }
        # 빈 줄 둘 — 하나는 작업 뒤 화면이, 하나는 두 번째 메뉴가 받아 그만두기가 된다. 작업 뒤
        # 화면은 고를 줄이 있으면 번호 화면(빈 줄 = *0. 메뉴로 돌아가기 (Enter)*), 없으면 전처럼
        # *"Enter 를 누르면 메뉴로 돌아갑니다."* 다 — 둘 다 빈 줄 하나로 돌아간다(목표 remedy_언어통일_콘솔안내
        # L6). 진짜 콘솔은 줄이 떨어져도 EOF 가 오지 않으므로 하나만 넣으면 두 번째 메뉴가 끝없이
        # 기다린다(2026-11-06 — 작업 열여섯이 다 시간 초과).
        $lines += ""
        $lines += ""
    }

    $run = $null
    if ($no -gt 0) { $run = Invoke-MenuRun -Lines $lines -TimeoutMs $s.timeout }
    $after = Get-Snapshot

    $sub_count = $null
    if ($null -ne $run) {
        # 회차 고르기 — 하는 일마다 묻는 말이 다르다(*어느 치료를 되돌릴까요? (N건)* 등 · 코어 1.22.0).
        if ($run.text -match "까요\?\s*\((\d+)건\)")  { $sub_count = [int]$Matches[1] }
        if ($run.text -match "어느 파일입니까\?\s*\((\d+)개\)")  { $sub_count = [int]$Matches[1] }
    }

    $row = [ordered]@{
        key        = $s.key
        needle     = $s.needle
        number     = $no
        via        = ($via -join ",")
        lines      = $lines
        found      = ($no -gt 0)
        exit       = $(if ($null -ne $run) { $run.exit } else { $null })
        expect     = $s.expect
        timed_out  = $(if ($null -ne $run) { $run.timed_out } else { $true })
        menu_shown = $(if ($null -ne $run) { [bool]($run.text -match "무엇을 할까요") } else { $false })
        # 작업 뒤 메뉴로 돌아왔는가 — 작업 뒤 화면이 섰고(`$BackDone` — 고를 줄이 있으면 *메뉴로
        # 돌아가기 (Enter)*, 없으면 *메뉴로 돌아갑니다*) 메뉴가 두 번 떴다(기준 4(a)).
        # 마지막 빈 줄은 두 번째 메뉴에서 그만두기가 되어 회차를 끝낸다(그 앞 줄은 작업 뒤 화면이 받는다).
        # 룰이 여럿이면 메뉴 고리가 고르는 화면부터 다시 세운다 — 그 화면이 두 번 떴는가를 본다.
        back_menu  = $(if ($null -ne $run) { [bool]($run.text -match $BackDone) -and ([regex]::Matches($run.text, $BackHead).Count -ge 2) } else { $false })
        asked_sub  = $sub_count
        approved   = $(if ($null -ne $run) { [bool]($run.text -match "진행하려면") } else { $false })
        before     = $before
        after      = $after
        interrupt  = $interrupt
        left_after = $(if ($null -ne $interrupt) { @(Get-ChildItem "C:\remedy-lab\resume" -Filter "target-*.dat").Count } else { $null })
        ok         = $false
    }
    $row.ok = ($row.found -and (-not $row.timed_out) -and $row.menu_shown -and $row.back_menu -and ($row.exit -eq $s.expect))
    # 이어 하기는 **끊긴 채 시작해서**(남은 대상이 있었다) **다 끝나야**(남은 대상 0) 끝까지 돈 것이다.
    if ($null -ne $interrupt) {
        $row.ok = $row.ok -and ($interrupt.seen -eq "action") -and ($interrupt.left -gt 0) -and ($row.left_after -eq 0)
    }
    $results.Add([pscustomobject]$row)

    $tr.Add("")
    $where = $(if ($via.Count -gt 0) { "메뉴 $($via -join ',') → $no 번" } else { "메뉴 $no 번" })
    $tr.Add("=== $($s.key) — $where ($($s.needle)) ===")
    if ($null -ne $run) { $tr.Add($run.text.TrimEnd()) } else { $tr.Add("[메뉴에 그 줄이 없었다]") }
}
} catch {
    $failure = $_.Exception.GetType().FullName + " | " + $_.Exception.Message +
               " | STACK " + $_.ScriptStackTrace
}

# **`@($results)` 로 감싸면 안 된다.** `List[object]` 를 `@()` 로 감싸 ordered
# 사전에 대입하면 PowerShell 5.1 이 `ArgumentException: Argument types do not
# match` 를 던진다 — 값의 내용과 무관하고, `$results` 그대로나 `ToArray()` 는
# 통과한다 (2026-10-29 에 호스트에서 좁혀 쟀다). 그날 첫 회차는 다섯 작업을
# 전부 돌린 **뒤** 이 한 줄에서 죽어 결과를 통째로 잃었다.
$report.steps = $results.ToArray()
$report.error = $failure
$report.verdict = (
    ($null -eq $failure) -and
    ($results.Count -eq $expected) -and
    ($report.probe.shown) -and
    ($report.probe.exit -eq 0) -and
    (@($results | Where-Object { -not $_.ok }).Count -eq 0)
)

$dir = Split-Path -Parent $OutFile
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
# JSON 은 BOM 없이 쓴다 — 대부분의 파서가 BOM 을 거부한다.
[System.IO.File]::WriteAllText($OutFile, ($report | ConvertTo-Json -Depth 8),
                               (New-Object System.Text.UTF8Encoding($false)))
[System.IO.File]::WriteAllText($TranscriptFile, ($tr -join "`r`n"),
                               (New-Object System.Text.UTF8Encoding($false)))
if ((Get-Item $OutFile).Length -eq 0) { throw "결과 파일이 비었다: $OutFile" }
exit 0
