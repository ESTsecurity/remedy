#Requires -Version 5.1
# 룰: nemesiis-check — 묶어 낸 출시의 필수 점검 ① 과 PR CI 가 이 하네스를 찾아 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 입력: 없음
# rc 묶음: nemesiis
# 하네스 표: Windows 랩(러너 · 랩 VM) | NemesIIS 점검 룰 — 실물 수집 한 번(scan 과 수집본의 evaluate 가 같은 종료 코드인가) · 그 수집본에 IIS · .NET 파일 판 · 서비스 · ProductType · 재부팅 대기 레코드를 갈아 넣은 칸마다 evaluate 의 종료 코드와 화면(OS 다섯 갈래의 고친 판 · 핫패치 · 2012 R2 · 목록 밖 Windows · 판 없음 · 재부팅 대기) · 룰 문구의 내부 낱말
<#
.SYNOPSIS
    NemesIIS 점검 룰(nemesiis-check)을 랩에서 잰다 — 실물 수집 한 번과, 그 수집본의 레코드를 갈아 넣은 칸마다 종료 코드와 화면.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본, 또는 `New-DevPackage.ps1` 로 꾸린 개발 꾸러미). 그
    remedy.exe 와 그 안의 `plugins\nemesiis-check` 를 그대로 쓴다.

    # 왜 갈아 넣나

    이 룰이 보는 파일은 Windows 폴더의 시스템 파일(`System32\inetsrv\iisutil.dll` · `Microsoft.NET\Framework*\...\System.Web.dll`)과
    레지스트리(`ProductOptions` · CBS `RebootPending`)다. 랩에서 그 자리를 영향 판으로 바꿔 놓을 수는 없다(시스템 파일 · 서비싱).
    그래서 랩에서는 실물을 **한 번** 수집하고(R1 — `scan` 과 그 수집본의 `evaluate` 가 같은 종료 코드인지로 수집 → 판정 길이
    실물 길과 같은지 본다), 판정은 그 수집본에서 이 룰이 보는 레코드만 갈아 넣어 호스트의 `evaluate`(관리자 권한이 들지 않는다)로
    잰다(리눅스 nfs2root 하네스의 주입 길과 같은 꼴). 판정식이 쓰는 칸(파일 경로 · 판 · 서비스 id · 레지스트리 키 · 이름 · 값)은
    수집기가 담는 꼴 그대로 넣는다 — R1 의 실물 수집본이 그 꼴의 견본이다.

    # 무해한가

    실검체는 없다. 랩에는 작업 폴더(`C:\remedy-probe`) 하나만 만들고 끝에 지운다. 시스템 파일 · 레지스트리 · 서비스는 건드리지
    않는다(읽기만 한다).

    # 무엇을 재나

      R  실물 1 — 랩에서 scan 의 종료 코드 = 같은 랩의 수집본을 evaluate 한 종료 코드(0 · 2 · 6 가운데 하나) · 실물의 판을 적는다
      N  IIS 없음 1 — 판이 낮아도 0(판정 대상이 IIS 가 있는 기계다)
      F  고친 판 11 — OS 마다(2016 · 2019 · 2022 · 2025 · Windows 10 · Windows 11 24H2 ~ 26H2 · 26H1) .NET 4.8 · 4.8.1 · 4.7.2 ·
         3.5 의 고친 판과 IIS 의 고친 판 0
      V  미적용 16 — 그 갈래마다 하나 아래 판 2 · 핫패치 기계(26100.33922)도 2 · 32비트 Framework 만 낮아도 2 · 26100 의
         ServerNT 가 Windows 11 의 고친 판 이상 · 서버 줄 아래(V16)면 6(다중 세션 Windows 11 과 가르지 못한다)
      E  2012 R2 1 — 고친 업데이트가 없다 2
      U  확인 필요 6 — 목록 밖 Windows · iisutil.dll 없음 · ProductType 없음(26100) · System.Web.dll 판 없음(4 · 3.5) ·
         System.Web.dll 없음 6
      B  재부팅 대기 2 — 모두 고친 판 + RebootPending 6 · 미적용 + RebootPending 2(찾은 것이 앞선다)
      X  독립 검토가 찾은 꼴 6 — 다중 세션 Windows 11 의 고친 판 6 · .NET 4.8 처음 판 줄(4.8.3761.0) 2 · 32비트 사본만 판
         없음(4 · 3.5) 6 둘 · 목록 밖 Windows(23H2)의 낮은 .NET 2 · 옛 Server 2025(26100.4000) 2
      S  문구 1 — 룰 파일의 ko 문구 전부에 내부 낱말(판 · 갈래) 0
      C  치우기 1 — 작업 폴더가 남지 않는다
      칸은 모두 46이다. 2 칸은 화면에 그 CVE · KB 가, 6 칸은 그 까닭 문장이 나왔는지도 본다.

    `-LogDir` 에 실물 수집본(`base.json`) · 칸마다 수집본과 화면(`<칸>.json` · `<칸>.txt`) · summary.txt 를 남긴다. 끝줄은
    `판정 N/T · 실패 M` 이다. 종료 코드: 0 = 모든 칸 통과 · 1 = 하나라도 실패.

.EXAMPLE
    .\testbed\harness\host\Invoke-NemesiisVerify.ps1 -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\nemesiis
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $LogDir,
    # rc 묶음이 표준 인자로 준다 — 받을 입력이 없어 쓰지 않는다.
    [string] $Inputs,
    [string] $VmAddress
)
$ErrorActionPreference = 'Stop'
# PS 5.1 의 진행 막대는 한국어 콘솔에서 Copy-Item -ToSession 도중 예외를 낸다.
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'VmSession.ps1')

$rule = 'nemesiis-check'
$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
$exe = Join-Path $pkgRoot 'remedy.exe'
$pluginYaml = Join-Path $pkgRoot "plugins\$rule\plugin.yaml"
foreach ($p in @($exe, $pluginYaml)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "없다: $p" }
}
$logRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogDir)
New-Item -ItemType Directory -Force $logRoot | Out-Null
# .NET 의 파일 호출은 프로세스의 현재 폴더로 푼다 — 절대 경로만 넘긴다.
[Environment]::CurrentDirectory = $logRoot
$utf8 = New-Object System.Text.UTF8Encoding $false
$summary = Join-Path $logRoot 'summary.txt'
[IO.File]::WriteAllText($summary, '', $utf8)
function Note([string] $line) { $line; [IO.File]::AppendAllText($summary, $line + "`n", $utf8) }

$pass = 0
$fail = 0
$total = 0
function Check([string] $id, [string] $what, [bool] $ok, [string] $evidence) {
    $script:total++
    if ($ok) { $script:pass++ } else { $script:fail++ }
    Note ('{0,-4} {1}  {2} — {3}' -f $id, $(if ($ok) { '통과' } else { '실패' }), $what, $evidence)
}

# 호스트에서 꾸러미의 remedy.exe 를 부른다 — 화면 판독 칸이 한국어 문장을 보므로 언어를 ko 로 정하고(러너의 로케일은 영어다)
# 표준 출력 · 오류를 UTF-8 로 받는다(콘솔 코드 페이지를 타지 않게 — Invoke-GuestExe 와 같은 꼴). 인자에 빈칸 · 따옴표가 없다.
function Invoke-HostRemedy([string[]] $argv) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = ($argv | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.EnvironmentVariables['REMEDY_LANG'] = 'ko'
    $proc = [Diagnostics.Process]::Start($psi)
    $errTask = $proc.StandardError.ReadToEndAsync()
    $out = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    [pscustomobject]@{ exit = $proc.ExitCode; screen = ($out + $errTask.Result) }
}

$addr = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $addr
$g = 'C:\remedy-probe'

# ── 칸의 레코드 ─────────────────────────────────────────────────────────────────────
$sr = 'C:\Windows'
$p64 = "$sr\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
$p32 = "$sr\Microsoft.NET\Framework\v4.0.30319\System.Web.dll"
$q64 = "$sr\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
$q32 = "$sr\Microsoft.NET\Framework\v2.0.50727\System.Web.dll"
$pIis = "$sr\System32\inetsrv\iisutil.dll"
$poKey = 'SYSTEM\CurrentControlSet\Control\ProductOptions'
$rpKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'

# 칸 하나 — iis: W3SVC 서비스가 있나 · u: iisutil.dll 의 판('-' 이면 판 없는 파일 · 비면 파일 없음) · w4 · w4x86: v4 의
# System.Web.dll(64 · 32비트 — w4x86 이 비면 w4 와 같다) · w2 · w2x86: v2(3.5)의 System.Web.dll · pt: ProductType · rp: RebootPending 키.
$cases = @(
    @{ id = 'N1'; what = 'IIS 없음 — .NET 4.8 이 낮아도 0'; iis = $false; u = ''; w4 = '4.8.4805.0'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F1'; what = '2022 · 4.8 + 3.5 + IIS 모두 고친 판'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; w2 = '2.0.50727.9192'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F2'; what = '2022 · 4.8.1 고친 판'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F3'; what = '2019 · 4.8 + 3.5(.9077) + IIS 고친 판'; iis = $true; u = '10.0.17763.9625'; w4 = '4.8.4813.0'; w2 = '2.0.50727.9077'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F4'; what = '2019 · 4.7.2 고친 판(4.7.4152.0)'; iis = $true; u = '10.0.17763.9625'; w4 = '4.7.4152.0'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F5'; what = '2016 · 4.7.2 + 3.5(.8990 — 다른 OS 의 고친 판 .9192 아래) + IIS 고친 판'; iis = $true; u = '10.0.14393.9784'; w4 = '4.7.4152.0'; w2 = '2.0.50727.8990'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F6'; what = '2025 · 4.8.1 + IIS(34034) 고친 판'; iis = $true; u = '10.0.26100.34034'; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 0 },
    @{ id = 'F7'; what = 'Windows 11 24H2 · 4.8.1 + IIS(.10251) 고친 판'; iis = $true; u = '10.0.26100.10251'; w4 = '4.8.9366.0'; pt = 'WinNT'; expect = 0 },
    @{ id = 'F8'; what = 'Windows 11 26H2 · 4.8.1(4.8.10011.0) 고친 판'; iis = $true; u = '10.0.26100.10251'; w4 = '4.8.10011.0'; pt = 'WinNT'; expect = 0 },
    @{ id = 'F9'; what = 'Windows 10 · 4.8 + 3.5 + IIS(19041.7943) 고친 판'; iis = $true; u = '10.0.19041.7943'; w4 = '4.8.4813.0'; w2 = '2.0.50727.9192'; pt = 'WinNT'; expect = 0 },
    @{ id = 'F10'; what = 'Windows 11 26H1 · IIS(28000.3782) 고친 판'; iis = $true; u = '10.0.28000.3782'; w4 = '4.8.9366.0'; pt = 'WinNT'; expect = 0 },
    @{ id = 'F11'; what = '도메인 컨트롤러(LanmanNT) · 2025 고친 판'; iis = $true; u = '10.0.26100.34034'; w4 = '4.8.9366.0'; pt = 'LanmanNT'; expect = 0 },
    @{ id = 'V1'; what = '2022 · .NET 4.8 이 낮다(4.8.4805.0)'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4805.0'; pt = 'ServerNT'; expect = 2; say = 'CVE-2026-142748' },
    @{ id = 'V2'; what = '2022 · IIS 가 낮다(20348.6016 — 12월 8일 누적만)'; iis = $true; u = '10.0.20348.6016'; w4 = '4.8.4813.0'; pt = 'ServerNT'; expect = 2; say = 'KB5143584' },
    @{ id = 'V3'; what = '2022 · 4.8.1 이 낮다(4.8.9363.0)'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.9363.0'; pt = 'ServerNT'; expect = 2; say = '4\.8\.9366\.0' },
    @{ id = 'V4'; what = '2022 · 3.5 가 낮다(2.0.50727.9183)'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; w2 = '2.0.50727.9183'; pt = 'ServerNT'; expect = 2; say = '2\.0\.50727\.9192' },
    @{ id = 'V5'; what = '2019 · 4.7.2 가 낮다(4.7.4100.0)'; iis = $true; u = '10.0.17763.9625'; w4 = '4.7.4100.0'; pt = 'ServerNT'; expect = 2; say = '4\.7\.4152\.0' },
    @{ id = 'V6'; what = '2019 · IIS 가 낮다(17763.9623)'; iis = $true; u = '10.0.17763.9623'; w4 = '4.8.4813.0'; pt = 'ServerNT'; expect = 2; say = 'KB5143582' },
    @{ id = 'V7'; what = '2016 · 3.5 가 낮다(2.0.50727.8980)'; iis = $true; u = '10.0.14393.9784'; w4 = '4.7.4152.0'; w2 = '2.0.50727.8980'; pt = 'ServerNT'; expect = 2; say = 'KB5134786' },
    @{ id = 'V8'; what = '2016 · IIS 가 낮다(14393.9782)'; iis = $true; u = '10.0.14393.9782'; w4 = '4.7.4152.0'; pt = 'ServerNT'; expect = 2; say = 'KB5143581' },
    @{ id = 'V9'; what = '2025 · IIS 가 낮다(26100.34029)'; iis = $true; u = '10.0.26100.34029'; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 2; say = 'KB5143580' },
    @{ id = 'V10'; what = '2025 핫패치 기계(26100.33922 — 본 파일은 옛 판으로 남는다 · 결정: 2)'; iis = $true; u = '10.0.26100.33922'; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 2; say = 'KB5143588' },
    @{ id = 'V11'; what = 'Windows 11 · IIS 가 낮다(.10248)'; iis = $true; u = '10.0.26100.10248'; w4 = '4.8.9366.0'; pt = 'WinNT'; expect = 2; say = 'KB5143579' },
    @{ id = 'V12'; what = 'Windows 11 26H2 · 4.8.1 이 낮다(4.8.10008.0)'; iis = $true; u = '10.0.26100.10251'; w4 = '4.8.10008.0'; pt = 'WinNT'; expect = 2; say = '4\.8\.10011\.0' },
    @{ id = 'V13'; what = 'Windows 10 · IIS 가 낮다(19041.7940)'; iis = $true; u = '10.0.19041.7940'; w4 = '4.8.4813.0'; pt = 'WinNT'; expect = 2; say = 'KB5143583' },
    @{ id = 'V14'; what = 'Windows 11 26H1 · IIS 가 낮다(28000.3779)'; iis = $true; u = '10.0.28000.3779'; w4 = '4.8.9366.0'; pt = 'WinNT'; expect = 2; say = 'KB5143578' },
    @{ id = 'V15'; what = '32비트 Framework 만 낮다(64 는 4.8.4813.0 · 32 는 4.8.4805.0)'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; w4x86 = '4.8.4805.0'; pt = 'ServerNT'; expect = 2; say = 'CVE-2026-142748' },
    @{ id = 'V16'; what = 'ServerNT 인데 판이 Windows 11 의 고친 판(.10251) 이상 · 서버 줄 아래(26100.20000) — 다중 세션과 가르지 못한다'; iis = $true; u = '10.0.26100.20000'; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 6; say = '다중 세션' },
    @{ id = 'E1'; what = '2012 R2 · IIS 8.5 — 고친 업데이트가 없다'; iis = $true; u = '8.5.9600.20000'; w4 = '4.8.4700.0'; pt = 'ServerNT'; expect = 2; say = 'Windows Server 2012' },
    @{ id = 'U1'; what = '목록 밖 Windows(10.0.22631)'; iis = $true; u = '10.0.22631.5000'; w4 = '4.8.9366.0'; pt = 'WinNT'; expect = 6; say = '목록에 없거나' },
    @{ id = 'U2'; what = 'W3SVC 는 있는데 iisutil.dll 이 없다'; iis = $true; u = ''; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 6; say = 'iisutil\.dll' },
    @{ id = 'U3'; what = '26100 인데 ProductType 이 없다(26100.20000)'; iis = $true; u = '10.0.26100.20000'; w4 = '4.8.9366.0'; pt = ''; expect = 6; say = 'ProductType' },
    @{ id = 'U4'; what = 'v4 System.Web.dll 의 판이 없다'; iis = $true; u = '10.0.20348.6019'; w4 = '-'; pt = 'ServerNT'; expect = 6; say = '버전을 읽지 못했거나' },
    @{ id = 'U5'; what = 'v4 System.Web.dll 이 없다'; iis = $true; u = '10.0.20348.6019'; w4 = ''; pt = 'ServerNT'; expect = 6; say = 'System\.Web\.dll 을 찾지 못했습니다' },
    @{ id = 'U6'; what = '3.5 의 System.Web.dll 판이 없다'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; w2 = '-'; pt = 'ServerNT'; expect = 6; say = '3\.5\)의 System\.Web\.dll 버전을' },
    @{ id = 'B1'; what = '모두 고친 판 + 재부팅 대기'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; pt = 'ServerNT'; rp = $true; expect = 6; say = '재부팅을 기다리고' },
    @{ id = 'B2'; what = '.NET 이 낮다 + 재부팅 대기 — 찾은 것(2)이 앞선다'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4805.0'; pt = 'ServerNT'; rp = $true; expect = 2; say = 'CVE-2026-142748' },
    @{ id = 'X1'; what = '다중 세션 Windows 11(ProductType ServerNT) — 모두 고친 판(.10251 · 4.8.9366.0)'; iis = $true; u = '10.0.26100.10251'; w4 = '4.8.9366.0'; w2 = '2.0.50727.9192'; pt = 'ServerNT'; expect = 6; say = '다중 세션' },
    @{ id = 'X2'; what = '2019 · .NET 4.8 처음 판 줄(4.8.3761.0)'; iis = $true; u = '10.0.17763.9625'; w4 = '4.8.3761.0'; w2 = '2.0.50727.9077'; pt = 'ServerNT'; expect = 2; say = '4\.8\.4813\.0' },
    @{ id = 'X3'; what = 'v4 의 32비트 사본만 판이 없다(64 는 고친 판)'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; w4x86 = '-'; pt = 'ServerNT'; expect = 6; say = '버전을 읽지 못했거나' },
    @{ id = 'X4'; what = '3.5 의 32비트 사본만 판이 없다(64 는 고친 판)'; iis = $true; u = '10.0.20348.6019'; w4 = '4.8.4813.0'; w2 = '2.0.50727.9192'; w2x86 = '-'; pt = 'ServerNT'; expect = 6; say = '3\.5\)의 System\.Web\.dll 버전을' },
    @{ id = 'X5'; what = '목록 밖 Windows(10.0.22621 — 23H2)의 낮은 .NET 4.8.1(4.8.9344.0) — 고친 업데이트가 없다'; iis = $true; u = '10.0.22621.6000'; w4 = '4.8.9344.0'; pt = 'WinNT'; expect = 2; say = '4\.8\.9366\.0' },
    @{ id = 'X6'; what = '옛 Server 2025(26100.4000) — 두 고친 판 모두 아래'; iis = $true; u = '10.0.26100.4000'; w4 = '4.8.9366.0'; pt = 'ServerNT'; expect = 2; say = 'KB5143580' }
)

function New-FileRecord([string] $path, [string] $version) {
    $r = [ordered]@{ path = $path; size = 300000; mtime = '2026-12-09T00:00:00Z'; sha256 = ('0' * 64) }
    if ($version -and $version -ne '-') { $r.version = $version }
    [pscustomobject]$r
}

# 칸이 없을 수 있는 수집본(그 subject 가 0건) — 있으면 바꾸고 없으면 붙인다.
function Set-Prop($o, [string] $name, $value) {
    if ($o.PSObject.Properties[$name]) { $o.$name = $value } else { $o | Add-Member -NotePropertyName $name -NotePropertyValue $value }
}

# 실물 수집본에서 이 룰이 보는 레코드를 빼고, 칸의 레코드를 넣는다. 다 보지 못한 표지(거부 · 잘림)는 지운다 — 칸의 판정만 잰다.
function New-CaseArtifacts($base, $c) {
    $a = $base | ConvertTo-Json -Depth 40 | ConvertFrom-Json
    $files = @($a.file | Where-Object { $_ -and $_.path -notmatch '(?i)\\(System\.Web|iisutil)\.dll$' })
    if ($c.u) { $files += New-FileRecord $pIis $c.u }
    if ($c.w4) {
        $files += New-FileRecord $p64 $c.w4
        $files += New-FileRecord $p32 $(if ($c.w4x86) { $c.w4x86 } else { $c.w4 })
    }
    if ($c.w2) {
        $files += New-FileRecord $q64 $c.w2
        $files += New-FileRecord $q32 $(if ($c.w2x86) { $c.w2x86 } else { $c.w2 })
    }
    Set-Prop $a 'file' $files
    $svc = @($a.service | Where-Object { $_ -and $_.id -ne 'W3SVC' })
    if ($c.iis) {
        $svc += [pscustomobject][ordered]@{ id = 'W3SVC'; name = 'World Wide Web Publishing Service'; state = 'unknown'; start_type = 'auto'
            image_path = '%SystemRoot%\system32\svchost.exe -k iissvcs' }
    }
    Set-Prop $a 'service' $svc
    $vals = @($a.registry_value | Where-Object { $_ -and $_.key -notmatch '(?i)\\ProductOptions$' })
    if ($c.pt) { $vals += [pscustomobject][ordered]@{ hive = 'HKLM'; key = $poKey; name = 'ProductType'; type = 'REG_SZ'; data = $c.pt } }
    Set-Prop $a 'registry_value' $vals
    $keys = @($a.registry_key | Where-Object { $_ -and $_.key -notmatch '(?i)\\RebootPending$' })
    if ($c.rp) { $keys += [pscustomobject][ordered]@{ hive = 'HKLM'; key = $rpKey; subkeys = @(); values = @() } }
    Set-Prop $a 'registry_key' $keys
    Set-Prop $a.scope 'truncated' $false
    Set-Prop $a.scope 'denied_dirs' 0
    if ($a.scope.PSObject.Properties['denied_paths']) { $a.scope.denied_paths = @() }
    $a
}

try {
    Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $pkgRoot)
    Invoke-Command -Session $session -ArgumentList $g -ScriptBlock {
        param($g)
        if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
        New-Item -ItemType Directory -Force "$g\plugins", "$g\out", "$g\state" -ErrorAction Stop | Out-Null
    }
    Copy-GuestFile -Session $session -Source $exe -Destination "$g\remedy.exe"
    Copy-Item -LiteralPath (Join-Path $pkgRoot "plugins\$rule") -Destination "$g\plugins" -ToSession $session -Recurse -Force

    # R1 — 실물: scan 의 종료 코드 = 같은 랩의 수집본을 evaluate 한 종료 코드.
    $scan = Invoke-GuestExe -Session $session -Path "$g\remedy.exe" -WorkingDirectory $g `
        -Arguments @('scan', '--plugin', "$g\plugins\$rule\plugin.yaml", '--out-dir', "$g\out\R1", '--state-dir', "$g\state")
    [IO.File]::WriteAllText((Join-Path $logRoot 'R1-scan.txt'), ("exit={0}`n{1}{2}" -f $scan.exit, $scan.out, $scan.err), $utf8)
    $col = Invoke-GuestExe -Session $session -Path "$g\remedy.exe" -WorkingDirectory $g `
        -Arguments @('collect', '--plugin', "$g\plugins\$rule\plugin.yaml", '--out', "$g\base.json")
    $baseFile = Join-Path $logRoot 'base.json'
    Copy-Item -FromSession $session -LiteralPath "$g\base.json" -Destination $baseFile -Force
    $baseEval = Invoke-HostRemedy @('evaluate', '--artifacts', $baseFile, '--plugin', $pluginYaml, '--out', (Join-Path $logRoot 'R1-eval.json'))
    [IO.File]::WriteAllText((Join-Path $logRoot 'R1-eval.txt'), ("exit={0}`n{1}" -f $baseEval.exit, $baseEval.screen), $utf8)
    $base = [IO.File]::ReadAllText($baseFile) | ConvertFrom-Json
    $seen = @($base.file | Where-Object { $_ } | ForEach-Object { '{0}={1}' -f $_.path, $_.version })
    $w3 = @($base.service | Where-Object { $_ -and $_.id -eq 'W3SVC' }).Count
    $pt = @($base.registry_value | Where-Object { $_ -and $_.name -eq 'ProductType' } | ForEach-Object { $_.data }) -join ','
    Note ("실물 — collect 종료 {0} · W3SVC {1} · ProductType {2} · 파일 {3}" -f $col.exit, $w3, $pt, ($seen -join ' · '))
    $ok = ($scan.exit -eq $baseEval.exit) -and (@(0, 2, 6) -contains [int]$scan.exit)
    Check 'R1' '실물 — scan 의 종료 코드 = 그 수집본의 evaluate 종료 코드(0 · 2 · 6)' $ok ('scan {0} · evaluate {1}' -f $scan.exit, $baseEval.exit)

    foreach ($c in $cases) {
        $a = New-CaseArtifacts $base $c
        $af = Join-Path $logRoot "$($c.id).json"
        [IO.File]::WriteAllText($af, ($a | ConvertTo-Json -Depth 40), $utf8)
        $r = Invoke-HostRemedy @('evaluate', '--artifacts', $af, '--plugin', $pluginYaml, '--out', (Join-Path $logRoot "$($c.id)-eval.json"))
        [IO.File]::WriteAllText((Join-Path $logRoot "$($c.id).txt"), ("exit={0}`n{1}" -f $r.exit, $r.screen), $utf8)
        $okExit = ($r.exit -eq $c.expect)
        $okSay = $true
        if ($c.say) { $okSay = $r.screen -match $c.say }
        Check $c.id ('{0} → {1}' -f $c.what, $c.expect) ($okExit -and $okSay) `
            ('종료 {0}{1}' -f $r.exit, $(if ($c.say) { ' · 화면 ' + $(if ($okSay) { "'$($c.say)' 있음" } else { "'$($c.say)' 없음" }) } else { '' }))
    }

    # S1 — 룰 파일의 ko 문구(라벨 · 까닭 · 꼭 할 일 · 이름)에 내부 낱말(판 · 갈래)이 없다.
    $koLines = @(Get-Content -LiteralPath $pluginYaml -Encoding UTF8 | Where-Object { $_ -match '^\s*-?\s*\{?\s*ko:' -or $_ -match '^\s+ko:' })
    $bad = @($koLines | Where-Object { $_ -match '판|갈래' })
    Check 'S1' "룰 파일의 ko 문구 $($koLines.Count)줄에 내부 낱말(판 · 갈래) 0" ($bad.Count -eq 0 -and $koLines.Count -gt 0) $(if ($bad.Count) { $bad -join ' / ' } else { '없음' })
}
catch {
    Check 'E0' '하네스가 끝까지 돌았다' $false $_.Exception.Message
}
finally {
    try {
        $left = Invoke-Command -Session $session -ArgumentList $g -ScriptBlock {
            param($g)
            if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
            Test-Path -LiteralPath $g
        }
        Check 'C1' '치운 뒤 작업 폴더가 남지 않았다' (-not $left) $(if ($left) { $g } else { '없음' })
    } catch {
        Check 'C1' '치운 뒤 작업 폴더가 남지 않았다' $false ('치우지 못했다: ' + $_.Exception.Message)
    } finally { Remove-PSSession $session }
}
Note ("끝 {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Note ("판정 {0}/{1} · 실패 {2}" -f $pass, $total, $fail)
if ($fail -eq 0) { exit 0 } else { exit 1 }
