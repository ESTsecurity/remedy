#Requires -Version 5.1
# 룰: nemesiis-compromise-1-check — 묶어 낸 출시의 필수 점검 ① 과 PR CI 가 이 하네스를 찾아 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 입력: 없음
# rc 묶음: nemesiis-compromise
# 하네스 표: Windows 랩(러너 · 랩 VM) | NemesIIS 침해 흔적 점검(탐지만) — 웜 · 공격의 예약 작업 셋과 시작 폴더 스크립트(모든 사용자 · 사용자마다)는 홀로 위협, 비슷한 이름은 0 · 스테이징 자리 · 이름 · 랜섬웨어 이름 꼴 · 웜과 도구 이름 · 명령 출력 · 웹셸 이름 꼴 · 채굴기 폴더는 흔적 0 · 출처가 밝힌 SHA-256 스물넷은 실물 수집본에 넣어 evaluate 로 각각 위협 · 모르는 해시와 백신 예외는 0 · IIS 컴파일 캐시의 default.aspx 빌드 기록은 로더 호출 · 운반체 경로를 담으면 위협, 정상 꼴은 흔적 0
<#
.SYNOPSIS
    NemesIIS 침해 흔적 점검 룰(nemesiis-compromise-1-check · 탐지만)을 랩에서 잰다 — 놓은 꼴마다 종료 코드와 흔적 · 위협 수,
    그리고 출처가 밝힌 SHA-256 마다의 판정.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본, 또는 `New-DevPackage.ps1` 로 꾸린 개발 꾸러미). 그
    remedy.exe 와 그 안의 `plugins\nemesiis-compromise-1-check` 를 그대로 쓴다.

    # 무해한가

    실검체는 없다. 예약 작업은 이름만 출처와 같고 동작은 `cmd.exe /c exit` 다(만들기만 하고 돌리지 않는다). 파일은 PE 가 아닌
    작은 자리 채우기다(실행하지 않는다). 놓은 것은 칸마다, 그리고 끝에 모두 치운다. 치우는 자리가 시작 전에 이미 있으면(랩에
    원래 있던 것) 건드리지 않고 멈춘다.

    # 해시 칸은 왜 넣어 재나

    출처가 밝힌 SHA-256 과 같은 파일은 실검체 없이는 만들 수 없다. 그래서 그 칸은 랩의 실물 수집본(아무것도 놓지 않은 상태)에
    파일 레코드 하나를 넣어 호스트의 evaluate 로 잰다(nemesiis-check 하네스와 같은 꼴). 해시 스물넷은 출처에서 글자로 대조한
    값을 이 스크립트가 따로 든다 — 룰의 값에 오타가 있으면 그 칸이 실패한다.

    # 무엇을 재나

      N  아무것도 없음 1 — 0 · 위협 0(정상 Edge 예약 작업과 System32 의 svchost.exe 가 있는 랩)
      T  예약 작업 5 — WinDefUpd(30분마다 · SYSTEM) 2 · WinDefUpdBoot(로그온 · SYSTEM) 2 · MicrosoftEdgeUpdateTask1a2b 2 ·
         비슷한 이름 WinDefUpdate 0 · MicrosoftEdgeUpdateTask1a2b3(16진 다섯) 0
      S  시작 폴더 4 — 모든 사용자의 MicrosoftEdgeUpdate.cmd 2 · 사용자마다(랩 계정)의 같은 이름 2 · 다른 이름 Other.cmd 0 ·
         SYSTEM 프로필의 같은 이름 2(서비스 계정 — %ALLUSERPROFILES% 가 펴지 않아 따로 적은 뿌리)
      F  흔적 9 — Windows\Temp 의 gp.exe · svchost.exe · ProgramData 의 b.bat · pwsh.exe · System32 의 svchost.abcde.exe ·
         Temp 의 sihosts.exe 와 ProgramData 의 iis.exe · Temp 의 o_a1b2c3.txt · 웹 루트의 _vti_1a2b3c.aspx · ProgramData\netsvc
         의 파일 · Huntress 가 이름을 밝힌 nms_stage.exe · recovery-stage.ps1 · m15.dll · tesst.json — 모두 0 이고 흔적 수가 는다 ·
         다른 이름 tool.exe 는 흔적이 늘지 않는다
      F' 흔적 3 — Huntress 가 이름을 밝힌 Temp 의 nemesis_url-main_<PID>.txt · ProgramData 의 DeviceHealth_marker_<16진 10자>.txt ·
         FileEncryptor20.dll — 모두 0 이고 흔적 수가 는다(F10 ~ F12)
      L  빌드 기록 6 — Temporary ASP.NET Files 의 default.aspx.<16진>.compiled 가 로더 호출(Framework64 v4) · 운반체 경로
         (Framework v4 · Framework64 v2)를 담으면 2 · 정상 꼴과 WinSxS 없는 aspnet_webadmin 은 0(흔적이 는다) · 로더 호출을 담아도
         about.aspx 의 빌드 기록은 0(보지 않는 꼴 · 흔적도 늘지 않는다). 빌드 기록은 정상 꼴의 XML 에 virtualPath 만 바꾼 무해한 파일이다
      L' 증거 순서 1 — 정상 default.aspx 빌드 기록 열하나와 로더의 빌드 기록을 함께 두면 2 이고, scan.json 의 증거 차례(메뉴의 찾은
         것 목록이 그 차례로 앞 10줄을 보인다)에서 loader-compiled 가 앞 10 안에 선다(L7)
      H  해시 26 — 출처의 SHA-256 스물넷을 하나씩 넣으면 2(웹셸은 웹 루트 · 랜섬웨어는 System32 의 svchost.<5자>.exe · 나머지는
         Temp) · 모르는 해시 0 · ProgramData\netsvc 백신 예외만 0(흔적)
      R  실물 1 — 랩에서 scan 의 종료 코드 = 그 scan 이 남긴 수집본(artifacts.json — 빌드 기록의 본문을 담은 뒤의 것)을 evaluate 한
         종료 코드(collect 단독은 끝나는지만 본다)
      C  치우기 1 — 놓은 것이 남지 않는다
      칸은 모두 57이다.

    `-LogDir` 에 칸마다 화면(`<칸>.txt`) · 수집본과 summary.txt 를 남긴다. 끝줄은 `판정 N/T · 실패 M` 이다.
    종료 코드: 0 = 모든 칸 통과 · 1 = 하나라도 실패.

.EXAMPLE
    .\testbed\harness\host\Invoke-NemesiisCompromiseVerify.ps1 -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\nemesiis-compromise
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

$rule = 'nemesiis-compromise-1-check'
$pkgRoot = (Resolve-Path -LiteralPath $Package).Path
$exe = Join-Path $pkgRoot 'remedy.exe'
$pluginYaml = Join-Path $pkgRoot "plugins\$rule\plugin.yaml"
foreach ($p in @($exe, $pluginYaml)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "없다: $p" }
}
$logRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogDir)
New-Item -ItemType Directory -Force $logRoot | Out-Null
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

# 출처에서 글자로 대조한 SHA-256(2026-12-16) — 룰의 값과 따로 든다.
$hashes = [ordered]@{
    'H01' = @{ h = '3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647'; at = 'temp'; what = 'Microsoft — iis.exe / iisadmin.exe.exe 로더' }
    'H02' = @{ h = '9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83'; at = 'temp'; what = 'Microsoft — 로더' }
    'H03' = @{ h = '02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41'; at = 'temp'; what = 'Microsoft — 웜' }
    'H04' = @{ h = '31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3'; at = 'temp'; what = 'Microsoft — 웜' }
    'H05' = @{ h = '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7'; at = 'sys32'; what = 'ThreatDown — Weaxor 랜섬웨어' }
    'H06' = @{ h = '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820'; at = 'www'; what = 'Huntress CSV — 웹셸' }
    'H07' = @{ h = '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3'; at = 'temp'; what = 'Huntress CSV' }
    'H08' = @{ h = '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0'; at = 'temp'; what = 'Huntress CSV — recovery-stage.ps1' }
    'H09' = @{ h = '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96'; at = 'temp'; what = 'Huntress CSV — Administrator_svc.ps1' }
    'H10' = @{ h = '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa'; at = 'temp'; what = 'Huntress CSV' }
    'H11' = @{ h = '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2'; at = 'temp'; what = 'Huntress CSV' }
    'H12' = @{ h = '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb'; at = 'temp'; what = 'Huntress CSV — 채굴기 설치 스크립트' }
    'H13' = @{ h = '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257'; at = 'temp'; what = 'Huntress CSV' }
    'H14' = @{ h = '65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a'; at = 'temp'; what = 'Huntress CSV — nms_stage.exe' }
    'H15' = @{ h = '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe'; at = 'temp'; what = 'Huntress CSV' }
    'H16' = @{ h = '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9'; at = 'temp'; what = 'Huntress CSV — 1.ps1' }
    'H17' = @{ h = '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9'; at = 'temp'; what = 'Huntress CSV — EfsRuntime.cs.gz' }
    'H18' = @{ h = '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64'; at = 'temp'; what = 'Huntress CSV — Invoke-ConPtyShell.ps1' }
    'H19' = @{ h = '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd'; at = 'temp'; what = 'Huntress CSV — 내려받기 스크립트' }
    'H20' = @{ h = '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28'; at = 'temp'; what = 'Huntress CSV — godpotato-net4.exe' }
    'H21' = @{ h = '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b'; at = 'temp'; what = 'Huntress CSV — 채굴기 드로퍼' }
    'H22' = @{ h = 'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636'; at = 'temp'; what = 'Huntress CSV' }
    'H23' = @{ h = 'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0'; at = 'temp'; what = 'Huntress CSV — svchost malware' }
    'H24' = @{ h = 'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41'; at = 'temp'; what = 'Huntress CSV — nw.exe' }
}

# 놓을 것 — 칸 id · 할 일 · 기대(종료 · 위협 수 · 흔적이 앞 칸보다 느는가).
$cases = @(
    @{ id = 'N1'; what = '아무것도 없음'; tasks = @(); files = @(); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'T1'; what = '예약 작업 WinDefUpd(30분마다 · SYSTEM)'; tasks = @('WinDefUpd|MINUTE'); files = @(); expect = 2; threats = 1 },
    @{ id = 'T2'; what = '예약 작업 WinDefUpdBoot(로그온 · SYSTEM)'; tasks = @('WinDefUpdBoot|ONLOGON'); files = @(); expect = 2; threats = 1 },
    @{ id = 'T3'; what = '예약 작업 MicrosoftEdgeUpdateTask1a2b'; tasks = @('MicrosoftEdgeUpdateTask1a2b|DAILY'); files = @(); expect = 2; threats = 1 },
    @{ id = 'T4'; what = '비슷한 이름 WinDefUpdate'; tasks = @('WinDefUpdate|DAILY'); files = @(); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'T5'; what = '16진 다섯 MicrosoftEdgeUpdateTask1a2b3'; tasks = @('MicrosoftEdgeUpdateTask1a2b3|DAILY'); files = @(); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'S1'; what = '모든 사용자 시작 폴더의 MicrosoftEdgeUpdate.cmd'; tasks = @(); files = @('<PD>\Microsoft\Windows\Start Menu\Programs\StartUp\MicrosoftEdgeUpdate.cmd'); expect = 2; threats = 1 },
    @{ id = 'S2'; what = '사용자마다 시작 폴더의 MicrosoftEdgeUpdate.cmd(랩 계정)'; tasks = @(); files = @('<UP>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd'); expect = 2; threats = 1 },
    @{ id = 'S3'; what = '모든 사용자 시작 폴더의 다른 이름 Other.cmd'; tasks = @(); files = @('<PD>\Microsoft\Windows\Start Menu\Programs\StartUp\Other.cmd'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'S4'; what = 'SYSTEM 프로필 시작 폴더의 MicrosoftEdgeUpdate.cmd'; tasks = @(); files = @('<SR>\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd'); expect = 2; threats = 1 },
    @{ id = 'F1'; what = 'Windows\Temp 의 gp.exe · svchost.exe(스테이징 이름)'; tasks = @(); files = @('<SR>\Temp\gp.exe', '<SR>\Temp\svchost.exe'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F2'; what = 'ProgramData 의 b.bat · pwsh.exe(스테이징 이름)'; tasks = @(); files = @('<PD>\b.bat', '<PD>\pwsh.exe'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F3'; what = 'System32 의 svchost.abcde.exe(랜섬웨어 이름 꼴)'; tasks = @(); files = @('<SR>\System32\svchost.abcde.exe'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F4'; what = 'Temp 의 sihosts.exe · ProgramData 의 iis.exe(웜 · 로더 이름)'; tasks = @(); files = @('<SR>\Temp\sihosts.exe', '<PD>\iis.exe'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F5'; what = 'Temp 의 o_a1b2c3.txt(명령 출력 이름 꼴)'; tasks = @(); files = @('<SR>\Temp\o_a1b2c3.txt'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F6'; what = '웹 루트의 aspnet_client\_vti_1a2b3c.aspx(웹셸 이름 꼴)'; tasks = @(); files = @('<SD>\inetpub\wwwroot\aspnet_client\_vti_1a2b3c.aspx'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F7'; what = 'ProgramData\netsvc 의 파일(채굴기 폴더)'; tasks = @(); files = @('<PD>\netsvc\netsvc.exe'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F8'; what = 'Temp 의 다른 이름 tool.exe — 흔적이 늘지 않는다'; tasks = @(); files = @('<SR>\Temp\remedy-lab-tool.exe'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'F9'; what = 'Huntress 가 이름을 밝힌 nms_stage.exe · m15.dll(Temp) · recovery-stage.ps1 · tesst.json(ProgramData)'; tasks = @(); files = @('<SR>\Temp\nms_stage.exe', '<SR>\Temp\m15.dll', '<PD>\recovery-stage.ps1', '<PD>\tesst.json'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F10'; what = 'Temp 의 nemesis_url-main_4321.txt(IIS 작업자의 스테이징 기록 이름 꼴)'; tasks = @(); files = @('<SR>\Temp\nemesis_url-main_4321.txt'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F11'; what = 'ProgramData 의 DeviceHealth_marker_0123456789.txt(랜섬웨어 단계 표지 이름 꼴)'; tasks = @(); files = @('<PD>\DeviceHealth_marker_0123456789.txt'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'F12'; what = 'ProgramData 의 FileEncryptor20.dll(랜섬웨어 모듈 이름)'; tasks = @(); files = @('<PD>\FileEncryptor20.dll'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'L1'; what = 'Framework64 v4 의 default.aspx 빌드 기록 — 로더 호출을 담음'; tasks = @(); files = @('<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.4109f78d.compiled|loader'); expect = 2; threats = 1 },
    @{ id = 'L2'; what = 'Framework v4 의 default.aspx 빌드 기록 — 운반체 경로(WinSxS · aspnet_webadmin)를 담음'; tasks = @(); files = @('<T32>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.9aca5cb.compiled|carrier'); expect = 2; threats = 1 },
    @{ id = 'L3'; what = 'Framework64 v2(.NET 3.5)의 default.aspx 빌드 기록 — 운반체 경로를 담음'; tasks = @(); files = @('<T64v2>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.1f2e3d4c.compiled|carrier'); expect = 2; threats = 1 },
    @{ id = 'L4'; what = 'default.aspx 의 정상 빌드 기록 — 흔적만'; tasks = @(); files = @('<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.cdcab7d2.compiled|normal'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'L5'; what = 'WinSxS 없이 aspnet_webadmin 만 담은 default.aspx 빌드 기록 — 흔적만'; tasks = @(); files = @('<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.0a1b2c3d.compiled|nearmiss'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'L6'; what = '로더 호출을 담았지만 about.aspx 의 빌드 기록 — 보지 않는 꼴(흔적도 없음)'; tasks = @(); files = @('<T64>\remedylab\1a2b3c4d\5e6f7a8b\about.aspx.4109f78d.compiled|loader'); expect = 0; threats = 0; tracesUp = $false },
    # 메뉴의 찾은 것 목록은 증거 id 의 사전순이고 앞 10줄만 보인다 — 정상 빌드 기록 열하나가 있어도 위협이 그 안에 서는가.
    @{ id = 'L7'; what = '정상 default.aspx 빌드 기록 열하나와 로더의 빌드 기록 — 위협이 찾은 것 목록의 앞 10줄 안'; tasks = @(); files = @(@(1..11 | ForEach-Object { '<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.a{0:x7}.compiled|normal' -f $_ }) + '<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.4109f78d.compiled|loader'); expect = 2; threats = 1; order = 'loader-compiled' }
)

# 게스트의 도구 — 놓기 · 치우기 · 남은 것. 칸마다 같은 세션에서 다시 정의한다(Invoke-Command 는 범위를 잇지 않는다).
$guestTools = {
    $taskNames = @('WinDefUpd', 'WinDefUpdBoot', 'MicrosoftEdgeUpdateTask1a2b', 'WinDefUpdate', 'MicrosoftEdgeUpdateTask1a2b3')
    function Expand-Lab([string] $p) {
        $net = "$env:SystemRoot\Microsoft.NET"
        $q = $p.Replace('<T64v2>', "$net\Framework64\v2.0.50727\Temporary ASP.NET Files")
        $q = $q.Replace('<T64>', "$net\Framework64\v4.0.30319\Temporary ASP.NET Files").Replace('<T32>', "$net\Framework\v4.0.30319\Temporary ASP.NET Files")
        $q.Replace('<SR>', $env:SystemRoot).Replace('<PD>', $env:ProgramData).Replace('<SD>', $env:SystemDrive).Replace('<UP>', $env:USERPROFILE)
    }
    # 빌드 기록(.compiled) 자리 채우기 — 정상 빌드 기록의 꼴(XML · <preserve>)에 virtualPath 만 칸마다 바꾼다. 로더 코드가 아니라
    # 룰의 YARA 가 보는 낱말만 든 무해한 XML 이다.
    $compiledPath = @{
        loader   = '/remedylab/Reflection.Assembly.Load/default.aspx'
        carrier  = '/remedylab/../Windows/WinSxS/x86_netfx4-aspnet_webadmin_remedylab/default.aspx'
        normal   = '/default.aspx'
        nearmiss = '/aspnet_webadmin/default.aspx'
    }
    # 랩에 IIS 를 깔고 컴파일한 정상 페이지 빌드 기록의 꼴(2026-12-17 — UTF-8 BOM · <preserve resultType="3" …> · 287 ~ 441바이트)이다.
    function Get-CompiledBytes([string] $vp) {
        $xml = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<preserve resultType=`"3`" virtualPath=`"$vp`" hash=`"88eec7b1a`" filehash=`"43131ee19a3e`" flags=`"110000`" assembly=`"App_Web_remedy01`" type=`"ASP.default_aspx`">`r`n    <filedeps>`r`n        <filedep name=`"$vp`" />`r`n    </filedeps>`r`n</preserve>"
        [byte[]](0xEF, 0xBB, 0xBF) + [Text.Encoding]::UTF8.GetBytes($xml)
    }
    $fileList = @('<PD>\Microsoft\Windows\Start Menu\Programs\StartUp\MicrosoftEdgeUpdate.cmd',
        '<UP>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd',
        '<PD>\Microsoft\Windows\Start Menu\Programs\StartUp\Other.cmd', '<SR>\Temp\gp.exe', '<SR>\Temp\svchost.exe', '<PD>\b.bat',
        '<PD>\pwsh.exe', '<SR>\System32\svchost.abcde.exe', '<SR>\Temp\sihosts.exe', '<PD>\iis.exe', '<SR>\Temp\o_a1b2c3.txt',
        '<SD>\inetpub\wwwroot\aspnet_client\_vti_1a2b3c.aspx', '<PD>\netsvc\netsvc.exe', '<SR>\Temp\remedy-lab-tool.exe',
        '<SR>\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\MicrosoftEdgeUpdate.cmd',
        '<SR>\Temp\nms_stage.exe', '<SR>\Temp\m15.dll', '<PD>\recovery-stage.ps1', '<PD>\tesst.json',
        '<SR>\Temp\nemesis_url-main_4321.txt', '<PD>\DeviceHealth_marker_0123456789.txt', '<PD>\FileEncryptor20.dll',
        '<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.4109f78d.compiled', '<T32>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.9aca5cb.compiled',
        '<T64v2>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.1f2e3d4c.compiled', '<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.cdcab7d2.compiled',
        '<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.0a1b2c3d.compiled', '<T64>\remedylab\1a2b3c4d\5e6f7a8b\about.aspx.4109f78d.compiled')
    $fileList += @(1..11 | ForEach-Object { '<T64>\remedylab\1a2b3c4d\5e6f7a8b\default.aspx.a{0:x7}.compiled' -f $_ })
    # 빌드 기록을 두는 이 하네스만의 폴더 — 시작 전에 있으면 멈춘다(Get-Leftover).
    $probeDirs = @('<T64>\remedylab', '<T32>\remedylab', '<T64v2>\remedylab')
    function Get-Leftover {
        $left = @()
        foreach ($t in $taskNames) {
            & schtasks.exe /Query /TN $t 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $left += "예약 작업 $t" }
        }
        foreach ($f in $fileList) { $x = Expand-Lab $f; if (Test-Path -LiteralPath $x) { $left += $x } }
        if (Test-Path -LiteralPath (Expand-Lab '<PD>\netsvc')) { $left += (Expand-Lab '<PD>\netsvc') }
        foreach ($d in $probeDirs) { $x = Expand-Lab $d; if (Test-Path -LiteralPath $x) { $left += $x } }
        $left
    }
    function Clear-Layout([string[]] $madeDirs) {
        foreach ($t in $taskNames) { & schtasks.exe /Delete /TN $t /F 2>$null | Out-Null }
        foreach ($f in $fileList) { $x = Expand-Lab $f; if (Test-Path -LiteralPath $x) { Remove-Item -LiteralPath $x -Force } }
        # 이 하네스가 만든 폴더만 지운다(만든 차례의 거꾸로) — 시작 전에 있던 폴더는 남긴다.
        foreach ($d in @($madeDirs)) {
            if ($d -and (Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) {
                Remove-Item -LiteralPath $d -Force
            }
        }
    }
    function New-Layout([string[]] $tasks, [string[]] $files) {
        foreach ($t in @($tasks)) {
            if (-not $t) { continue }
            $name, $kind = $t -split '\|'
            $argv = @('/Create', '/TN', $name, '/TR', "$env:SystemRoot\System32\cmd.exe /c exit", '/RU', 'SYSTEM', '/F')
            if ($kind -eq 'MINUTE') { $argv += @('/SC', 'MINUTE', '/MO', '30') }
            elseif ($kind -eq 'ONLOGON') { $argv += @('/SC', 'ONLOGON') }
            else { $argv += @('/SC', 'DAILY', '/ST', '03:00') }
            & schtasks.exe @argv 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "예약 작업을 만들지 못했다: $name" }
        }
        foreach ($f in @($files)) {
            if (-not $f) { continue }
            # '<자리>|<꼴>' 이면 빌드 기록(.compiled)의 XML 을, 아니면 PE 가 아닌 자리 채우기를 쓴다.
            $spot, $ck = $f -split '\|'
            $x = Expand-Lab $spot
            New-Item -ItemType Directory -Force (Split-Path -Parent $x) | Out-Null
            if ($ck) {
                if (-not $compiledPath.ContainsKey($ck)) { throw "모르는 빌드 기록 꼴: $ck" }
                [IO.File]::WriteAllBytes($x, [byte[]](Get-CompiledBytes $compiledPath[$ck]))
            } else {
                [IO.File]::WriteAllBytes($x, [Text.Encoding]::ASCII.GetBytes('REMEDY-LAB placeholder' + [char]0))
            }
            if (-not (Test-Path -LiteralPath $x)) { throw "놓지 못했다: $x" }
        }
    }
}

# 호스트에서 꾸러미의 remedy.exe 를 부른다 — 언어 ko · 출력 UTF-8(러너의 로케일은 영어다 · Invoke-GuestExe 와 같은 꼴).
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
function Read-Counts([string] $screen) {
    $traces = -1; $threats = -1
    if ($screen -match '흔적 (\d+)건') { $traces = [int]$Matches[1] }
    if ($screen -match '위협 (\d+)건') { $threats = [int]$Matches[1] }
    [pscustomobject]@{ traces = $traces; threats = $threats }
}
function Invoke-Scan([string] $tag) {
    $r = Invoke-GuestExe -Session $session -Path "$g\remedy.exe" -WorkingDirectory $g `
        -Arguments @('scan', '--plugin', "$g\plugins\$rule\plugin.yaml", '--out-dir', "$g\out\$tag", '--state-dir', "$g\state")
    $screen = [string]$r.out + [string]$r.err
    [IO.File]::WriteAllText((Join-Path $logRoot "$tag.txt"), ("exit={0}`n{1}" -f $r.exit, $screen), $utf8)
    $n = Read-Counts $screen
    [pscustomobject]@{ exit = $r.exit; traces = $n.traces; threats = $n.threats }
}
function Set-Prop($o, [string] $name, $value) {
    if ($o.PSObject.Properties[$name]) { $o.$name = $value } else { $o | Add-Member -NotePropertyName $name -NotePropertyValue $value }
}

$addr = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $addr
$g = 'C:\remedy-probe'

# 이미 있으면(랩에 원래 있던 것 · 앞 회차가 남긴 것) 건드리지 않고 멈춘다.
try {
    $pre = Invoke-Command -Session $session -ArgumentList $guestTools.ToString() -ScriptBlock {
        param($tools)
        . ([scriptblock]::Create($tools))
        @(Get-Leftover)
    }
} catch { Remove-PSSession $session; throw }
$already = @($pre | Where-Object { $_ })
if ($already.Count -gt 0) {
    Remove-PSSession $session
    Note ('멈춤 — 랩에 이미 있다(건드리지 않았다): ' + ($already -join ' · '))
    throw ('랩에 이미 있다 — 건드리지 않고 멈춘다: ' + ($already -join ' · '))
}

$madeDirs = @()
try {
    Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $pkgRoot)
    # 놓을 자리 가운데 없는 폴더 — 이 하네스가 만들고 끝에 지운다(깊은 것부터).
    $madeDirs = @(Invoke-Command -Session $session -ArgumentList $g -ScriptBlock {
        param($g)
        if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
        New-Item -ItemType Directory -Force "$g\plugins", "$g\out", "$g\state" -ErrorAction Stop | Out-Null
        $sp = "$env:SystemRoot\System32\config\systemprofile\AppData"
        $want = @("$env:SystemDrive\inetpub", "$env:SystemDrive\inetpub\wwwroot", "$env:SystemDrive\inetpub\wwwroot\aspnet_client", "$env:ProgramData\netsvc",
            $sp, "$sp\Roaming", "$sp\Roaming\Microsoft", "$sp\Roaming\Microsoft\Windows", "$sp\Roaming\Microsoft\Windows\Start Menu",
            "$sp\Roaming\Microsoft\Windows\Start Menu\Programs", "$sp\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
        # 빌드 기록 자리 — 판 폴더 · Temporary ASP.NET Files 가 없는 랩(IIS 없음 · .NET 3.5 없음)이면 그 사슬도 만들고 지운다.
        $net = "$env:SystemRoot\Microsoft.NET"
        foreach ($v in @("$net\Framework64\v4.0.30319", "$net\Framework\v4.0.30319", "$net\Framework64\v2.0.50727")) {
            $want += @($v, "$v\Temporary ASP.NET Files", "$v\Temporary ASP.NET Files\remedylab", "$v\Temporary ASP.NET Files\remedylab\1a2b3c4d",
                "$v\Temporary ASP.NET Files\remedylab\1a2b3c4d\5e6f7a8b")
        }
        $made = @($want | Where-Object { -not (Test-Path -LiteralPath $_) })
        [array]::Reverse($made)
        $made
    })
    Copy-GuestFile -Session $session -Source $exe -Destination "$g\remedy.exe"
    Copy-Item -LiteralPath (Join-Path $pkgRoot "plugins\$rule") -Destination "$g\plugins" -ToSession $session -Recurse -Force

    # 실제로 놓는 칸 — 칸마다 놓기 → 검사 → 치우기.
    $baseTraces = -1
    foreach ($c in $cases) {
        Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $c.tasks, $c.files -ScriptBlock {
            param($tools, $tasks, $files)
            . ([scriptblock]::Create($tools))
            New-Layout $tasks $files
        }
        $r = Invoke-Scan $c.id
        # 증거 순서 칸 — scan.json 의 증거 id 차례(메뉴의 찾은 것 목록이 그 차례로 앞 10줄을 보인다)에서 그 규칙의 증거 자리.
        $orderNote = ''
        $orderOk = $true
        if ($c.ContainsKey('order')) {
            $sjFile = Join-Path $logRoot ("{0}-scan.json" -f $c.id)
            Copy-Item -FromSession $session -LiteralPath ("$g\out\{0}\scan.json" -f $c.id) -Destination $sjFile -Force
            $sj = [IO.File]::ReadAllText($sjFile) | ConvertFrom-Json
            $evIds = @($sj.groups | ForEach-Object { @($_.evidence) } | Where-Object { $_ })
            $orderAt = -1
            for ($i = 0; $i -lt $evIds.Count; $i++) { if ($evIds[$i].StartsWith($c.order + '#')) { $orderAt = $i; break } }
            $orderOk = ($orderAt -ge 0) -and ($orderAt -lt 10)
            $orderNote = (' · 증거 {0}개 가운데 {1} 의 첫 자리 {2}' -f $evIds.Count, $c.order, ($orderAt + 1))
        }
        Invoke-Command -Session $session -ArgumentList $guestTools.ToString() -ScriptBlock {
            param($tools)
            . ([scriptblock]::Create($tools))
            Clear-Layout @()
        }
        if ($c.id -eq 'N1') { $baseTraces = $r.traces }
        $ok = ($r.exit -eq $c.expect) -and ($r.threats -eq $c.threats) -and $orderOk
        if ($c.ContainsKey('tracesUp')) {
            if ($c.tracesUp) { $ok = $ok -and ($r.traces -gt $baseTraces) } else { $ok = $ok -and ($r.traces -eq $baseTraces) }
        }
        Check $c.id ('{0} → {1}' -f $c.what, $c.expect) $ok ('종료 {0} · 위협 {1} · 흔적 {2}(바탕 {3}){4}' -f $r.exit, $r.threats, $r.traces, $baseTraces, $orderNote)
    }

    # R1 — 실물: 아무것도 놓지 않은 랩의 scan 과, 그 scan 이 남긴 수집본(artifacts.json)의 evaluate 가 같은 종료 코드.
    # collect 단독의 수집본은 바탕으로 쓰지 않는다 — collect_extra 의 ref(빌드 기록의 본문)는 평가 뒤에 풀려 collect 에는 담기지
    # 않는다(컴파일된 default.aspx 가 있는 IIS 기계에서 evaluate 가 6 으로 갈린다). collect 는 끝나는지만 본다.
    $scan = Invoke-Scan 'R1-scan'
    $col = Invoke-GuestExe -Session $session -Path "$g\remedy.exe" -WorkingDirectory $g `
        -Arguments @('collect', '--plugin', "$g\plugins\$rule\plugin.yaml", '--out', "$g\collect.json")
    $baseFile = Join-Path $logRoot 'base.json'
    Copy-Item -FromSession $session -LiteralPath "$g\out\R1-scan\artifacts.json" -Destination $baseFile -Force
    $be = Invoke-HostRemedy @('evaluate', '--artifacts', $baseFile, '--plugin', $pluginYaml, '--out', (Join-Path $logRoot 'R1-eval.json'))
    [IO.File]::WriteAllText((Join-Path $logRoot 'R1-eval.txt'), ("exit={0}`n{1}" -f $be.exit, $be.screen), $utf8)
    Check 'R1' '실물 — scan 의 종료 코드 = 그 scan 이 남긴 수집본의 evaluate 종료 코드' (($scan.exit -eq $be.exit) -and ($col.exit -in @(0, 6))) ('scan {0} · collect {1} · evaluate {2}' -f $scan.exit, $col.exit, $be.exit)

    # H — 해시 칸: 실물 수집본에 파일 레코드 하나를 넣는다(다 보지 못한 표지는 지운다 — 칸의 판정만 잰다).
    $base = [IO.File]::ReadAllText($baseFile) | ConvertFrom-Json
    $sr = 'C:\Windows'
    $at = @{ temp = "$sr\Temp\remedy-lab-x.exe"; sys32 = "$sr\System32\svchost.abcde.exe"; www = 'C:\inetpub\wwwroot\remedy-lab-x.aspx' }
    function Test-Injected([string] $id, [string] $what, $file, $excl, [int] $expect, [int] $threats) {
        $a = $base | ConvertTo-Json -Depth 40 | ConvertFrom-Json
        $files = @($a.file | Where-Object { $_ })
        if ($file) { $files += $file }
        Set-Prop $a 'file' $files
        $ex = @($a.av_exclusion | Where-Object { $_ })
        if ($excl) { $ex += $excl }
        Set-Prop $a 'av_exclusion' $ex
        Set-Prop $a.scope 'truncated' $false
        Set-Prop $a.scope 'denied_dirs' 0
        if ($a.scope.PSObject.Properties['denied_paths']) { $a.scope.denied_paths = @() }
        $af = Join-Path $logRoot "$id.json"
        [IO.File]::WriteAllText($af, ($a | ConvertTo-Json -Depth 40), $utf8)
        $r = Invoke-HostRemedy @('evaluate', '--artifacts', $af, '--plugin', $pluginYaml, '--out', (Join-Path $logRoot "$id-eval.json"))
        [IO.File]::WriteAllText((Join-Path $logRoot "$id.txt"), ("exit={0}`n{1}" -f $r.exit, $r.screen), $utf8)
        $n = Read-Counts $r.screen
        Check $id ('{0} → {1}' -f $what, $expect) (($r.exit -eq $expect) -and ($n.threats -eq $threats)) ('종료 {0} · 위협 {1} · 흔적 {2}' -f $r.exit, $n.threats, $n.traces)
    }
    foreach ($k in $hashes.Keys) {
        $h = $hashes[$k]
        $rec = [pscustomobject][ordered]@{ path = $at[$h.at]; size = 4096; mtime = '2026-12-10T00:00:00Z'; sha256 = $h.h }
        Test-Injected $k ("SHA-256 — {0}" -f $h.what) $rec $null 2 1
    }
    $unk = [pscustomobject][ordered]@{ path = $at.temp; size = 4096; mtime = '2026-12-10T00:00:00Z'; sha256 = ('ab' * 32) }
    Test-Injected 'H25' '모르는 SHA-256' $unk $null 0 0
    $ex = [pscustomobject][ordered]@{ kind = 'path'; value = 'C:\ProgramData\netsvc'; source = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' }
    Test-Injected 'H26' 'ProgramData\netsvc 백신 예외만(흔적)' $null $ex 0 0
}
catch {
    Check 'E0' '하네스가 끝까지 돌았다' $false $_.Exception.Message
}
finally {
    try {
        # 다른 인자와 함께 넘기는 배열에는 단항 쉼표를 붙이지 않는다 — 붙이면 한 겹 더 싸여 원소 하나(세 경로를 이은 글자)로 간다.
        $left = Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $g, $madeDirs -ScriptBlock {
            param($tools, $g, $dirs)
            . ([scriptblock]::Create($tools))
            Clear-Layout $dirs
            if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
            $l = @(Get-Leftover)
            foreach ($d in @($dirs)) { if ($d -and (Test-Path -LiteralPath $d)) { $l += $d } }
            if (Test-Path -LiteralPath $g) { $l += $g }
            $l
        }
        $left = @($left | Where-Object { $_ })
        Check 'C1' '치운 뒤 남은 것 0(예약 작업 · 놓은 파일 · 만든 폴더 · 작업 폴더)' ($left.Count -eq 0) $(if ($left.Count) { $left -join ' · ' } else { '없음' })
    } catch {
        Check 'C1' '치운 뒤 남은 것 0' $false ('치우지 못했다: ' + $_.Exception.Message)
    } finally { Remove-PSSession $session }
}
Note ("끝 {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Note ("판정 {0}/{1} · 실패 {2}" -f $pass, $total, $fail)
if ($fail -eq 0) { exit 0 } else { exit 1 }
