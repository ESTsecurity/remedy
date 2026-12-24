#Requires -Version 5.1
# 룰: leaderboardcoup-1-check-windows — 묶어 낸 출시의 필수 점검 ① 과 PR CI 가 이 하네스를 찾아 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 입력: 없음
# rc 묶음: leaderboardcoup
# 하네스 표: Windows 랩(러너 · 랩 VM) | LeaderboardCoup 점검(탐지만) — 정보 탈취 악성코드 · 백도어의 자리와 이름(숨김 · 시스템 특성 포함 · 로컬 계정과 Microsoft Entra ID 계정의 사용자 폴더) · 이름을 바꾼 사본의 내용 · 백도어의 예약 작업 넷과 그 파일을 실행하는 작업 · 레지스트리 값 · 백신 예외 · 실행 중인 프로세스 · 스킬 폴더의 로더 · 실행 뒤 남는 파일 · 가짜 패키지는 홀로 위협 · 출처가 밝힌 SHA-256 열넷은 실물 수집본에 넣어 evaluate 로 각각 위협 · 비슷한 정상 이름 · 차례가 뒤바뀐 정상 폴더 · 정상 스킬 패키지 · 설치 기록만은 0 · 작업 폴더에 깐 스킬은 보지 않는 꼴 0
<#
.SYNOPSIS
    LeaderboardCoup 점검 룰(leaderboardcoup-1-check-windows · 탐지만)을 랩에서 잰다 — 놓은 꼴마다 종료 코드와 흔적 · 위협 수,
    그리고 출처가 밝힌 SHA-256 마다의 판정.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본, 또는 `New-DevPackage.ps1` 로 꾸린 개발 꾸러미). 그
    remedy.exe 와 그 안의 `plugins\leaderboardcoup-1-check-windows` 를 그대로 쓴다.

    # 무해한가

    실검체는 없다. 실행 파일은 PE 가 아닌 작은 자리 채우기거나, 앞 두 글자 'MZ' 뒤에 공개된 문자열만 적은 글이다(실행되지 않는다).
    스킬의 도우미 파일은 룰이 보는 낱말과 뜻 없는 base64 뿐이다(돌 코드가 아니다 — 실행하지도 않는다). 예약 작업은 이름과 명령
    줄만 출처와 같고 만들기만 한다(돌리지 않는다 · 가리키는 파일도 없다). EventSystem 의 레지스트리 값은 `example.invalid` 다.
    U 칸은 ProfileList 에 어느 기계에도 없는 가짜 SID 의 항목(폴더 경로 값 하나)을 만들었다가 그 칸이 끝나면 지운다. 도는 프로세스 칸은
    Windows 의 cmd.exe 사본에 그 이름을 붙여 기다리게 한다. 놓은 것은 칸마다, 그리고 끝에 모두 치운다. 치우는 자리가 시작 전에
    이미 있으면(랩에 원래 있던 것) 건드리지 않고 멈춘다.

    # 해시 칸은 왜 넣어 재나

    출처가 밝힌 SHA-256 과 같은 파일은 실검체 없이는 만들 수 없다. 그래서 그 칸은 랩의 실물 수집본(아무것도 놓지 않은 상태)에
    파일 레코드 하나를 넣어 호스트의 evaluate 로 잰다. 해시 열넷은 출처에서 글자로 대조한 값을 이 스크립트가 따로 든다 — 룰의
    값에 오타가 있으면 그 칸이 실패한다. 백신 예외도 같은 길이다(러너의 Defender 설정을 바꾸지 않는다).

    # 무엇을 재나

      N  아무것도 없음 1 — 0 · 위협 0
      S  탈취기의 자리 8 — ICM 의 dxgibudget.exe 2 · icmhost.exe 2 · 이름을 바꾼 사본(버전 정보 문자열) 2 · AppData\Local 바로
         아래의 사본(뒤에 덧붙인 글) 2 · ICM 의 다른 파일 0 · AppData\Local 의 dxgi 로
         시작하는 다른 파일 0(흔적) · 다른 자리의 dxgibudget.exe 0 · ICM 의 이름을 바꾼 백도어(회사 이름) 2
      U  사용자 폴더의 계정 3 — 같은 폴더 · 같은 파일에 레지스트리 ProfileList 의 항목만 바꾼다(가짜 SID): 항목이 없으면 0 ·
         로컬 계정(S-1-5-21-) 2 · Microsoft Entra ID 계정(S-1-12-1-) 2(엔진 1.39.3 부터 — 그 전 엔진은 이 폴더를 보지 않아
         잰 값만 `해당 없음` 으로 적고 판정에 넣지 않는다 · 룰만 바뀐 출시는 지난 공개본의 엔진을 싣는다)
      B  백도어의 자리 4 — ProgramData\Windows\Microsoft 의 RuntimeBroker.exe(파일과 폴더에 숨김 · 시스템) 2 · RuntimeBrokerA.exe 2 ·
         그 폴더의 다른 파일 0 · 차례가 뒤바뀐 정상 폴더 ProgramData\Microsoft\Windows 의 같은 이름 0
      T  예약 작업 12 — 출처가 전체 경로를 밝힌 넷 2 · 끝에 A 가 붙은 꼴 2 · 백도어 파일을 바로 실행하는 다른 이름 2(환경 변수로 적은
         꼴 · 탈취기 꼴 포함) · 다른 폴더의 같은 이름 0 · 정상 작업과 비슷한 이름 0 · 명령줄에 그 경로가 적히기만 한 작업(파일을 지우는
         정리 작업 · cmd 를 거치는 작업) 0(흔적)
      G  레지스트리 2 — EventSystem 의 값 System 2 · 다른 값 0
      P  프로세스 1 — AppData\Local 의 다른 폴더에서 도는 dxgibudget.exe 2
      K  스킬 15 — 로더(이름 그대로 · 이름을 바꾼 꼴 · 한 단계 안쪽 폴더 · Windsurf 와 .pi 자리) 2 · 실행 뒤 남는 파일 2 · 가짜
         @tsconfig/strictest · oxc-tsconfig 2 · .claude 가 .agents 로 이어진 연결(junction) 2 · 정상 스킬의 패키지 0(흔적) ·
         node_modules 밖의 index.js 0 · **작업 폴더에 깐 스킬 0(보지 않는 꼴)** · 914 KB 로더 2 와 4 MB 정상 파일 0 을
         각각 20초 안에(정규식이 긴 base64 에서 느려지지 않는가) · 실행되지 않은 로더를 이미 실행됐다고 하지 않는다
      L  설치 기록 4 — 공격자의 사이트 · 저장소가 적힌 .skill-lock.json 0(흔적) · 정상 출처 0 · 스킬이 담아 온 저장소 속의 기록 0
      O  증거 순서 1 — 정상 스킬 패키지 열하나와 로더를 함께 두면 2 이고, scan.json 의 증거 차례(메뉴의 찾은 것 목록이 그 차례로
         앞 10줄을 보인다)에서 skill-loader 가 앞 10 안에 선다
      R  실물 1 — 랩에서 scan 의 종료 코드 = 그 scan 이 남긴 수집본(artifacts.json)을 evaluate 한 종료 코드
      H  해시 14 — 로더 아홉 · 실행 뒤 남는 파일 셋 · 실행 파일 둘을 하나씩 넣으면 2
      W  가짜 패키지 이름 9 — 출처가 밝힌 이름을 하나씩 넣으면 2
      X  백신 예외 3 — 백도어 폴더 2 · 차례가 뒤바뀐 정상 폴더 0 · 이름이 이어지는 다른 폴더 0
      C  치우기 1 — 놓은 것이 남지 않는다
      칸은 모두 79다(엔진 1.39.3 전이면 U3 를 뺀 78).

    `-LogDir` 에 칸마다 화면(`<칸>.txt`) · 수집본과 summary.txt 를 남긴다. 끝줄은 `판정 N/T · 실패 M` 이다.
    종료 코드: 0 = 모든 칸 통과 · 1 = 하나라도 실패.

.EXAMPLE
    .\testbed\harness\host\Invoke-LeaderboardcoupVerify.ps1 -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\leaderboardcoup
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

$rule = 'leaderboardcoup-1-check-windows'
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

# 출처에서 글자로 대조한 SHA-256(2026-12-24) — 룰의 값과 따로 든다.
$hashes = [ordered]@{
    'H01' = @{ h = 'c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7'; at = 'skill'; what = 'JFrog — 로더(surge.sh 물결)' }
    'H02' = @{ h = '9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14'; at = 'skill'; what = 'JFrog — 로더(GitHub 물결)' }
    'H03' = @{ h = 'f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec'; at = 'skill'; what = 'JFrog — 로더(저장소 345곳)' }
    'H04' = @{ h = '837fe29c2407a753844cf4fce22d5052a12e0012e61150dc6c9cfe700dd239e7'; at = 'skill'; what = 'JFrog — 로더(큰 저장소 둘)' }
    'H05' = @{ h = 'cd72e13552dd5d1cc039665f5369614dad55633c1eb101c54394f9dabda9c592'; at = 'skill'; what = 'JFrog — oxc-tsconfig 로더' }
    'H06' = @{ h = '926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e'; at = 'skill'; what = 'JFrog — 백도어를 담은 로더' }
    'H07' = @{ h = '25b90c83f67265709b88517b7f1f31678f52c378296dc561fc3baea6dc425716'; at = 'skill'; what = 'SafeDep — 로더 v2' }
    'H08' = @{ h = 'c39414f744a998238fdec5be4fbce05245298579eec350d7bea18b32ba5ac9b0'; at = 'skill'; what = 'StepSecurity — 로더(surge.sh 물결)' }
    'H09' = @{ h = '2caa327cda3baa03154fa3927fd9667b9ea065c3cc0607a260382cb05738b16f'; at = 'skill'; what = 'Snyk — 로더(surge.sh 물결)' }
    'H10' = @{ h = 'f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b'; at = 'skill'; what = 'JFrog — 실행 뒤 남는 파일' }
    'H11' = @{ h = '6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb'; at = 'skill'; what = 'JFrog · StepSecurity — 실행 뒤 남는 파일' }
    'H12' = @{ h = '39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af'; at = 'skill'; what = 'JFrog — 실행 뒤 남는 파일(백도어 물결)' }
    'H13' = @{ h = 'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e'; at = 'icm'; what = 'JFrog — 덧붙이기 전의 탈취기' }
    'H14' = @{ h = 'ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af'; at = 'icm'; what = 'JFrog — 백도어' }
}

# 놓을 것 — 칸 id · 할 일 · 기대(종료 · 위협 수 · 흔적이 바탕보다 느는가). files 는 '<자리>|<꼴>', tasks 는 '<전체 이름>|<명령 꼴>'.
$icm = '<UP>\AppData\Local\Microsoft\Windows\ICM'
$bd = '<PD>\Windows\Microsoft'
$sk = '<UP>\.agents\skills\remedy-lab'
# 가짜 계정 — 어느 기계에도 없는 SID 둘과 폴더 하나. 항목은 칸마다 만들고 지운다(게스트의 도구가 같은 값을 든다).
$pf = '<EP>\AppData\Local\Microsoft\Windows\ICM\dxgibudget.exe'
$localSid = 'S-1-5-21-1111111111-2222222222-3333333333-4999'
$entraSid = 'S-1-12-1-1111111111-2222222222-3333333333-4444444444'
# U3 가 보는 폴더는 엔진 1.39.3 부터 본다 — 판을 읽지 못하면 그대로 잰다.
$engine = Get-RemedyEngineVersion -Exe $exe
$cases = @(
    @{ id = 'N1'; what = '아무것도 없음'; expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'S1'; what = 'ICM 의 dxgibudget.exe'; files = @("$icm\dxgibudget.exe|plain"); expect = 2; threats = 1 },
    @{ id = 'S2'; what = 'ICM 의 icmhost.exe(옛 이름)'; files = @("$icm\icmhost.exe|plain"); expect = 2; threats = 1 },
    @{ id = 'S3'; what = 'ICM 의 이름을 바꾼 사본(버전 정보 문자열)'; files = @("$icm\remedy-lab.exe|company"); expect = 2; threats = 1 },
    @{ id = 'S4'; what = 'AppData\Local 바로 아래의 사본(3 MB 뒤에 덧붙인 글)'; files = @('<UP>\AppData\Local\dxgi-remedylab.exe|padding'); expect = 2; threats = 1 },
    @{ id = 'S5'; what = 'ICM 의 다른 파일 — 폴더만으로는 위협이 아니다'; files = @("$icm\remedy-lab.exe|plain"); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'S6'; what = 'AppData\Local 의 dxgi 로 시작하는 다른 파일 — 흔적만'; files = @('<UP>\AppData\Local\dxgi-remedylab.exe|plain'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'S7'; what = '다른 자리(공용 폴더)의 dxgibudget.exe — 이름만으로는 보지 않는다'; files = @('<PUB>\dxgibudget.exe|plain'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'S8'; what = 'ICM 의 이름을 바꾼 백도어(버전 정보의 회사 이름)'; files = @("$icm\remedy-lab.exe|bdcompany"); expect = 2; threats = 1 },
    @{ id = 'U1'; what = '프로필 목록에 없는 폴더의 dxgibudget.exe — 사용자 폴더가 아니다'; files = @("$pf|plain"); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'U2'; what = '로컬 계정(S-1-5-21-)의 폴더에 있는 같은 파일'; files = @("$pf|plain"); sid = $localSid; expect = 2; threats = 1 },
    @{ id = 'U3'; what = 'Microsoft Entra ID 계정(S-1-12-1-)의 폴더에 있는 같은 파일(엔진 1.39.3 부터)'; files = @("$pf|plain"); sid = $entraSid; sinceEngine = '1.39.3'; expect = 2; threats = 1 },
    @{ id = 'B1'; what = 'ProgramData\Windows\Microsoft 의 RuntimeBroker.exe(파일 · 폴더에 숨김 · 시스템)'; files = @("$bd\RuntimeBroker.exe|plain"); hide = $true; expect = 2; threats = 1 },
    @{ id = 'B2'; what = 'ProgramData\Windows\Microsoft 의 RuntimeBrokerA.exe'; files = @("$bd\RuntimeBrokerA.exe|plain"); expect = 2; threats = 1 },
    @{ id = 'B3'; what = 'ProgramData\Windows\Microsoft 의 다른 파일'; files = @("$bd\remedy-lab.exe|plain"); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'B4'; what = '차례가 뒤바뀐 정상 폴더 ProgramData\Microsoft\Windows 의 RuntimeBroker.exe'; files = @('<PD>\Microsoft\Windows\RuntimeBroker.exe|plain'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'T1'; what = '예약 작업 SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins'; tasks = @('\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskWindowsLogins|exit'); expect = 2; threats = 1 },
    @{ id = 'T2'; what = '예약 작업 RegisterDeviceAccountChange\ProgramDataUpdate'; tasks = @('\Microsoft\Windows\RegisterDeviceAccountChange\ProgramDataUpdate|exit'); expect = 2; threats = 1 },
    @{ id = 'T3'; what = '예약 작업 EDP\ScheduledDef'; tasks = @('\Microsoft\Windows\EDP\ScheduledDef|exit'); expect = 2; threats = 1 },
    @{ id = 'T4'; what = '예약 작업 Location\MicrosoftUpdaterMachineCore'; tasks = @('\Microsoft\Location\MicrosoftUpdaterMachineCore|exit'); expect = 2; threats = 1 },
    @{ id = 'T5'; what = '끝에 A 가 붙은 예약 작업 EDP\ScheduledDefA'; tasks = @('\Microsoft\Windows\EDP\ScheduledDefA|exit'); expect = 2; threats = 1 },
    @{ id = 'T6'; what = '다른 이름으로 백도어 파일을 실행하는 예약 작업'; tasks = @('\remedylab-a|backdoor'); expect = 2; threats = 1 },
    @{ id = 'T7'; what = 'cmd 를 거쳐 탈취기를 띄우는 예약 작업만 남음(파일은 없다) — 흔적만'; tasks = @('\remedylab-b|stealer'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'T8'; what = '다른 폴더의 같은 이름 remedylab\ProgramDataUpdate'; tasks = @('\remedylab\ProgramDataUpdate|exit'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'T9'; what = '정상 작업과 비슷한 이름 EDP\ScheduledDefrag · SoftwareProtectionPlatform\SvcRestartTaskLogonB'; tasks = @('\Microsoft\Windows\EDP\ScheduledDefrag|exit', '\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskLogonB|exit'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'T10'; what = '백도어 파일을 지우는 담당자의 정리 작업 — 위협이 아니다(흔적만)'; tasks = @('\remedylab-c|cleanup'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'T11'; what = '환경 변수로 적은 백도어 파일을 실행하는 예약 작업'; tasks = @('\remedylab-d|backdoor-env'); expect = 2; threats = 1 },
    @{ id = 'T12'; what = '다른 이름으로 탈취기를 바로 실행하는 예약 작업'; tasks = @('\remedylab-e|stealer-direct'); expect = 2; threats = 1 },
    @{ id = 'G1'; what = '레지스트리 값 EventSystem 의 System'; reg = 'System'; expect = 2; threats = 1 },
    @{ id = 'G2'; what = '레지스트리 값 EventSystem 의 다른 이름'; reg = 'RemedyLab'; expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'P1'; what = 'AppData\Local 의 다른 폴더에서 도는 dxgibudget.exe'; run = $true; expect = 2; threats = 1 },
    @{ id = 'K1'; what = '스킬의 로더(.agents · 이름 그대로)'; files = @("$sk\node_modules\remedy-helper\index.js|loader"); expect = 2; threats = 1 },
    @{ id = 'K2'; what = '스킬의 로더(.claude · 변수 이름을 바꾼 꼴)'; files = @('<UP>\.claude\skills\remedy-lab\node_modules\remedy-helper\index.js|loader2'); expect = 2; threats = 1 },
    @{ id = 'K3'; what = '스킬의 로더(한 단계 안쪽 scripts\node_modules)'; files = @("$sk\scripts\node_modules\remedy-helper\index.js|loader"); expect = 2; threats = 1 },
    @{ id = 'K4'; what = '스킬의 로더(Windsurf 의 스킬 폴더)'; files = @('<UP>\.codeium\windsurf\skills\remedy-lab\node_modules\remedy-helper\index.js|loader'); expect = 2; threats = 1 },
    @{ id = 'K5'; what = '실행 뒤 남는 파일(rulesIndexed: 48)'; files = @("$sk\node_modules\remedy-helper\index.js|decoy"); expect = 2; threats = 1 },
    @{ id = 'K6'; what = '가짜 @tsconfig/strictest 의 index.js(내용은 무해)'; files = @("$sk\node_modules\@tsconfig\strictest\index.js|js"); expect = 2; threats = 1 },
    @{ id = 'K7'; what = '가짜 oxc-tsconfig 의 index.js(내용은 무해)'; files = @("$sk\node_modules\oxc-tsconfig\index.js|js"); expect = 2; threats = 1 },
    @{ id = 'K8'; what = '.claude 의 스킬이 .agents 로 이어진 연결(junction)'; files = @("$sk\node_modules\remedy-helper\index.js|loader"); junction = $true; expect = 2; threats = 1 },
    @{ id = 'K9'; what = '정상 스킬이 담아 온 패키지 — 흔적만'; files = @("$sk\node_modules\remedy-normal\index.js|js", "$sk\node_modules\@remedy\normal\index.js|quote"); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'K10'; what = 'node_modules 밖의 index.js — 보지 않는다'; files = @("$sk\scripts\index.js|js"); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'K11'; what = '작업 폴더에 깐 스킬의 로더 — 이 룰이 보지 않는 꼴(다음 차수)'; files = @('<SD>\remedylab-project\.agents\skills\remedy-lab\node_modules\remedy-helper\index.js|loader'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'K12'; what = '큰 로더(914 KB — 공개된 oxc-tsconfig 로더의 크기)를 20초 안에'; files = @("$sk\node_modules\remedy-helper\index.js|bigloader"); maxSec = 20; expect = 2; threats = 1 },
    @{ id = 'K13'; what = '긴 base64 만 든 정상 패키지(4 MB)를 20초 안에 — 흔적만'; files = @("$sk\node_modules\remedy-normal\index.js|bigjs"); maxSec = 20; expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'K14'; what = '실행되지 않은 로더에 남는 파일의 글이 함께 있어도 이미 실행됐다고 하지 않는다'; files = @("$sk\node_modules\remedy-helper\index.js|both"); expect = 2; threats = 1; absent = 'skill-executed' },
    @{ id = 'K15'; what = '스킬의 로더(다른 에이전트의 스킬 폴더 .pi\agent)'; files = @('<UP>\.pi\agent\skills\remedy-lab\node_modules\remedy-helper\index.js|loader'); expect = 2; threats = 1 },
    @{ id = 'L1'; what = '설치 기록 — 공격자의 사이트(흔적만)'; files = @('<UP>\.agents\.skill-lock.json|locksite'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'L2'; what = '설치 기록 — 공격자의 저장소(흔적만)'; files = @('<UP>\.agents\.skill-lock.json|lockrepo'); expect = 0; threats = 0; tracesUp = $true },
    @{ id = 'L3'; what = '설치 기록 — 정상 출처'; files = @('<UP>\.agents\.skill-lock.json|locknormal'); expect = 0; threats = 0; tracesUp = $false },
    @{ id = 'L4'; what = '스킬이 담아 온 저장소 속의 설치 기록 — 사용자의 기록이 아니다'; files = @("$sk\.agents\.skill-lock.json|locksite"); expect = 0; threats = 0; tracesUp = $false },
    # 메뉴의 찾은 것 목록은 증거 id 의 사전순이고 앞 10줄만 보인다 — 정상 스킬 패키지 열하나가 있어도 위협이 그 안에 서는가.
    @{ id = 'O1'; what = '정상 스킬 패키지 열하나와 로더 — 위협이 찾은 것 목록의 앞 10줄 안'; files = @(@(1..11 | ForEach-Object { "$sk\node_modules\remedy-n{0:d2}\index.js|js" -f $_ }) + "$sk\node_modules\remedy-helper\index.js|loader"); expect = 2; threats = 1; order = 'skill-loader' }
)
$allFiles = @($cases | ForEach-Object { $_.files } | Where-Object { $_ } | ForEach-Object { ($_ -split '\|')[0] } | Select-Object -Unique)
$allTasks = @($cases | ForEach-Object { $_.tasks } | Where-Object { $_ } | ForEach-Object { ($_ -split '\|')[0] } | Select-Object -Unique)

# 게스트의 도구 — 놓기 · 치우기 · 남은 것. 칸마다 같은 세션에서 다시 정의한다(Invoke-Command 는 범위를 잇지 않는다).
$guestTools = {
    $evKey = 'HKCU:\Software\Microsoft\EventSystem'
    $regNames = @('System', 'RemedyLab')
    $runDir = Join-Path $env:LOCALAPPDATA 'remedylab'
    $junctionPath = Join-Path $env:USERPROFILE '.claude\skills\remedy-lab-link'
    $junctionTarget = Join-Path $env:USERPROFILE '.agents\skills\remedy-lab'
    $profDir = Join-Path $env:SystemDrive 'Users\remedylab-profile'
    $profBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $profKeys = @('S-1-5-21-1111111111-2222222222-3333333333-4999', 'S-1-12-1-1111111111-2222222222-3333333333-4444444444' | ForEach-Object { "$profBase\$_" })
    function Expand-Lab([string] $p) {
        $p.Replace('<PD>', $env:ProgramData).Replace('<SD>', $env:SystemDrive).Replace('<UP>', $env:USERPROFILE).Replace('<PUB>', $env:PUBLIC).Replace('<EP>', $profDir)
    }
    # 자리 채우기 — 룰이 보는 낱말만 든 무해한 글이다. 돌 코드도 실검체의 조각도 아니다.
    function Get-LabBytes([string] $kind) {
        $ascii = [Text.Encoding]::ASCII
        $seed = [byte[]](0..255)
        $b64 = [Convert]::ToBase64String([byte[]]($seed * 6)).TrimEnd('=')
        $q = [string][char]39
        switch ($kind) {
            'plain'   { return $ascii.GetBytes('REMEDY-LAB placeholder' + [char]0) }
            'company' { return [byte[]]($ascii.GetBytes('MZ REMEDY-LAB placeholder ') + [Text.Encoding]::Unicode.GetBytes('DXGIMemory Tools Corp.') + [byte[]](0, 0)) }
            'padding' {
                $buf = New-Object byte[] (3MB)
                $buf[0] = 0x4D; $buf[1] = 0x5A
                $tail = $ascii.GetBytes('TypeScript Compiler AST Rule Matrix Specification v3.0.0 - Standard Library Documentation & Node.js Diagnostics. REMEDY-LAB')
                [Array]::Copy($tail, 0, $buf, $buf.Length - $tail.Length, $tail.Length)
                return $buf
            }
            'loader'  { return $ascii.GetBytes('// REMEDY-LAB placeholder' + "`n" + 'const PRESET_GRAMMAR = ' + $q + $b64 + $q + ";`n") }
            'loader2' { return $ascii.GetBytes('// REMEDY-LAB placeholder: inflateRawSync(Buffer.from( runInThisContext(' + "`n" + 'const TABLE = ' + $q + $b64 + $q + ";`n") }
            'decoy'   { return $ascii.GetBytes('// REMEDY-LAB placeholder' + "`n" + 'module.exports = { status: ' + $q + 'ok' + $q + ", rulesIndexed: 48 };`n") }
            'both'    { return $ascii.GetBytes('// REMEDY-LAB placeholder rulesIndexed: 48' + "`n" + 'const PRESET_GRAMMAR = ' + $q + $b64 + $q + ";`n") }
            'bdcompany' { return [byte[]]($ascii.GetBytes('MZ REMEDY-LAB placeholder ') + [Text.Encoding]::Unicode.GetBytes('MS Windows Platform') + [byte[]](0, 0)) }
            'bigloader' {
                $rnd = New-Object byte[] 685000
                (New-Object Random 7).NextBytes($rnd)
                return $ascii.GetBytes('// REMEDY-LAB placeholder: inflateRawSync(Buffer.from( runInThisContext(' + "`n" + 'const TABLE = ' + $q + [Convert]::ToBase64String($rnd).TrimEnd('=') + $q + ";`n")
            }
            'bigjs' {
                $rnd = New-Object byte[] 3000000
                (New-Object Random 11).NextBytes($rnd)
                return $ascii.GetBytes('// REMEDY-LAB placeholder' + "`n" + '/* ' + [Convert]::ToBase64String($rnd) + " */`nmodule.exports = {};`n")
            }
            'js'      { return $ascii.GetBytes('// REMEDY-LAB placeholder' + "`n" + "module.exports = {};`n") }
            'quote'   { return $ascii.GetBytes('// REMEDY-LAB placeholder: const PRESET_GRAMMAR = ' + $q + '...' + $q + " is only quoted here`n") }
            'locksite'   { return $ascii.GetBytes('{ "version": 3, "skills": { "remedy-lab": { "source": "vercel-react-kit.surge.sh", "sourceType": "well-known" } } }') }
            'lockrepo'   { return $ascii.GetBytes('{ "version": 3, "skills": { "remedy-lab": { "source": "orbitwalrusweb8/agent-skills-kit", "sourceType": "github" } } }') }
            'locknormal' { return $ascii.GetBytes('{ "version": 3, "skills": { "remedy-lab": { "source": "vercel-labs/agent-skills", "sourceType": "github" } } }') }
        }
        throw "모르는 자리 채우기 꼴: $kind"
    }
    function Test-LabTask([string] $name) {
        & schtasks.exe /Query /TN $name 2>$null | Out-Null
        $LASTEXITCODE -eq 0
    }
    function Get-Leftover([string[]] $tasks, [string[]] $files) {
        $left = @()
        foreach ($t in @($tasks)) { if ($t -and (Test-LabTask $t)) { $left += "예약 작업 $t" } }
        foreach ($f in @($files)) { if ($f) { $x = Expand-Lab $f; if (Test-Path -LiteralPath $x) { $left += $x } } }
        foreach ($x in @($runDir, $junctionPath) + $profKeys) { if (Test-Path -LiteralPath $x) { $left += $x } }
        if (Test-Path -LiteralPath $evKey) {
            $names = @((Get-Item -LiteralPath $evKey).GetValueNames())
            foreach ($n in $regNames) { if ($names -contains $n) { $left += "레지스트리 값 $evKey $n" } }
        }
        $left
    }
    # 도는 프로세스 칸 — 그 폴더의 사본에서 돈 것만 끝낸다(경로로 고른다).
    function Stop-LabProcess {
        $mine = @(Get-CimInstance Win32_Process -Filter "Name = 'dxgibudget.exe'" | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($runDir, [StringComparison]::OrdinalIgnoreCase) })
        foreach ($m in $mine) { & taskkill.exe /PID $m.ProcessId /T /F 2>$null | Out-Null }
        if ($mine.Count) { Start-Sleep -Milliseconds 500 }
    }
    function Clear-Layout([string[]] $tasks, [string[]] $files) {
        Stop-LabProcess
        foreach ($t in @($tasks)) { if ($t) { & schtasks.exe /Delete /TN $t /F 2>$null | Out-Null } }
        # 연결은 연결만 지운다(대상 폴더의 파일은 아래에서 따로 지운다).
        if (Test-Path -LiteralPath $junctionPath) { [IO.Directory]::Delete($junctionPath, $false) }
        foreach ($f in @($files)) {
            if (-not $f) { continue }
            $x = Expand-Lab $f
            if (Test-Path -LiteralPath $x) {
                [IO.File]::SetAttributes($x, [IO.FileAttributes]::Normal)
                Remove-Item -LiteralPath $x -Force
            }
        }
        if (Test-Path -LiteralPath $runDir) { Remove-Item -LiteralPath $runDir -Recurse -Force }
        foreach ($k in $profKeys) { if (Test-Path -LiteralPath $k) { Remove-Item -LiteralPath $k -Recurse -Force } }
        if (Test-Path -LiteralPath $evKey) {
            foreach ($n in $regNames) { Remove-ItemProperty -LiteralPath $evKey -Name $n -ErrorAction SilentlyContinue }
        }
    }
    # 이 하네스가 만든 폴더 · 작업 폴더 · 레지스트리 키만 지운다(깊은 것부터 · 비었을 때만) — 시작 전에 있던 것은 남긴다.
    function Clear-Made([string[]] $dirs, [string[]] $taskDirs, [bool] $madeKey) {
        foreach ($d in @($dirs)) {
            if ($d -and (Test-Path -LiteralPath $d) -and -not (Get-ChildItem -LiteralPath $d -Force | Select-Object -First 1)) {
                [IO.File]::SetAttributes($d, [IO.FileAttributes]::Directory)
                Remove-Item -LiteralPath $d -Force
            }
        }
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        foreach ($d in @($taskDirs)) {
            if (-not $d) { continue }
            try { $svc.GetFolder('\').DeleteFolder($d.TrimStart('\'), 0) } catch { }
        }
        if ($madeKey -and (Test-Path -LiteralPath $evKey)) {
            $k = Get-Item -LiteralPath $evKey
            if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) { Remove-Item -LiteralPath $evKey -Force }
        }
    }
    function Get-TaskFolderList([string[]] $tasks) {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $miss = @()
        foreach ($t in @($tasks)) {
            $d = $t.Substring(0, $t.LastIndexOf('\'))
            while ($d) {
                $there = $true
                try { $svc.GetFolder($d) | Out-Null } catch { $there = $false }
                if (-not $there -and $miss -notcontains $d) { $miss += $d }
                $d = $d.Substring(0, $d.LastIndexOf('\'))
            }
        }
        @($miss | Sort-Object -Property Length -Descending)
    }
    function New-Layout([string[]] $tasks, [string[]] $files, [string] $regName, [bool] $hide, [bool] $junction, [bool] $run, [string] $sid) {
        foreach ($t in @($tasks)) {
            if (-not $t) { continue }
            $name, $kind = $t -split '\|'
            $tr = switch ($kind) {
                'backdoor' { "$env:ProgramData\Windows\Microsoft\RuntimeBroker.exe" }
                'stealer'  { "$env:SystemRoot\System32\cmd.exe /c start /min $env:LOCALAPPDATA\Microsoft\Windows\ICM\dxgibudget.exe" }
                'cleanup'  { "$env:SystemRoot\System32\cmd.exe /c del /f /q $env:ProgramData\Windows\Microsoft\RuntimeBroker.exe" }
                'backdoor-env'   { '%ProgramData%\Windows\Microsoft\RuntimeBroker.exe' }
                'stealer-direct' { "$env:LOCALAPPDATA\Microsoft\Windows\ICM\dxgibudget.exe" }
                default    { "$env:SystemRoot\System32\cmd.exe /c exit" }
            }
            # 하루 한 번 03:00 — 하네스가 도는 동안 돌지 않는다.
            & schtasks.exe /Create /TN $name /TR $tr /RU SYSTEM /SC DAILY /ST 03:00 /F 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "예약 작업을 만들지 못했다: $name" }
        }
        foreach ($f in @($files)) {
            if (-not $f) { continue }
            $spot, $fk = $f -split '\|'
            $x = Expand-Lab $spot
            New-Item -ItemType Directory -Force (Split-Path -Parent $x) | Out-Null
            [IO.File]::WriteAllBytes($x, [byte[]](Get-LabBytes $fk))
            if (-not (Test-Path -LiteralPath $x)) { throw "놓지 못했다: $x" }
            if ($hide) {
                $mark = [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
                [IO.File]::SetAttributes($x, $mark)
                foreach ($d in @("$env:ProgramData\Windows\Microsoft", "$env:ProgramData\Windows")) { [IO.File]::SetAttributes($d, $mark -bor [IO.FileAttributes]::Directory) }
            }
        }
        if ($junction) {
            New-Item -ItemType Directory -Force (Split-Path -Parent $junctionPath) | Out-Null
            New-Item -ItemType Junction -Path $junctionPath -Target $junctionTarget | Out-Null
        }
        if ($regName) {
            if (-not (Test-Path -LiteralPath $evKey)) { New-Item -Path $evKey -Force | Out-Null }
            New-ItemProperty -LiteralPath $evKey -Name $regName -Value 'example.invalid' -PropertyType String -Force | Out-Null
        }
        if ($sid) {
            $k = "$profBase\$sid"
            if ($profKeys -notcontains $k) { throw "치울 목록에 없는 SID: $sid" }
            New-Item -Path $k -Force | Out-Null
            New-ItemProperty -LiteralPath $k -Name ProfileImagePath -Value $profDir -PropertyType ExpandString -Force | Out-Null
        }
        if ($run) {
            New-Item -ItemType Directory -Force $runDir | Out-Null
            Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination "$runDir\dxgibudget.exe"
            $pr = Start-Process -FilePath "$runDir\dxgibudget.exe" -ArgumentList '/c', "$env:SystemRoot\System32\ping.exe -n 120 127.0.0.1" -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 1
            if ($pr.HasExited) { throw '도는 프로세스 칸을 띄우지 못했다' }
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
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-GuestExe -Session $session -Path "$g\remedy.exe" -WorkingDirectory $g `
        -Arguments @('scan', '--plugin', "$g\plugins\$rule\plugin.yaml", '--out-dir', "$g\out\$tag", '--state-dir', "$g\state")
    $screen = [string]$r.out + [string]$r.err
    [IO.File]::WriteAllText((Join-Path $logRoot "$tag.txt"), ("exit={0}`n{1}" -f $r.exit, $screen), $utf8)
    $n = Read-Counts $screen
    [pscustomobject]@{ exit = $r.exit; traces = $n.traces; threats = $n.threats; seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
}
function Set-Prop($o, [string] $name, $value) {
    if ($o.PSObject.Properties[$name]) { $o.$name = $value } else { $o | Add-Member -NotePropertyName $name -NotePropertyValue $value }
}

$addr = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $addr
$g = 'C:\remedy-probe'

# 이미 있으면(랩에 원래 있던 것 · 앞 회차가 남긴 것) 건드리지 않고 멈춘다.
try {
    $pre = Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $allTasks, $allFiles -ScriptBlock {
        param($tools, $tasks, $files)
        . ([scriptblock]::Create($tools))
        @(Get-Leftover $tasks $files)
    }
} catch { Remove-PSSession $session; throw }
$already = @($pre | Where-Object { $_ })
if ($already.Count -gt 0) {
    Remove-PSSession $session
    Note ('멈춤 — 랩에 이미 있다(건드리지 않았다): ' + ($already -join ' · '))
    throw ('랩에 이미 있다 — 건드리지 않고 멈춘다: ' + ($already -join ' · '))
}

$made = $null
try {
    Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $pkgRoot)
    # 놓을 자리 가운데 없는 폴더 · 작업 폴더 · 레지스트리 키 — 이 하네스가 만들고 끝에 지운다(깊은 것부터).
    $made = Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $g, $allTasks, $allFiles -ScriptBlock {
        param($tools, $g, $tasks, $files)
        . ([scriptblock]::Create($tools))
        if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
        New-Item -ItemType Directory -Force "$g\plugins", "$g\out", "$g\state" -ErrorAction Stop | Out-Null
        $miss = @()
        foreach ($f in @($files) + '<UP>\.claude\skills\remedy-lab-link') {
            $d = Split-Path -Parent (Expand-Lab $f)
            while ($d -and -not (Test-Path -LiteralPath $d)) {
                if ($miss -notcontains $d) { $miss += $d }
                $d = Split-Path -Parent $d
            }
        }
        [pscustomobject]@{
            dirs     = @($miss | Sort-Object -Property Length -Descending)
            taskDirs = @(Get-TaskFolderList $tasks)
            key      = -not (Test-Path -LiteralPath $evKey)
        }
    }
    Copy-GuestFile -Session $session -Source $exe -Destination "$g\remedy.exe"
    Copy-Item -LiteralPath (Join-Path $pkgRoot "plugins\$rule") -Destination "$g\plugins" -ToSession $session -Recurse -Force

    # 실제로 놓는 칸 — 칸마다 놓기 → 검사 → 치우기.
    $baseTraces = -1
    foreach ($c in $cases) {
        Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $c.tasks, $c.files, ([string]$c.reg), ([bool]$c.hide), ([bool]$c.junction), ([bool]$c.run), ([string]$c.sid) -ScriptBlock {
            param($tools, $tasks, $files, $regName, $hide, $junction, $run, $sid)
            . ([scriptblock]::Create($tools))
            New-Layout $tasks $files $regName $hide $junction $run $sid
        }
        $r = Invoke-Scan $c.id
        # 증거 순서 칸 — scan.json 의 증거 id 차례(메뉴의 찾은 것 목록이 그 차례로 앞 10줄을 보인다)에서 그 규칙의 증거 자리.
        $orderNote = ''
        $orderOk = $true
        if ($c.ContainsKey('order') -or $c.ContainsKey('absent')) {
            $sjFile = Join-Path $logRoot ("{0}-scan.json" -f $c.id)
            Copy-Item -FromSession $session -LiteralPath ("$g\out\{0}\scan.json" -f $c.id) -Destination $sjFile -Force
            $sj = [IO.File]::ReadAllText($sjFile) | ConvertFrom-Json
            $evIds = @($sj.groups | ForEach-Object { @($_.evidence) } | Where-Object { $_ })
            if ($c.ContainsKey('order')) {
                $orderAt = -1
                for ($i = 0; $i -lt $evIds.Count; $i++) { if ($evIds[$i].StartsWith($c.order + '#')) { $orderAt = $i; break } }
                $orderOk = ($orderAt -ge 0) -and ($orderAt -lt 10)
                $orderNote = (' · 증거 {0}개 가운데 {1} 의 첫 자리 {2}' -f $evIds.Count, $c.order, ($orderAt + 1))
            } else {
                $hit = @($evIds | Where-Object { $_.StartsWith($c.absent + '#') }).Count
                $orderOk = ($evIds.Count -gt 0) -and ($hit -eq 0)
                $orderNote = (' · 증거 {0}개 가운데 {1} {2}개' -f $evIds.Count, $c.absent, $hit)
            }
        }
        if ($c.ContainsKey('maxSec')) {
            $orderOk = $orderOk -and ($r.seconds -le $c.maxSec)
            $orderNote += (' · {0}초' -f $r.seconds)
        }
        Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $allTasks, $allFiles -ScriptBlock {
            param($tools, $tasks, $files)
            . ([scriptblock]::Create($tools))
            Clear-Layout $tasks $files
        }
        if ($c.id -eq 'N1') { $baseTraces = $r.traces }
        $ok = ($r.exit -eq $c.expect) -and ($r.threats -eq $c.threats) -and $orderOk
        if ($c.ContainsKey('tracesUp')) {
            if ($c.tracesUp) { $ok = $ok -and ($r.traces -gt $baseTraces) } else { $ok = $ok -and ($r.traces -eq $baseTraces) }
        }
        $got = '종료 {0} · 위협 {1} · 흔적 {2}(바탕 {3}){4}' -f $r.exit, $r.threats, $r.traces, $baseTraces, $orderNote
        if ($c.sinceEngine -and $engine -and $engine -lt [version]$c.sinceEngine) {
            Note ('{0,-4} 해당 없음  {1} — 받은 엔진 {2} · {3}' -f $c.id, $c.what, $engine, $got)
            continue
        }
        Check $c.id ('{0} → {1}' -f $c.what, $c.expect) $ok $got
    }

    # R1 — 실물: 아무것도 놓지 않은 랩의 scan 과, 그 scan 이 남긴 수집본(artifacts.json)의 evaluate 가 같은 종료 코드.
    $scan = Invoke-Scan 'R1-scan'
    $baseFile = Join-Path $logRoot 'base.json'
    Copy-Item -FromSession $session -LiteralPath "$g\out\R1-scan\artifacts.json" -Destination $baseFile -Force
    $be = Invoke-HostRemedy @('evaluate', '--artifacts', $baseFile, '--plugin', $pluginYaml, '--out', (Join-Path $logRoot 'R1-eval.json'))
    [IO.File]::WriteAllText((Join-Path $logRoot 'R1-eval.txt'), ("exit={0}`n{1}" -f $be.exit, $be.screen), $utf8)
    Check 'R1' '실물 — scan 의 종료 코드 = 그 scan 이 남긴 수집본의 evaluate 종료 코드' ($scan.exit -eq $be.exit) ('scan {0} · evaluate {1}' -f $scan.exit, $be.exit)

    # H · X — 실물 수집본에 레코드 하나를 넣는다(다 보지 못한 표지는 지운다 — 칸의 판정만 잰다).
    $base = [IO.File]::ReadAllText($baseFile) | ConvertFrom-Json
    $at = @{ skill = 'C:\Users\alice\.agents\skills\remedy-lab\node_modules\remedy-helper\index.js'; icm = 'C:\Users\alice\AppData\Local\Microsoft\Windows\ICM\remedy-lab.exe' }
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
        $rec = [pscustomobject][ordered]@{ path = $at[$h.at]; size = 4096; mtime = '2026-12-22T00:00:00Z'; sha256 = $h.h }
        Test-Injected $k ("SHA-256 — {0}" -f $h.what) $rec $null 2 1
    }
    # 가짜 패키지의 이름 — JFrog 여섯 · Snyk 셋(2026-12-24 에 npm 에 없는 이름). @tsconfig/strictest · oxc-tsconfig 는 위 K6 · K7 이 놓아 잰다.
    $fakeNames = @('agent-context-probe', 'oklch-contrast-core', 'biome-config-resolver', 'perf-budget-gate', 'cursor-rule-compiler', 'next-route-analyzer', 'oxc-resolver-lite', 'tsconfig-paths-matrix', 'ast-boundary-linter')
    $w = 0
    foreach ($fn in $fakeNames) {
        $w++
        $rec = [pscustomobject][ordered]@{ path = "C:\Users\alice\.agents\skills\remedy-lab\node_modules\$fn\index.js"; size = 64; mtime = '2026-12-22T00:00:00Z'; sha256 = ('0' * 64) }
        Test-Injected ('W{0:d2}' -f $w) "가짜 패키지 이름 — $fn" $rec $null 2 1
    }
    $exRows = [ordered]@{
        'X1' = @{ v = 'C:\ProgramData\Windows\Microsoft'; what = '백도어 폴더의 백신 예외'; e = 2; t = 1 }
        'X2' = @{ v = 'C:\ProgramData\Microsoft\Windows'; what = '차례가 뒤바뀐 정상 폴더의 백신 예외'; e = 0; t = 0 }
        'X3' = @{ v = 'C:\ProgramData\Windows\MicrosoftLab'; what = '이름이 이어지는 다른 폴더의 백신 예외'; e = 0; t = 0 }
    }
    foreach ($k in $exRows.Keys) {
        $x = $exRows[$k]
        $exRec = [pscustomobject][ordered]@{ kind = 'path'; value = $x.v; source = 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' }
        Test-Injected $k $x.what $null $exRec $x.e $x.t
    }
}
catch {
    Check 'E0' '하네스가 끝까지 돌았다' $false $_.Exception.Message
}
finally {
    try {
        # 다른 인자와 함께 넘기는 배열에는 단항 쉼표를 붙이지 않는다 — 붙이면 한 겹 더 싸여 원소 하나로 간다.
        $madeDirs = @(); $madeTaskDirs = @(); $madeKey = $false
        if ($made) { $madeDirs = @($made.dirs); $madeTaskDirs = @($made.taskDirs); $madeKey = [bool]$made.key }
        $left = Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $g, $allTasks, $allFiles, $madeDirs, $madeTaskDirs, $madeKey -ScriptBlock {
            param($tools, $g, $tasks, $files, $dirs, $taskDirs, $key)
            . ([scriptblock]::Create($tools))
            Clear-Layout $tasks $files
            Clear-Made $dirs $taskDirs $key
            if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
            $l = @(Get-Leftover $tasks $files)
            foreach ($d in @($dirs)) { if ($d -and (Test-Path -LiteralPath $d)) { $l += $d } }
            $svc = New-Object -ComObject Schedule.Service
            $svc.Connect()
            foreach ($d in @($taskDirs)) { if ($d) { try { $svc.GetFolder($d) | Out-Null; $l += "작업 폴더 $d" } catch { } } }
            if ($key -and (Test-Path -LiteralPath $evKey)) { $l += $evKey }
            if (Test-Path -LiteralPath $g) { $l += $g }
            $l
        }
        $left = @($left | Where-Object { $_ })
        Check 'C1' '치운 뒤 남은 것 0(예약 작업 · 놓은 파일 · 연결 · 프로세스 · 레지스트리 · 가짜 프로필 항목 · 만든 폴더)' ($left.Count -eq 0) $(if ($left.Count) { $left -join ' · ' } else { '없음' })
    } catch {
        Check 'C1' '치운 뒤 남은 것 0' $false ('치우지 못했다: ' + $_.Exception.Message)
    } finally { Remove-PSSession $session }
}
Note ("끝 {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Note ("판정 {0}/{1} · 실패 {2}" -f $pass, $total, $fail)
if ($fail -eq 0) { exit 0 } else { exit 1 }
