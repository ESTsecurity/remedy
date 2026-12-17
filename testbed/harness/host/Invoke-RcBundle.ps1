#Requires -Version 5.1
<#
.SYNOPSIS
    출시의 Windows 랩 묶음 — 지난 공개본(A)과 이번 판(B)을 랩 VM 과 이 기계에서 나란히 재는 단계들
    (docs/개발-안내.md "출시 검증" · 단계 수는 하네스 머리 줄로 찾는 새 룰 하네스만큼 늘어 글자로 적지 않는다 — summary.txt 가 센다).

.DESCRIPTION
    `-Package` 는 rc(평소 경로) 또는 공개한 판(긴급 경로의 미룬 검증)을 **내려받아 푼** `remedy-windows-x64` 폴더, `-PackageA`
    는 앞 공개본의 같은 폴더다. 단계는 내려받은 파일로 잰다 — exit5-guard · exit6-obs 만 다르다(아래 *가드 · 관측의 실행 파일*).

      시연 · 메뉴   demo(`Invoke-DemoVerify.ps1 -Bin` — 아래 *시연 게이트*) · menu(`Invoke-MenuVerify.ps1 -Package -Prepare -ReinfectOnly`)
      시간          timing-a · timing — 같은 룰 넷을 A 로 · B 로(`rc\Measure-ScanTiming.ps1`)
      A/B           outside(선언 밖 · IIS) · modules(실린 모듈) · sources(서비스 · Apache 설정 · 레지스트리) · nssm —
                    랩 VM 의 같은 상태에서 A 와 B(`rc\Invoke-Ab*.ps1`). 상태를 바꾸는 단계 뒤마다 되돌린다(reset1 ~ 6)
      log4j         log4j-disk(깨끗한 C: 전체 → 0) · log4j-positive(시료를 놓고 → 2 · 고친 판은 화면에 없다)
      apache        이번 판의 Apache HTTP/2 점검 룰 하네스(`Invoke-ApacheVerify.ps1` — 설치본 모양마다 0 · 2 · 6)
      java4shell    이번 판의 Java4Shell 점검 룰 하네스(`Invoke-Java4ShellVerify.ps1` — 홈 모양마다 0 · 2 · 6 · 진짜 JDK 하나)
      nginx         이번 판의 nginx2root 점검 룰 하네스(`Invoke-Nginx2rootVerify.ps1` — 설치본 모양마다 0 · 2 · 6 · 진짜 zip 셋)
      php2611       이번 판의 PHP 11월 보안 업데이트 점검 룰 하네스(`Invoke-Php202611Verify.ps1` — 설치본 모양마다 0 · 2 · 6 ·
                    진짜 코어 DLL 여섯)
      종료 코드     exit5-guard · exit6-obs · exit3-partial — 가드 중단 5 · 관측 불완전 6 · 일부 실패 3
                    (`Invoke-GuardVerify` · `Invoke-ObsVerify` — 같은 엔진 판의 앵커 없는 개발 빌드로 · `Invoke-PartialVerify
                    -Package`) · exit5-unsigned — 이번 판이 가드 하네스의 서명 없는 룰을 명령줄로 받지 않는다 5
                    (`Invoke-GuardVerify -Package -Refused` · 이번 판 엔진 1.29.0 부터 — 그 전 판은 해당 없음) · exit5-sign —
                    서명 확인 0 · 5(`Invoke-SignVerify -Package` · 이 기계). A/B 가 아니라 정한 값을 단정한다
      메뉴 방향키   menu-keys — 이번 판의 고르는 화면 셋이 80칸 × 24줄에서 방향키 화면인가(`Invoke-MenuKeysVerify -Package` ·
                    이 기계의 가상 콘솔 · 목표 remedy_첫인상 F1). 정한 값 — 1.29.1 까지의 엔진은 그 창에서 룰 고르기가 줄
                    입력이라(2026-12-02 고침) 이번 판 엔진이 1.29.2 보다 낮으면 해당 없음
      코드서명      codesign-trust — 실행 파일의 코드서명 상태마다 치료 문(`Invoke-CodeSignTrustVerify -Package` · 맨 끝 ·
                    VM 을 되돌린다 · 1.24.0)
      원격          net-ab — 이 기계에서 remedy-net url · image · container(`rc\Invoke-AbNet.ps1`) · net-apache — 이번 판의
                    remedy-net.exe 로 이미지의 Apache(`rc\Invoke-NetApache.ps1` — 리눅스 묶음이 저장한 `apache-images\`)

    가드 · 관측의 실행 파일: 두 하네스는 하네스의 룰(서명 없음)을 명령줄로 준다. 배포 앵커가 박힌 이번 판의 실행 파일은 엔진
    1.29.0 부터 그런 룰 폴더를 쓰지 않으므로(5), exit5-guard · exit6-obs 는 **이번 판과 같은 엔진 판의 앵커 없는 개발 빌드**로
    돈다 — 이번 판의 실행 파일은 exit5-unsigned 가 같은 룰을 받지 않는지로 잰다. `-EngineBin` 이 없으면 지금 트리를 짓는다
    (`REMEDY_TRUST_ANCHOR` 를 비운 release 빌드 — 엔진 출시의 rc 는 그 커밋에서 돈다). 룰만 바뀐 출시의 미룬 검증처럼 트리의
    엔진 판이 이번 판과 다르면, 이번 판이 싣는 엔진 판의 `v<엔진 버전>` 태그 트리에서 지어 `-EngineBin` 으로 준다. 시작 전에
    단계가 쓸 사본(`<LogDir>\engine\remedy.exe`)이 원본과 같은 바이트인지, 그 판이 이번 판과 같은지(판 문자열만 본다)와
    앵커가 없는지(빈 폴더의 `plugin verify` 가 4 이고 앵커가 없다는 문장)를 보고, 아니면 시작하지 않는다(2). 그 판 · 지은
    시간 · 지은 커밋 · 커밋하지 않은 엔진 변경의 수 · 해시는 summary.txt 의 둘째 줄이 적는다(같은 판 번호의 다른 커밋은 판
    확인이 가르지 못한다).

    exit5-unsigned 의 정한 값은 이번 판의 엔진이 1.29.0 이상일 때의 것이다. 그 전 판(룰만 바뀐 출시가 싣는 옛 엔진)에는 명령줄
    룰의 서명 관문이 없으므로, 그 단계를 돌지 않고 summary.txt 에 `해당 없음` 과 이번 판의 엔진 판을 적는다 — 통과로도 실패로도
    세지 않고 끝 줄에 따로 든다. 판은 꼬리(`-rc.1` 같은)를 뗀 수로 견주고, 수로 읽지 못하면 그 단계를 돈다.

    시연 게이트: 9 · 10단계(새 위협 · PHP2Shell)의 시연 룰은 testbed 전용이라 서명이 없다. 이번 판의 엔진이 1.29.0 이상이고 트리의
    엔진 판(`Cargo.toml`)이 이번 판과 같으면, 지금 트리로 일회용 키 개발 꾸러미를 지어(`New-DevPackage.ps1 -Extra` — 공유 산출물은
    되돌린다) 두 장을 그 꾸러미로 돈다(`Invoke-DemoVerify.ps1 -DevPackage`). 그 회차의 시연 게이트는 룰만 바뀐 출시의 점검이 도는
    '서명 없는 룰을 받지 않는다' 음성 칸도 이번 판으로 잰다. 트리의 판이 다르면(룰만 바뀐 출시의 미룬 검증) 짓지 않고, 시연 게이트는
    그 점검처럼 두 장 대신 음성 칸만 잰다. 1.29.0 전 판은 전과 같다. 어느 길인지 summary.txt 의 셋째 줄이 적는다(개발
    꾸러미를 지었으면 그 판 · 지은 시간 · 지은 커밋 · 커밋하지 않은 엔진 변경의 수도). 같은 기록 폴더로 다시 부르면 앞 회차의
    개발 꾸러미를 지우고 다시 짓는다 — 그 안에 앞 회차가 공유 release 실행 파일을 되돌리지 못하고 남긴 백업이 있으면 멈춘다(2).

    시작 전 확인의 차례: 시료(받거나 있는지 · 해시)를 먼저 보고, 그다음에 빌드한다 — 시료가 모자라 2 로 끝나는 회차가 빌드
    시간을 버리지 않게. 빌드(앵커 없는 개발 빌드 · 개발 꾸러미)는 이 기계에서 무거운 링크라, 리눅스 묶음 뒤 WSL 캐시를 비운
    다음에 부른다(docs/개발-안내.md "출시 검증").

    시료는 `-Inputs`(기본 `testbed\harness\results\rc-inputs` — 리눅스 묶음과 같은 자리)에서 읽는다: `jars\`(리눅스 묶음의
    log4j 하네스가 Maven Central 에서 받는다) · `images\`(리눅스 `rc/save-images.sh` 가 만든다) — 그래서 **리눅스 묶음을
    먼저** 돌린다. PHP 8.3.35 zip 은 없으면 windows.php.net 에서 받고 SHA-256 을 견준다. war · Spring Boot 시료는
    `testbed\harness\linux\fixtures\log4j\build-cases.py` 로 짓는다(python). Docker Desktop 에 `php:8.3.35-cli` ·
    `node:22.18.0-bookworm-slim` 이미지가 있어야 한다. **리눅스 묶음과 겹쳐 돌리지 않는다**(메모리가 모자랐다).

    판정: 시연 · 메뉴 · 종료 코드는 마지막 `판정 N/N · 실패 0`, 되돌리기는 `복원 완료`, 시간은 검사 넷의 줄, A/B 는 상태 줄의
    `A 코드… B 코드…` 가 **모두 같아야** 한다, log4j 는 기대한 종료 코드와 화면, 원격은 `A=코드 B=코드` 짝과 `different 0`.
    summary.txt 가 단계마다 `통과 · 다름 · 실패`(위의 판에 따른 단계는 `해당 없음`)를 적는다. 종료 코드: 0 = 해당 없음 밖의
    단계가 모두 통과 · 1 = 실패나 다름이 있다(다름은 의도한
    변경인지 본다 — 룰만 바꾼 출시라면 다름도 실패다 · 다만 remedy-net 기준 데이터 룰을 고친 출시의 net-ab 는 그 값이
    바꾼 차이만 의도한 변경이다 — docs/개발-안내.md "출시 검증") · 2 = 인자 · 시료가 모자라 시작하지 않았다.

.PARAMETER Package
    이번 판 — 내려받아 푼 `remedy-windows-x64` 폴더.

.PARAMETER PackageA
    지난 공개본 — 내려받아 푼 `remedy-windows-x64` 폴더.

.PARAMETER LogDir
    기록을 남길 폴더(회차마다 새 폴더). 상대 경로면 부른 자리를 기준으로 한 번 풀어 모든 기록을 그 아래에 둔다.

.PARAMETER Inputs
    시료 폴더. 기본 `<저장소>\testbed\harness\results\rc-inputs`.

.PARAMETER NodeExe
    선언 밖 Node 로 랩 VM 에 옮길 node.exe. 기본은 이 기계의 `Program Files\nodejs\node.exe`(없으면 PATH 의 node.exe).

.PARAMETER EngineBin
    exit5-guard · exit6-obs 를 돌 앵커 없는 개발 빌드의 remedy.exe(머리말 *가드 · 관측의 실행 파일*). 없으면 지금 트리를 짓는다.
    시연 게이트의 개발 꾸러미는 이것과 따로 트리의 판으로 정한다(머리말 *시연 게이트*).

.EXAMPLE
    .\testbed\harness\host\Invoke-RcBundle.ps1 -Package D:\dl\rc\x\remedy-windows-x64 -PackageA D:\dl\prev\x\remedy-windows-x64 -LogDir D:\dl\rc-win
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $PackageA,
    [Parameter(Mandatory = $true)][string] $LogDir,
    [string] $Inputs,
    [string] $NodeExe,
    [string] $EngineBin
)
$ErrorActionPreference = 'Continue'
$h = $PSScriptRoot
$rcDir = Join-Path $h 'rc'
$repo = (Resolve-Path (Join-Path $h '..\..\..')).Path
function Stop-Setup([string] $why) { Write-Host "시작하지 않는다 — $why"; exit 2 }

# ── 시료 ──────────────────────────────────────────────────────────────────────
foreach ($p in @($Package, $PackageA)) {
    if (-not (Test-Path -LiteralPath (Join-Path $p 'remedy.exe'))) { Stop-Setup "remedy.exe 가 없다: $p" }
}
# 종료 코드 단계(3 · 5 · 6)는 이번 판에 든 EvilAI 룰로 잰다.
if (-not (Test-Path -LiteralPath (Join-Path $Package 'plugins\evilai-locust\plugin.yaml'))) {
    Stop-Setup "이번 판에 plugins\evilai-locust 가 없다: $Package"
}

if (-not $Inputs) { $Inputs = Join-Path $repo 'testbed\harness\results\rc-inputs' }
New-Item -ItemType Directory -Force $Inputs | Out-Null
if (-not $NodeExe) {
    $NodeExe = Join-Path $env:ProgramFiles 'nodejs\node.exe'
    if (-not (Test-Path -LiteralPath $NodeExe)) { $NodeExe = (Get-Command node.exe -ErrorAction SilentlyContinue).Source }
}
if (-not $NodeExe -or -not (Test-Path -LiteralPath $NodeExe)) { Stop-Setup 'node.exe 를 찾지 못했다 — -NodeExe 로 준다' }
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { Stop-Setup 'python 이 없다(원격 A/B 의 모의 서버 · log4j 시료)' }

$phpZip = Join-Path $Inputs 'php-8.3.35-nts-Win32-vs16-x64.zip'
$phpSha = '25a8e2ac9ff30f1d768d1447c09a600617fa6e6082729f6e95f008b59c91fe45'
if (-not (Test-Path -LiteralPath $phpZip)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    foreach ($u in 'https://windows.php.net/downloads/releases/archives/php-8.3.35-nts-Win32-vs16-x64.zip',
        'https://windows.php.net/downloads/releases/php-8.3.35-nts-Win32-vs16-x64.zip') {
        try { Invoke-WebRequest -Uri $u -OutFile "$phpZip.part" -UseBasicParsing; Move-Item "$phpZip.part" $phpZip; break }
        catch { Remove-Item "$phpZip.part" -ErrorAction SilentlyContinue }
    }
}
if (-not (Test-Path -LiteralPath $phpZip)) { Stop-Setup 'PHP 8.3.35 zip 을 받지 못했다(windows.php.net)' }
if ((Get-FileHash -LiteralPath $phpZip -Algorithm SHA256).Hash.ToLower() -ne $phpSha) { Stop-Setup "PHP zip 의 SHA-256 이 다르다: $phpZip" }

# Apache Lounge 의 고친 판 2.4.72 — Apache 하네스의 진짜 설치본이다. Apache Lounge 는 옛 판을 내려받게 두지 않으므로
# (새 판이 나오면 이 주소가 사라진다 — 2.4.71 zip 이 2026-12-17 에 내려져 바꿨다) 한 번 받은 zip 을 이 자리에 둔다.
# SHA-256 은 그 내려받기 자리의 `.txt` 값이다. 하네스 머리의 `# 입력:` 줄과 같은 판이어야 한다.
$apacheZip = Join-Path $Inputs 'httpd-2.4.72-261209-Win64-VS18.zip'
$apacheSha = '12940ba85884332b3cbf6c0e3b03dd74819087df6bc42032b4105b7d847c61a2'
if (-not (Test-Path -LiteralPath $apacheZip)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -Uri 'https://www.apachelounge.com/download/VS18/binaries/httpd-2.4.72-261209-Win64-VS18.zip' `
            -OutFile "$apacheZip.part" -UseBasicParsing
        Move-Item "$apacheZip.part" $apacheZip
    } catch { Remove-Item "$apacheZip.part" -ErrorAction SilentlyContinue }
}
if (-not (Test-Path -LiteralPath $apacheZip)) { Stop-Setup 'Apache Lounge 2.4.72 zip 을 받지 못했다(apachelounge.com) — 받아 둔 것을 이 자리에 둔다' }
if ((Get-FileHash -LiteralPath $apacheZip -Algorithm SHA256).Hash.ToLower() -ne $apacheSha) { Stop-Setup "Apache zip 의 SHA-256 이 다르다: $apacheZip" }

# Eclipse Temurin 17.0.21+9 의 Windows x64 zip — Java4Shell 점검 룰 하네스가 읽는 **진짜 JDK** 다(그 안의 `bin\java.exe` 와
# `release` 둘만 쓴다). 주소는 그 판의 릴리스 자산이라 사라지지 않는다.
$jdkZip = Join-Path $Inputs 'OpenJDK17U-jdk_x64_windows_hotspot_17.0.21_9.zip'
$jdkSha = '98518ecf554465057ee5509462631deeee374bc368c12a411d225cd29381f84b'
if (-not (Test-Path -LiteralPath $jdkZip)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -UseBasicParsing -OutFile "$jdkZip.part" `
            -Uri 'https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21%2B9/OpenJDK17U-jdk_x64_windows_hotspot_17.0.21_9.zip'
        Move-Item "$jdkZip.part" $jdkZip
    } catch { Remove-Item "$jdkZip.part" -ErrorAction SilentlyContinue }
}
if (-not (Test-Path -LiteralPath $jdkZip)) { Stop-Setup 'Temurin 17.0.21+9 Windows x64 zip 을 받지 못했다(adoptium)' }
if ((Get-FileHash -LiteralPath $jdkZip -Algorithm SHA256).Hash.ToLower() -ne $jdkSha) { Stop-Setup "JDK zip 의 SHA-256 이 다르다: $jdkZip" }

# nginx.org 의 Windows zip 셋 — nginx2root 점검 룰 하네스가 읽는 **진짜 nginx.exe** 다(고친 1.31.9 · 1.30.7 과 영향 1.30.6).
# 판마다 주소가 그대로 남는다(nginx.org/download). SHA-256 은 Invoke-Nginx2rootVerify.ps1 이 다시 대조한다.
$nginxDir = Join-Path $Inputs 'nginx-win'
New-Item -ItemType Directory -Force $nginxDir | Out-Null
foreach ($nv in @('1.31.9', '1.30.7', '1.30.6')) {
    $nz = Join-Path $nginxDir "nginx-$nv.zip"
    if (-not (Test-Path -LiteralPath $nz)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        try {
            Invoke-WebRequest -UseBasicParsing -OutFile "$nz.part" -Uri "https://nginx.org/download/nginx-$nv.zip"
            Move-Item "$nz.part" $nz
        } catch { Remove-Item "$nz.part" -ErrorAction SilentlyContinue }
    }
    if (-not (Test-Path -LiteralPath $nz)) { Stop-Setup "nginx-$nv.zip 을 받지 못했다(nginx.org)" }
}

# downloads.php.net 의 Windows zip 여섯 — PHP 11월 보안 업데이트 점검 룰 하네스가 코어 DLL 하나씩만 꺼내 쓴다(실행하지 않는다).
# 고친 판 둘은 지금 releases 에, 옛 판은 releases/archives 에 있다(다음 상류 판이 나오면 고친 판도 archives 로 옮겨 간다 —
# 둘 다 본다). SHA-256 · 코어 DLL 해시는 Invoke-Php202611Verify.ps1 이 다시 대조한다. 8.3.35 는 위에서 받은 zip 을 옮겨 둔다.
$phpWinDir = Join-Path $Inputs 'php-win'
New-Item -ItemType Directory -Force $phpWinDir | Out-Null
if (-not (Test-Path -LiteralPath (Join-Path $phpWinDir 'php-8.3.35-nts-Win32-vs16-x64.zip'))) {
    Copy-Item -LiteralPath $phpZip -Destination $phpWinDir
}
foreach ($pn in @('php-8.3.37-nts-Win32-vs16-x64.zip', 'php-8.5.13-Win32-vs17-x64.zip', 'php-8.5.12-Win32-vs17-x64.zip',
        'php-8.4.27-nts-Win32-vs17-x64.zip', 'php-8.2.35-nts-Win32-vs16-x64.zip')) {
    $pz = Join-Path $phpWinDir $pn
    if (-not (Test-Path -LiteralPath $pz)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        foreach ($pu in @("https://downloads.php.net/~windows/releases/$pn", "https://downloads.php.net/~windows/releases/archives/$pn")) {
            try { Invoke-WebRequest -UseBasicParsing -OutFile "$pz.part" -Uri $pu; Move-Item "$pz.part" $pz; break }
            catch { Remove-Item "$pz.part" -ErrorAction SilentlyContinue }
        }
    }
    if (-not (Test-Path -LiteralPath $pz)) { Stop-Setup "$pn 을 받지 못했다(downloads.php.net)" }
}

$jars = Join-Path $Inputs 'jars'
$fx = Join-Path $repo 'testbed\harness\linux\fixtures\log4j'
$want = @(Get-Content -LiteralPath (Join-Path $fx 'official.txt') -Encoding UTF8 | Where-Object { $_ -match '^[^#\s]' } |
        ForEach-Object { $f = $_ -split '\s+'; '{0}-{1}.jar' -f $f[1], $f[2] })
foreach ($j in $want) {
    $jar = Join-Path $jars $j
    if (-not (Test-Path -LiteralPath $jar) -or -not (Test-Path -LiteralPath "$jar.sha1")) {
        Stop-Setup "$j 가 없다 — 리눅스 묶음을 먼저 돌린다(log4j 하네스가 $jars 에 받는다)"
    }
    $sha1 = ((Get-Content -LiteralPath "$jar.sha1" -Raw) -replace '\s', '').Substring(0, 40).ToLower()
    if ((Get-FileHash -LiteralPath $jar -Algorithm SHA1).Hash.ToLower() -ne $sha1) { Stop-Setup "$j 의 SHA-1 이 Maven 의 것과 다르다" }
}
$cases = Join-Path $Inputs 'log4j-cases'
& python -I -X utf8 (Join-Path $fx 'build-cases.py') (Join-Path $fx 'official.txt') $jars $cases | Out-Null
$war = Join-Path $cases 'c15-war-other-name\app.war'
$boot = Join-Path $cases 'c07-boot-renamed\app.jar'
foreach ($p in @($war, $boot)) { if (-not (Test-Path -LiteralPath $p)) { Stop-Setup "log4j 시료를 짓지 못했다: $p" } }

$images = Join-Path $Inputs 'images'
$apacheImages = Join-Path $Inputs 'apache-images'
if (@(Get-ChildItem -LiteralPath $apacheImages -Filter '*.tar' -ErrorAction SilentlyContinue).Count -lt 20) {
    Stop-Setup "Apache 이미지 tar 스물이 없다 — 리눅스 묶음의 net-apache 단계가 $apacheImages 에 만든다(2026-11-23 부터 스물)"
}
if (@(Get-ChildItem -LiteralPath $images -Filter '*.tar' -ErrorAction SilentlyContinue).Count -lt 8) {
    Stop-Setup "이미지 tar 여덟이 없다 — 리눅스 묶음이 $images 에 만든다"
}
foreach ($img in 'php:8.3.35-cli', 'node:22.18.0-bookworm-slim') {
    & docker image inspect $img 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Setup "Docker 에 $img 이미지가 없다 — docker pull $img" }
}

# ── 가드 · 관측의 실행 파일(머리말) ─────────────────────────────────────────────
# 시료를 다 본 뒤에 짓는다(머리말 *시작 전 확인의 차례*). 판은 `--version` 의 `<판> (remedy)` 로 읽는다(리눅스 묶음과 같은 꼴).
# 앵커는 빈 폴더의 서명 확인으로 가른다 — 앵커 없는 빌드는 확인할 앵커가 없다는 문장(`REMEDY_TRUST_ANCHOR` 를 주고 다시
# 지으라는)과 4, 박힌 빌드는 서명 없는 폴더라 5 다. 4 는 다른 사용법 오류와도 겹치므로 문장까지 본다. 판과 앵커는 단계가 실제로
# 쓰는 사본(`<LogDir>\engine\remedy.exe`)에 대고 본다.
function Get-EngineVersion([string] $exe) {
    $versionLines = @(& $exe --version 2>$null)
    foreach ($l in $versionLines) {
        if ("$l" -match ' (\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?) \(remedy\)') { return $Matches[1] }
    }
    ''
}
New-Item -ItemType Directory -Force $LogDir | Out-Null
$logRoot = (Resolve-Path -LiteralPath $LogDir).ProviderPath
# 뒤의 기록(summary.txt · 단계 기록)과 하위 스크립트의 -OutDir · -LogDir 는 모두 이 절대 경로를 쓴다 — 상대 경로를 받아도
# `[IO.File]` 이나 `Set-Location $repo` 뒤의 하위 스크립트가 다른 뿌리로 풀지 않게.
$LogDir = $logRoot
$engineDir = Join-Path $logRoot 'engine'
New-Item -ItemType Directory -Force $engineDir | Out-Null
if ($EngineBin) {
    if (-not (Test-Path -LiteralPath $EngineBin -PathType Leaf)) { Stop-Setup "-EngineBin 이 없다: $EngineBin" }
    $engineSrc = (Resolve-Path -LiteralPath $EngineBin).ProviderPath
    $engineHow = '-EngineBin'
} else {
    $buildStart = Get-Date
    $savedAnchor = $env:REMEDY_TRUST_ANCHOR
    $env:REMEDY_TRUST_ANCHOR = $null
    Push-Location $repo
    try {
        # 출력을 변수로 받는다 — 5.1 이 cargo 의 stderr 를 오류 덩이로 흘리지 않게(`Invoke-CargoBuild` 와 같은 까닭).
        # `$LASTEXITCODE` 는 전역이다 — cargo 를 찾지 못하면 앞 값이 남아 짓지 않은 산출물을 집는다.
        $global:LASTEXITCODE = -1
        $cargoOut = & cargo build --release --target x86_64-pc-windows-msvc -p remedy-cli 2>&1
        $cargoRc = $LASTEXITCODE
    } finally {
        Pop-Location
        $env:REMEDY_TRUST_ANCHOR = $savedAnchor
    }
    if ($cargoRc -ne 0) {
        $cargoOut | Select-Object -Last 20 | ForEach-Object { "    $_" }
        Stop-Setup "가드 · 관측의 앵커 없는 개발 빌드를 짓지 못했다(cargo 종료 $cargoRc)"
    }
    $engineSrc = Join-Path $repo 'target\x86_64-pc-windows-msvc\release\remedy.exe'
    # 지은 트리 — 커밋과 커밋하지 않은 엔진 변경(`ci/version-check.sh` 의 엔진 자리). 같은 판 번호의 다른 커밋은 판
    # 확인이 가르지 못하므로 summary.txt 에 남겨 사람이 본다.
    $treeHead = "$(& git -C $repo rev-parse --short HEAD 2>$null)"
    $treeDirty = @(& git -C $repo status --porcelain -- crates Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml 2>$null).Count
    $engineHow = '지은 것 {0}초 · 커밋 {1} · 커밋하지 않은 엔진 변경 {2}' -f [int]((Get-Date) - $buildStart).TotalSeconds,
        $treeHead, $treeDirty
}
$engineExe = Join-Path $engineDir 'remedy.exe'
Copy-Item -LiteralPath $engineSrc -Destination $engineExe -Force
# 아래 확인과 단계는 이 사본을 쓴다 — 복사가 실패하면(같은 기록 폴더로 다시 부른 회차의 앞 사본이 잠겼을 때 등) 옛 사본을
# 재지 않게 바이트를 견준다. `-EngineBin` 이 이 자리 자체면 같은 파일이라 지나간다.
if ((Get-FileHash -LiteralPath $engineSrc).Hash -ne (Get-FileHash -LiteralPath $engineExe -ErrorAction SilentlyContinue).Hash) {
    Stop-Setup "가드 · 관측이 쓸 사본을 만들지 못했다: $engineExe"
}
$pkgVersion = Get-EngineVersion (Join-Path $Package 'remedy.exe')
$engineVersion = Get-EngineVersion $engineExe
if (-not $engineVersion -or $engineVersion -ne $pkgVersion) {
    Stop-Setup (("가드 · 관측의 앵커 없는 개발 빌드의 판({0})이 이번 판({1})과 다르다 — 이번 판이 싣는 엔진 판의 " +
        "v 태그 트리에서 지어 -EngineBin 으로 준다") -f $engineVersion, $pkgVersion)
}
# exit5-unsigned 는 이번 판의 엔진이 1.29.0 이상일 때만 돈다(머리말). 문자열로 견주면 1.9.0 이 1.29.0 보다 커지므로 꼬리를 뗀
# 수로 견준다. 이 값이 비어 있으면 그 단계를 돈다 — 수로 읽지 못한 판도 비워 둔다.
$unsignedNa = ''
$pkgCore = $null
if ([version]::TryParse(($pkgVersion -split '-', 2)[0], [ref] $pkgCore) -and $pkgCore -lt [version]'1.29.0') {
    $unsignedNa = '이번 판 엔진 {0} — 명령줄 룰의 서명 관문(1.29.0) 전' -f $pkgVersion
}
# menu-keys 는 이번 판의 엔진이 1.29.2 이상일 때만 돈다(머리말 · 같은 꼴로 수로 견준다).
$keysNa = ''
if ($pkgCore -and $pkgCore -lt [version]'1.29.2') {
    $keysNa = '이번 판 엔진 {0} — 방향키 고침(1.29.2) 전' -f $pkgVersion
}
$noRules = Join-Path $engineDir 'no-rules'
New-Item -ItemType Directory -Force $noRules | Out-Null
$global:LASTEXITCODE = -1
$probeOut = "$(& $engineExe plugin verify --dir $noRules 2>&1)"
$anchorProbe = $LASTEXITCODE
Remove-Item -LiteralPath $noRules -Force
if ($anchorProbe -ne 4 -or -not $probeOut.Contains('REMEDY_TRUST_ANCHOR')) {
    Stop-Setup (("가드 · 관측의 실행 파일에 앵커가 박혀 있다(빈 폴더의 서명 확인 {0} — 앵커 없는 빌드는 4 와 앵커가 없다는 " +
        "문장): {1}") -f $anchorProbe, $engineSrc)
}
$engineSha = (Get-FileHash -LiteralPath $engineExe -Algorithm SHA256).Hash.Substring(0, 12).ToLower()

# ── 시연 게이트의 9 · 10단계(머리말 *시연 게이트*) ──────────────────────────────
# 1.29.0 이상이고 트리의 엔진 판(`Cargo.toml` 의 첫 `version` — `ci/version-check.sh` 와 같은 자리)이 이번 판과 같을 때만
# 개발 꾸러미를 짓는다. 지은 것은 이 회차의 기록 폴더에 남는다(일회용 비밀키는 그 스크립트가 지운다).
$demoArgs = @{ Bin = (Join-Path $Package 'remedy.exe') }
if ($unsignedNa) {
    $demoHow = '이번 판 엔진 {0} — 전과 같다(음성 칸은 해당 없음)' -f $pkgVersion
} else {
    $treeVersion = ''
    foreach ($tomlLine in [IO.File]::ReadAllLines((Join-Path $repo 'Cargo.toml'))) {
        if ($tomlLine -match '^\s*version\s*=\s*"([^"]+)"') { $treeVersion = $Matches[1]; break }
    }
    if ($treeVersion -ne $pkgVersion) {
        $demoHow = ('트리의 엔진 판 {0} 이 이번 판 {1} 과 달라 개발 꾸러미를 짓지 않았다 — 두 장 대신 음성 칸(룰만 바뀐 ' +
            '출시의 점검과 같은 칸)') -f $treeVersion, $pkgVersion
    } else {
        $devStart = Get-Date
        $demoDevDir = Join-Path $logRoot 'demo-dev'
        if (Test-Path -LiteralPath $demoDevDir) {
            # 같은 기록 폴더로 다시 부른 회차 — 앞 회차의 개발 꾸러미를 지운다. 앞 회차가 공유 release 실행 파일을 되돌리지
            # 못하고 남긴 백업(`New-DevPackage.ps1` 머리말 2)이 있으면 지우지 않고 멈춘다 — 되돌릴 사본이 그것뿐이다.
            $sharedBak = Join-Path $demoDevDir 'remedy.exe.shared-bak'
            if (Test-Path -LiteralPath $sharedBak) {
                Stop-Setup (("앞 회차가 공유 release 실행 파일을 되돌리지 못하고 남긴 백업이 있다 — 그 자리에 되돌리고 백업을 " +
                    "지운 뒤 다시 부른다: {0}") -f $sharedBak)
            }
            Remove-Item -LiteralPath $demoDevDir -Recurse -Force
        }
        try {
            & (Join-Path $h 'New-DevPackage.ps1') -Rule 'evilai-locust' -Out $demoDevDir `
                -Extra @((Join-Path $repo 'testbed\demo\newthreat'), (Join-Path $repo 'testbed\demo\php2shell')) | Out-Null
        } catch {
            Stop-Setup "시연의 9 · 10단계를 돌 개발 꾸러미를 짓지 못했다(New-DevPackage.ps1): $($_.Exception.Message)"
        }
        $devSeconds = [int]((Get-Date) - $devStart).TotalSeconds
        # 지은 트리 — 둘째 줄처럼 커밋과 커밋하지 않은 엔진 변경을 남긴다(`-EngineBin` 회차의 둘째 줄에는 없다).
        $devHead = "$(& git -C $repo rev-parse --short HEAD 2>$null)"
        $devDirty = @(& git -C $repo status --porcelain -- crates Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml 2>$null).Count
        $devVersion = Get-EngineVersion (Join-Path $demoDevDir 'pkg\remedy.exe')
        if ($devVersion -ne $pkgVersion) { Stop-Setup "개발 꾸러미의 판($devVersion)이 이번 판($pkgVersion)과 다르다: $demoDevDir" }
        $demoArgs.DevPackage = $demoDevDir
        $demoHow = '일회용 키 개발 꾸러미 {0} · 지은 것 {1}초 · 커밋 {2} · 커밋하지 않은 엔진 변경 {3} · 음성 칸도' -f $devVersion,
            $devSeconds, $devHead, $devDirty
    }
}

# ── 단계 ──────────────────────────────────────────────────────────────────────
New-Item -ItemType Directory -Force $LogDir | Out-Null
$summary = Join-Path $LogDir 'summary.txt'
[IO.File]::WriteAllText($summary, '')
function Note([string] $line) { $line; [IO.File]::AppendAllText($summary, $line + "`r`n") }
$script:failed = @()
$script:differs = @()
$script:notApplicable = @()
# 단계를 돌리고 판정한다 — `$judge` 는 기록의 줄들을 받아 (0 통과 · 3 다름 · 1 실패, 요약)을 **따로** 내보낸다.
# `$naWhy` 가 있으면 돌지 않고 `해당 없음` 과 그 까닭만 적는다 — 통과로도 실패로도 세지 않는다(끝 줄에 따로 든다).
function Step([string] $name, [scriptblock] $body, [scriptblock] $judge, [string] $naWhy) {
    if ($naWhy) {
        $script:notApplicable += $name
        Note ("{0}  해당 없음  0초  {1}  {2}" -f $name, (Get-Date -Format 'HH:mm:ss'), $naWhy)
        return
    }
    $t0 = Get-Date
    $log = Join-Path $LogDir "$name.log"
    try { & $body *>&1 | ForEach-Object { "$_" } | Out-File -FilePath $log -Encoding utf8 }
    catch { "THROWN: $($_.Exception.Message)" | Out-File -FilePath $log -Append -Encoding utf8 }
    $lines = @(Get-Content -LiteralPath $log -Encoding UTF8)
    $code, $what = & $judge $lines
    if ($lines -match '^THROWN:') { $code = 1; $what = "$what · 예외" }
    $word = '실패'
    if ($code -eq 0) { $word = '통과' }
    elseif ($code -eq 3) { $word = '다름'; $script:differs += $name }
    else { $script:failed += $name }
    Note ("{0}  {1}  {2}초  {3}  {4}" -f $name, $word, [int]((Get-Date) - $t0).TotalSeconds, (Get-Date -Format 'HH:mm:ss'), $what)
}
$verdictLine = {
    param($lines)
    $v = $lines | Where-Object { $_ -match '판정 (\d+)/(\d+) · 실패 (\d+)' } | Select-Object -Last 1
    $ok = [bool]($v -and $v -match '판정 (\d+)/(\d+) · 실패 0' -and $Matches[1] -eq $Matches[2])
    $(if ($ok) { 0 } else { 1 })
    $(if ($v) { $v.Trim() } else { '판정 줄 없음' })
}
$resetJudge = {
    param($lines)
    $ok = [bool]($lines -match '복원 완료')
    $(if ($ok) { 0 } else { 1 })
    $(if ($ok) { '복원 완료' } else { '복원 완료 줄 없음' })
}
$timingJudge = {
    param($lines)
    $runs = @($lines | Where-Object { $_ -match '^\S+\s+exit=-?\d+' })
    $(if ($runs.Count -eq 4) { 0 } else { 1 })
    '검사 {0}/4 · 종료 코드 {1}' -f $runs.Count, (($runs | ForEach-Object { if ($_ -match 'exit=(-?\d+)') { $Matches[1] } }) -join ' ')
}
# A/B 상태 줄 `이름 A 코드… B 코드…` 를 견준다
function Get-AbVerdict([string] $path) {
    if (-not (Test-Path -LiteralPath $path)) { 1; 'summary.txt 가 없다'; return }
    $rows = 0
    $differ = @()
    foreach ($l in Get-Content -LiteralPath $path) {
        if ($l -match '^(\S+)\s+A ((?:-?\d+ )*-?\d+)\s+B ((?:-?\d+ )*-?\d+)') {
            $rows++
            if ($Matches[2].Trim() -ne $Matches[3].Trim()) { $differ += $Matches[1] }
        }
    }
    $(if ($rows -eq 0) { 1 } elseif ($differ.Count -gt 0) { 3 } else { 0 })
    '상태 {0} · 다름 {1}{2}' -f $rows, $differ.Count, $(if ($differ.Count) { ' (' + ($differ -join ' ') + ')' } else { '' })
}
function Get-Status([string] $dir) {
    $p = Join-Path $dir 'status.txt'
    if (Test-Path -LiteralPath $p) { [IO.File]::ReadAllText($p).Trim() } else { '' }
}

$bin = Join-Path $Package 'remedy.exe'
$rule = Join-Path $Package 'plugins\log4j-check'
Set-Location $repo
Note ("시작 {0}  이번 판={1}  지난 공개본={2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Package, $PackageA)
Note ("가드 · 관측  앵커 없는 개발 빌드 {0} · {1} · sha256 {2}…" -f $engineVersion, $engineHow, $engineSha)
Note ("시연 9 · 10단계  {0}" -f $demoHow)
Step 'demo' { & (Join-Path $h 'Invoke-DemoVerify.ps1') @demoArgs } $verdictLine
Step 'menu' { & (Join-Path $h 'Invoke-MenuVerify.ps1') -Package $Package -Prepare -ReinfectOnly } $verdictLine
Step 'reset1' { & (Join-Path $h 'Reset-Vm.ps1') } $resetJudge
Step 'timing-a' { & (Join-Path $rcDir 'Measure-ScanTiming.ps1') -Package $PackageA } $timingJudge
Step 'timing' { & (Join-Path $rcDir 'Measure-ScanTiming.ps1') -Package $Package } $timingJudge
Step 'outside' {
    & (Join-Path $rcDir 'Invoke-AbOutside.ps1') -PackageA $PackageA -PackageB $Package -PhpZip $phpZip -NodeExe $NodeExe `
        -OutDir (Join-Path $LogDir 'outside')
} { param($lines) Get-AbVerdict (Join-Path $LogDir 'outside\summary.txt') }
Step 'reset2' { & (Join-Path $h 'Reset-Vm.ps1') } $resetJudge
Step 'modules' {
    & (Join-Path $rcDir 'Invoke-AbModules.ps1') -PackageA $PackageA -PackageB $Package -PhpZip $phpZip -OutDir (Join-Path $LogDir 'modules')
} { param($lines) Get-AbVerdict (Join-Path $LogDir 'modules\summary.txt') }
Step 'reset3' { & (Join-Path $h 'Reset-Vm.ps1') } $resetJudge
Step 'sources' {
    & (Join-Path $rcDir 'Invoke-AbSources.ps1') -PackageA $PackageA -PackageB $Package -PhpZip $phpZip -OutDir (Join-Path $LogDir 'sources')
} { param($lines) Get-AbVerdict (Join-Path $LogDir 'sources\summary.txt') }
Step 'reset4' { & (Join-Path $h 'Reset-Vm.ps1') } $resetJudge
Step 'nssm' {
    & (Join-Path $rcDir 'Invoke-AbNssm.ps1') -PackageA $PackageA -PackageB $Package -OutDir (Join-Path $LogDir 'nssm')
} { param($lines) Get-AbVerdict (Join-Path $LogDir 'nssm\summary.txt') }
Step 'reset5' { & (Join-Path $h 'Reset-Vm.ps1') } $resetJudge
Step 'log4j-disk' {
    & (Join-Path $rcDir 'Invoke-Log4jDiskProbe.ps1') -Bin $bin -Rule $rule -OutDir (Join-Path $LogDir 'log4j-disk')
} {
    param($lines)
    $st = Get-Status (Join-Path $LogDir 'log4j-disk')
    $(if ($st -match '^exit=0 ') { 0 } else { 1 })
    $(if ($st) { "$st (깨끗한 C: → 0)" } else { 'status.txt 없음' })
}
Step 'log4j-positive' {
    & (Join-Path $rcDir 'Invoke-Log4jPositiveProbe.ps1') -Bin $bin -Rule $rule -Core (Join-Path $jars 'log4j-core-2.14.1.jar') `
        -Fixed (Join-Path $jars 'log4j-core-2.17.1.jar') -War $war -Boot $boot -OutDir (Join-Path $LogDir 'log4j-positive')
} {
    param($lines)
    $dir = Join-Path $LogDir 'log4j-positive'
    $st = Get-Status $dir
    $screen = ''
    if (Test-Path -LiteralPath (Join-Path $dir 'stdout.txt')) { $screen = [IO.File]::ReadAllText((Join-Path $dir 'stdout.txt'), [Text.Encoding]::UTF8) }
    $wide = [char]::ConvertFromUtf32(0x1F600) + [char]::ConvertFromUtf32(0x20000)
    $expect = @('\l4jtest\plain\log4j-core-2.14.1.jar', '\l4jtest\war\app.war!/WEB-INF/lib/logging-lib.jar',
        '\l4jtest\boot\app.jar!/BOOT-INF/lib/logging-lib.jar', '\renamed-lib.jar', "\l4jtest\x$wide\lib$wide.jar")
    $found = @($expect | Where-Object { $screen.Contains($_) })
    $fixedShown = $screen.Contains('\l4jtest\fixed\')
    $(if ($st -match '^exit=2 ' -and $found.Count -eq $expect.Count -and -not $fixedShown) { 0 } else { 1 })
    '{0} · 놓은 취약 {1}/{2} 이 화면에 · 고친 판 {3}' -f $st, $found.Count, $expect.Count, $(if ($fixedShown) { '화면에 있다' } else { '화면에 없다' })
}
# 이번 판의 Apache 룰 하네스 — 놓은 설치본 · 서비스 · 프로세스는 하네스가 치운다(되돌리기는 아래 reset6).
Step 'apache' {
    & (Join-Path $h 'Invoke-ApacheVerify.ps1') -Package $Package -ApacheZip $apacheZip -LogDir (Join-Path $LogDir 'apache')
} $verdictLine
# 이번 판의 Java4Shell 점검 룰 하네스 — 놓은 홈 · 서비스 · 프로세스는 하네스가 치운다(되돌리기는 아래 reset6).
Step 'java4shell' {
    & (Join-Path $h 'Invoke-Java4ShellVerify.ps1') -Package $Package -JdkZip $jdkZip -LogDir (Join-Path $LogDir 'java4shell')
} $verdictLine
# 이번 판의 nginx2root 점검 룰 하네스 — 놓은 설치본 · 서비스 · 프로세스는 하네스가 치운다(되돌리기는 아래 reset6).
Step 'nginx' {
    & (Join-Path $h 'Invoke-Nginx2rootVerify.ps1') -Package $Package -NginxZipDir $nginxDir -LogDir (Join-Path $LogDir 'nginx')
} $verdictLine
# 이번 판의 PHP 11월 보안 업데이트 점검 룰 하네스 — 놓은 설치본 · 서비스 · 프로세스 · 링크는 하네스가 치운다(되돌리기는 아래
# reset6). 치울 자리가 시작 전에 랩에 있으면 아무것도 지우지 않고 멈춘다 — 그때는 판정 줄이 없어 실패로 센다.
Step 'php2611' {
    & (Join-Path $h 'Invoke-Php202611Verify.ps1') -Package $Package -PhpZipDir $phpWinDir -LogDir (Join-Path $LogDir 'php2611')
} $verdictLine
# 머리 줄로 찾는 새 룰 하네스(2026-11-21) — 새 룰 PR 이 이 스크립트를 고치지 않게(셋이 함께 지으면 이 자리가 부딪혔다), 하네스
# 머리 40줄 안의 `# rc 묶음: <단계 이름>` 줄을 읽어 손으로 적은 하네스 뒤에 이름순으로 돈다. 표준 인자(`-Package` · `-LogDir` ·
# `-Inputs` — 시료는 그 하네스가 `-Inputs` 아래에 스스로 받는다)를 받고 끝에 '판정 N/N · 실패 0' 줄을 내는 하네스여야 한다.
# 손으로 적은 단계와 이름이 같으면 두 번 돌지 않는다.
$handStages = @('demo', 'menu', 'apache', 'java4shell', 'nginx', 'php2611', 'log4j-disk', 'log4j-positive')
foreach ($hostHarness in (Get-ChildItem -LiteralPath $h -Filter '*.ps1' | Sort-Object Name)) {
    $stageName = $null
    foreach ($headLine in (Get-Content -LiteralPath $hostHarness.FullName -TotalCount 40 -Encoding UTF8)) {
        if ($headLine -match '^# rc 묶음: *([a-z0-9][a-z0-9-]*)') { $stageName = $Matches[1]; break }
    }
    if (-not $stageName -or $handStages -contains $stageName) { continue }
    $harnessPath = $hostHarness.FullName
    $stageDir = Join-Path $LogDir $stageName
    Step $stageName { & $harnessPath -Package $Package -LogDir $stageDir -Inputs $Inputs } $verdictLine
}
# 종료 코드의 Windows 회귀 — A/B 가 아니라 정한 값을 단정한다(전에는 출시 경로 밖 `Invoke-Sweep` 에서만 돌았다).
# 가드 중단 5(상한 · 보호 경로) · 관측 불완전 6 · 일부 실패 3. Partial 은 남의 감염이 없고 게스트에 node.exe 가 있어야
# 서므로 이 자리다(outside · nssm 이 치운 Node.js 는 reset5 가 되살렸다). 남긴 RunOnce 예약은 아래 reset6 이 되돌린다.
# 가드 · 관측은 하네스의 서명 없는 룰을 주므로 같은 엔진 판의 앵커 없는 개발 빌드로 돌고(머리말), 이번 판의 실행 파일은
# exit5-unsigned 가 잰다 — 같은 가드 룰을 run 둘 · scan · verify 에 주어 넷 모두 5 · 서명 관문의 문장 · 결과 폴더 없음 ·
# 기계 그대로. 그 관문이 없는 1.29.0 전 엔진이면 돌지 않고 해당 없음이다(`$unsignedNa` · 머리말).
# 차례 조건: exit5-unsigned 의 넷째 호출 `verify` 는 서명 관문의 5 로 판정 전에 멈춘다 — 1.37.0 까지의 엔진은 그 전에 재부팅
# 뒤 재평가 예약(RunOnce)을 지웠고, 그 뒤 엔진은 판정을 낸 `verify` 만 지운다. 옛 엔진의 꾸러미를 돌려도 맞도록 이 단계는
# 예약을 남겨 두고 보는 단계 사이에 두지 않는다 — 지금은 뒤의 exit3-partial 이 스스로 예약을 심고 reset6 이 되돌린다.
Step 'exit5-guard' { & (Join-Path $h 'Invoke-GuardVerify.ps1') -Package $engineDir } $verdictLine
Step 'exit6-obs' { & (Join-Path $h 'Invoke-ObsVerify.ps1') -Package $engineDir } $verdictLine
Step 'exit5-unsigned' { & (Join-Path $h 'Invoke-GuardVerify.ps1') -Package $Package -Refused } $verdictLine $unsignedNa
Step 'exit3-partial' { & (Join-Path $h 'Invoke-PartialVerify.ps1') -Package $Package } $verdictLine
Step 'reset6' { & (Join-Path $h 'Reset-Vm.ps1') } $resetJudge
Step 'net-ab' {
    & (Join-Path $rcDir 'Invoke-AbNet.ps1') -PackageA $PackageA -PackageB $Package -ImagesDir $images -OutDir (Join-Path $LogDir 'net-ab')
} {
    param($lines)
    $p = Join-Path $LogDir 'net-ab\summary.txt'
    $all = @()
    if (Test-Path -LiteralPath $p) { $all = @(Get-Content -LiteralPath $p -Encoding UTF8) }
    $pairs = @($all | Where-Object { $_ -match '\sA=(-?\d+) B=(-?\d+)\s' })
    $differ = @($pairs | Where-Object { $_ -match '\sA=(-?\d+) B=(-?\d+)\s' -and $Matches[1] -ne $Matches[2] })
    $last = $all | Where-Object { $_ -match '^same \d+ - different \d+$' } | Select-Object -Last 1
    $(if ($pairs.Count -eq 0 -or -not $last) { 1 } elseif ($differ.Count -gt 0 -or $last -notmatch 'different 0$') { 3 } else { 0 })
    '짝 {0} · 종료 코드 다름 {1} · {2}' -f $pairs.Count, $differ.Count, $(if ($last) { $last } else { '끝 줄 없음' })
}
# 이번 판의 remedy-net.exe 로 이미지의 Apache — 리눅스 하네스와 같은 표(net-apache-cases.txt).
Step 'net-apache' {
    & (Join-Path $rcDir 'Invoke-NetApache.ps1') -Bin (Join-Path $Package 'remedy-net\remedy-net.exe') `
        -Criteria (Join-Path $Package 'plugins\remedy-net-criteria') -ImagesDir $apacheImages -OutDir (Join-Path $LogDir 'net-apache')
} $verdictLine
# 서명 확인의 종료 코드 — 손대지 않은 꾸러미 0 · 고친 · 더한 · 지운 파일과 없는 서명 5. 이 기계에서 박힌 앵커로 잰다(VM 이 필요 없다).
Step 'exit5-sign' { & (Join-Path $h 'Invoke-SignVerify.ps1') -Package $Package } $verdictLine
# 메뉴의 고르는 화면 셋이 80칸 × 24줄에서 방향키 화면인가 — 이 기계의 가상 콘솔로 이번 판만(VM 이 필요 없다 · 머리말).
$keysJudge = {
    param($lines)
    $v = $lines | Where-Object { $_ -match '합: (\d+) / (\d+)' } | Select-Object -Last 1
    $ok = [bool]($v -and $v -match '합: (\d+) / (\d+)' -and $Matches[1] -eq $Matches[2] -and [int]$Matches[2] -gt 0)
    $(if ($ok) { 0 } else { 1 })
    $(if ($v) { $v.Trim() } else { '합 줄 없음' })
}
Step 'menu-keys' {
    & (Join-Path $h 'Invoke-MenuKeysVerify.ps1') -Package $Package -Out (Join-Path $LogDir 'menu-keys')
} $keysJudge $keysNa
# 실행 파일의 코드서명 상태마다 자기무결성의 치료 문(1.24.0 · 결정 S2) — 받은 실행 파일이 서명돼 있으면 루트 없는 오프라인
# 기계(B)까지 잰다. 인증서 저장소를 바꾸므로 그 하네스가 끝에 VM 을 되돌린다 — 그래서 맨 끝이다.
Step 'codesign-trust' {
    & (Join-Path $h 'Invoke-CodeSignTrustVerify.ps1') -Package $Package -LogDir (Join-Path $LogDir 'codesign-trust')
} $verdictLine

$tail = @()
if ($script:failed.Count) { $tail += '실패: ' + ($script:failed -join ', ') }
if ($script:differs.Count) { $tail += '다름: ' + ($script:differs -join ', ') }
$verdictWord = '모두 통과'
if ($tail.Count) { $verdictWord = $tail -join ' · ' } elseif ($script:notApplicable.Count) { $verdictWord = '나머지 모두 통과' }
if ($script:notApplicable.Count) { $verdictWord += ' · 해당 없음(통과로 세지 않음): ' + ($script:notApplicable -join ', ') }
Note ("끝 {0} · {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $verdictWord)
if ($tail.Count) {
    Note '다름은 그 단계의 summary.txt 에서 A 와 B 가 다른 줄을 보고 의도한 변경인지 정한다'
    exit 1
}
exit 0
