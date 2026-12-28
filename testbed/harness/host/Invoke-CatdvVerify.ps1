#Requires -Version 5.1
# 룰: catdv-check-windows — 묶어 낸 출시의 필수 점검 ① 이 이 하네스를 찾아 아래 입력으로 돌린다(Invoke-RuleHarness.ps1 · -Package · -LogDir)
# 입력: 없음
# rc 묶음: catdv
# 하네스 표: Windows 랩(러너 · 랩 VM) | CatDV Server 점검 룰 — 제거 정보와 설치 폴더의 버전(같음 · 한쪽만 · 어긋남) · 폴더를 바꾼 설치 · 복사본과 남은 설치 정보 · 기본 폴더 밖의 서비스와 도는 서버
<#
.SYNOPSIS
    CatDV Server 점검 룰(catdv-check-windows)을 랩 VM 에서 잰다 — 설치 모양마다 종료 코드와 화면.

.DESCRIPTION
    `-Package` 는 `remedy-windows-x64` 폴더다(내려받아 푼 배포본, 또는 `New-DevPackage.ps1` 로 꾸린 개발용). 그 remedy.exe 와
    그 안의 `plugins\catdv-check-windows` 를 그대로 쓴다 — 배포본은 배포 키로 서명한 룰만 받는다.

    # 무해한가

    악용하는 것이 없다. 룰이 읽는 것은 버전이 적힌 글자다. 자리 채우기는 **실제 설치본의 모양**(2026-12-28 랩 실측 — 제조사
    설치 파일 10.8.0 · 10.8.1 이 남기는 제거 정보 키 · 폴더 · 서비스)만 맞춘 레지스트리 값과 작은 파일이다. 서비스는 만들기만 하고
    시작하지 않는다. 도는 서버 자리에는 Windows 의 `PING.EXE` 사본을 `CatDVServer.exe` 이름으로 잠깐 띄운다. 놓은 것은 경우마다,
    그리고 끝에 모두 치운다. **진짜 CatDV Server 가 깔린 기계에서는 시작하지 않는다.**

    제조사 설치 파일(하나에 240 MB)은 받지 않는다 — 진짜 설치본으로 잰 기록은 룰의 RELEASE.md 에 있다.

    # 무엇을 재나

      V  깐 그대로 15 — 제거 정보와 폴더의 버전이 같다. 10.8.0 · 10.8 · 10.7.9 · 10.6.0 · 9.3.3 · 7.4.3(버전이 다음 줄) · 10.8.0p9 2 · 10.8.1 ·
         10.8.1p5 · 10.8.2 · 10.8.10 · 10.10.0 · 11.0.0 0 · Release Notes.html 이 없는 10.8.0 2 · 10.8.1 0
      K  제거 정보로만 8 — 다른 폴더에 설치 10.8.0 2 · 10.8.1(그 폴더의 서비스 포함) 0 · 버전이 없음 6 · 서버 파일 없이 남은
         10.8.0 6 · 10.8.1 0 · 읽지 못하는 버전 6 · 읽지 못하는 버전 + 고친 폴더 6 · 읽지 못하는 버전 + 옛 폴더 2
      F  폴더로만 6 — 제거 정보가 없다. 10.8.0 2 · 7.4.3(버전이 다음 줄) 2 · 10.8.1 0 · Release Notes.html 없음 6 · 제목 없음 6 ·
         서버 본체 없이 남은 폴더 0
      M  어긋남 2 — 제거 정보 10.8.0 · 폴더 10.8.1 6 · 제거 정보 10.8.1 · 폴더 10.8.0 6
      C  복사본 4 — 고친 설치본 + 옆의 옛 복사본 0 · 안쪽의 옛 복사본 0 · 복사본만 0 · 옛 설치본 + 옆의 고친 복사본 2
      P  서비스 · 프로세스 7 — 기본 폴더의 서비스 · 도는 서버(10.8.1) 0 · 기본 폴더 밖의 서비스 · 도는 서버 6 · 고친 설치본 + 밖의
         서비스 6 · 옛 설치본 + 밖의 서비스 2 · 다른 이름의 서비스 0
      N  CatDV 없음 1 — 0
      S  화면 9 — 취약 줄의 CVE 문구(제거 정보 · 폴더) · 고친 버전이라는 줄 · 까닭 다섯 · 옛 설치본의 화면에 고친 버전이라는 줄이 없다

    `-LogDir` 에 경우마다 화면(`<칸>.txt`)과 summary.txt 를 남긴다. 끝줄은 `판정 N/T · 실패 M` 이다.
    종료 코드: 0 = 모든 칸 통과 · 1 = 하나라도 실패.

.EXAMPLE
    .\testbed\harness\host\Invoke-CatdvVerify.ps1 -Package D:\dl\x\remedy-windows-x64 -LogDir D:\dl\catdv-win
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [Parameter(Mandatory = $true)][string] $LogDir,
    # rc 묶음이 표준 인자로 준다 — 받을 시료가 없어 쓰지 않는다.
    [string] $Inputs,
    [string] $VmAddress
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'VmSession.ps1')

$rule = 'catdv-check-windows'
$exe = Join-Path $Package 'remedy.exe'
$ruleDir = Join-Path $Package "plugins\$rule"
foreach ($p in @($exe, (Join-Path $ruleDir 'plugin.yaml'))) {
    if (-not (Test-Path -LiteralPath $p)) { throw "없다: $p" }
}
New-Item -ItemType Directory -Force $LogDir | Out-Null
$LogDir = (Resolve-Path -LiteralPath $LogDir).ProviderPath
$utf8 = New-Object System.Text.UTF8Encoding $false
$summary = Join-Path $LogDir 'summary.txt'
[IO.File]::WriteAllText($summary, '', $utf8)
function Note([string] $line) { $line; [IO.File]::AppendAllText($summary, $line + "`n", $utf8) }

# 게스트에서 쓰는 도구 — 놓기 · 치우기. 경우마다 같은 세션에서 다시 정의한다(Invoke-Command 는 범위를 잇지 않는다).
$guestTools = {
    $uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CatDV Server'
    $vendorDir = 'C:\Program Files\Square Box'
    $home0 = "$vendorDir\CatDV Server"
    $madeDirs = @($vendorDir, 'C:\RemedyLabCatdv')
    $madeServices = @('CatDV Server', 'RemedyLabCatdvOut', 'RemedyLabCatdvOther')
    function Clear-Layouts {
        foreach ($s in $madeServices) {
            if (Get-Service -Name $s -ErrorAction SilentlyContinue) { & sc.exe delete $s | Out-Null }
        }
        # 이 하네스가 놓은 폴더에서 도는 것만 — 시작 전 검사가 두 폴더 모두 없었던 것을 보았다.
        foreach ($p in @(Get-Process -Name CatDVServer -ErrorAction SilentlyContinue |
                    Where-Object { $_.Path -like "$vendorDir\*" -or $_.Path -like 'C:\RemedyLabCatdv\*' })) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            $null = $p.WaitForExit(10000)
        }
        if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey -Recurse -Force }
        foreach ($d in $madeDirs) {
            if (Test-Path -LiteralPath $d) { [System.IO.Directory]::Delete('\\?\' + $d, $true) }
        }
    }
    # 제거 정보 — `버전|설치 폴더`. 설치 프로그램이 적는 값 여덟 가운데 룰과 화면에 걸리는 다섯이다. 버전이 `-` 면 그 값을 빼고 적는다.
    function New-UninstallEntry([string] $line) {
        $version, $dir = $line -split '\|'
        if (-not $dir) { $dir = $home0 }
        New-Item -Path $uninstallKey -Force | Out-Null
        $values = [ordered]@{ DisplayName = 'CatDV Server'; DisplayVersion = $version; Publisher = 'Square Box'
            DisplayIcon = "$dir\uninstall.exe"; UninstallString = "$dir\uninstall.exe" }
        if ($version -eq '-') { $values.Remove('DisplayVersion') }
        foreach ($n in $values.Keys) { New-ItemProperty -Path $uninstallKey -Name $n -Value $values[$n] -PropertyType String -Force | Out-Null }
    }
    # 설치 폴더 — `폴더|꼴|버전`. 꼴: dt(9.3.3 부터의 꼴) · next(`<dt>` 다음 줄에 버전 — 7.4.3) · none(Release Notes.html 이 없다) ·
    # notitle(제목이 없다) · nobody(dt 와 같되 서버 본체가 없다)
    function New-ServerFolder([string] $line) {
        $dir, $form, $version = $line -split '\|'
        $dir = $dir.Replace('HOME', $home0)
        New-Item -ItemType Directory -Force "$dir\lib" | Out-Null
        $enc = New-Object System.Text.UTF8Encoding $false
        [IO.File]::WriteAllText("$dir\CatDVServer.exe", 'REMEDY-LAB placeholder CatDVServer.exe', $enc)
        if ($form -ne 'nobody') { [IO.File]::WriteAllText("$dir\lib\server.jar", 'REMEDY-LAB placeholder server.jar', $enc) }
        $head = "<html>`n<body>`n<h1>Release Notes</h1>`n<ul>`n<li>placeholder</li>`n</ul>`n`n"
        $title = "<h2>Version History</h2>`n<dl>`n"
        $tail = "<dd>`n<ul>`n<li>placeholder</li>`n</ul>`n</dd>`n<dt> 7.4.0 (19th November 2018)</dt>`n<dd>placeholder</dd>`n</dl>`n</body>`n</html>`n"
        $text = switch ($form) {
            { $_ -in 'dt', 'nobody' } { "$head$title`n<dt> $version (1st Dec 2026)</dt>`n$tail" }
            'next' { "$head$title<dt>`n$version (1st April 2019)`n$tail" }
            'notitle' { "$head<dl>`n`n<dt> $version (1st Dec 2026)</dt>`n$tail" }
            'none' { $null }
            default { throw "모르는 꼴: $form" }
        }
        if ($null -ne $text) { [IO.File]::WriteAllText("$dir\Release Notes.html", $text, $enc) }
    }
}

$cases = @(
    @{ id = 'V1'; what = '10.8.0'; expect = 2; reg = '10.8.0'; dirs = @('HOME|dt|10.8.0'); service = 'HOME';
       screen = 'CVE-2026-156441 · CVE-2026-156442 의 영향을 받는 버전입니다 — 10.8.1 이상으로 올리고 CatDV Server 를 다시 시작하십시오'
       absent = '고친 버전(10.8.1 이상)입니다' },
    @{ id = 'V2'; what = '10.8.1(고친 버전)'; expect = 0; reg = '10.8.1'; dirs = @('HOME|dt|10.8.1'); service = 'HOME' },
    @{ id = 'V3'; what = '10.7.9'; expect = 2; reg = '10.7.9'; dirs = @('HOME|dt|10.7.9') },
    @{ id = 'V4'; what = '9.3.3'; expect = 2; reg = '9.3.3'; dirs = @('HOME|dt|9.3.3') },
    @{ id = 'V5'; what = '7.4.3(버전이 다음 줄)'; expect = 2; reg = '7.4.3'; dirs = @('HOME|next|7.4.3') },
    @{ id = 'V6'; what = '10.8.0p9(폴더에는 10.8.0)'; expect = 2; reg = '10.8.0p9'; dirs = @('HOME|dt|10.8.0') },
    @{ id = 'V7'; what = '10.8.1p5(폴더에는 10.8.1)'; expect = 0; reg = '10.8.1p5'; dirs = @('HOME|dt|10.8.1') },
    @{ id = 'V8'; what = '10.8.2'; expect = 0; reg = '10.8.2'; dirs = @('HOME|dt|10.8.2') },
    @{ id = 'V9'; what = '10.8.10(글자로 견주면 10.8.2 앞)'; expect = 0; reg = '10.8.10'; dirs = @('HOME|dt|10.8.10') },
    @{ id = 'V10'; what = '10.10.0(글자로 견주면 10.8.1 앞)'; expect = 0; reg = '10.10.0'; dirs = @('HOME|dt|10.10.0') },
    @{ id = 'V11'; what = '11.0.0'; expect = 0; reg = '11.0.0'; dirs = @('HOME|dt|11.0.0') },
    @{ id = 'V12'; what = '10.8.0 · Release Notes.html 없음'; expect = 2; reg = '10.8.0'; dirs = @('HOME|none') },
    @{ id = 'V13'; what = '10.8.1 · Release Notes.html 없음'; expect = 0; reg = '10.8.1'; dirs = @('HOME|none') },
    @{ id = 'V14'; what = '10.6.0'; expect = 2; reg = '10.6.0'; dirs = @('HOME|dt|10.6.0') },
    @{ id = 'V15'; what = '10.8(두 칸)'; expect = 2; reg = '10.8'; dirs = @('HOME|dt|10.8') },

    @{ id = 'K1'; what = '다른 폴더에 설치 10.8.0'; expect = 2; reg = '10.8.0|C:\RemedyLabCatdv\Server'; dirs = @('C:\RemedyLabCatdv\Server|dt|10.8.0') },
    @{ id = 'K2'; what = '다른 폴더에 설치 10.8.1 + 그 폴더의 서비스'; expect = 0; reg = '10.8.1|C:\RemedyLabCatdv\Server';
       dirs = @('C:\RemedyLabCatdv\Server|dt|10.8.1'); outService = 'C:\RemedyLabCatdv\Server' },
    @{ id = 'K3'; what = '서버 파일 없이 남은 제거 정보 10.8.0'; expect = 6; reg = '10.8.0'; dirs = @();
       screen = '폴더만 지우고 남은 설치 정보인지' },
    @{ id = 'K4'; what = '서버 파일 없이 남은 제거 정보 10.8.1'; expect = 0; reg = '10.8.1'; dirs = @() },
    @{ id = 'K5'; what = '읽지 못하는 버전 + 폴더 10.8.1'; expect = 6; reg = 'unknown'; dirs = @('HOME|dt|10.8.1');
       screen = '(제거 정보)에서 CatDV Server 의 버전을 읽지 못했습니다 — 버전을 직접 확인하십시오' },
    @{ id = 'K6'; what = '읽지 못하는 버전 + 폴더 10.8.0'; expect = 2; reg = 'unknown'; dirs = @('HOME|dt|10.8.0') },
    @{ id = 'K7'; what = '다른 폴더에 설치 · 제거 정보에 버전이 없음'; expect = 6; reg = '-|C:\RemedyLabCatdv\Server'; dirs = @('C:\RemedyLabCatdv\Server|dt|10.8.0') },
    @{ id = 'K8'; what = '서버 파일 없이 남은 제거 정보 · 읽지 못하는 버전'; expect = 6; reg = 'unknown'; dirs = @() },

    @{ id = 'F1'; what = '제거 정보 없음 + 폴더 10.8.0'; expect = 2; dirs = @('HOME|dt|10.8.0');
       screen = '이 폴더의 CatDV Server 는 CVE-2026-156441 · CVE-2026-156442 의 영향을 받는 버전입니다' },
    @{ id = 'F2'; what = '제거 정보 없음 + 폴더 10.8.1'; expect = 0; dirs = @('HOME|dt|10.8.1') },
    @{ id = 'F3'; what = '제거 정보 없음 + Release Notes.html 없음'; expect = 6; dirs = @('HOME|none');
       screen = '버전을 읽지 못했습니다(Windows 프로그램 목록에도 없습니다)' },
    @{ id = 'F4'; what = '제거 정보 없음 + 제목 없음'; expect = 6; dirs = @('HOME|notitle|10.8.0') },
    @{ id = 'F5'; what = '서버 본체 없이 남은 폴더'; expect = 0; dirs = @('HOME|nobody|10.7.9') },
    @{ id = 'F6'; what = '제거 정보 없음 + 폴더 7.4.3(버전이 다음 줄)'; expect = 2; dirs = @('HOME|next|7.4.3') },

    @{ id = 'M1'; what = '제거 정보 10.8.0 · 폴더 10.8.1'; expect = 6; reg = '10.8.0'; dirs = @('HOME|dt|10.8.1');
       screen = '폴더의 파일을 손으로 바꿨거나 복사해 둔 폴더로 되돌린 서버일 수 있습니다' },
    @{ id = 'M2'; what = '제거 정보 10.8.1 · 폴더 10.8.0'; expect = 6; reg = '10.8.1'; dirs = @('HOME|dt|10.8.0');
       screen = 'Windows 프로그램 목록(제거 정보)에 적힌 CatDV Server 는 고친 버전(10.8.1 이상)입니다' },

    @{ id = 'C1'; what = '10.8.1 + 옆의 옛 복사본 둘'; expect = 0; reg = '10.8.1';
       dirs = @('HOME|dt|10.8.1', 'HOME.bak|dt|10.7.9', 'HOME - Copy|dt|10.8.0') },
    @{ id = 'C2'; what = '10.8.1 + 설치 폴더 안의 옛 복사본'; expect = 0; reg = '10.8.1';
       dirs = @('HOME|dt|10.8.1', 'HOME\backup\CatDV Server|dt|10.8.0') },
    @{ id = 'C3'; what = '복사본만'; expect = 0; dirs = @('C:\RemedyLabCatdv\backup\CatDV Server|dt|10.8.0', 'HOME.old|dt|10.7.9') },
    @{ id = 'C4'; what = '10.8.0 + 옆의 고친 복사본'; expect = 2; reg = '10.8.0'; dirs = @('HOME|dt|10.8.0', 'HOME.new|dt|10.8.1') },

    @{ id = 'P1'; what = '기본 폴더의 서비스 · 10.8.1'; expect = 0; reg = '10.8.1'; dirs = @('HOME|dt|10.8.1'); service = 'HOME' },
    @{ id = 'P2'; what = '기본 폴더에서 도는 서버 · 10.8.1'; expect = 0; reg = '10.8.1'; dirs = @('HOME|dt|10.8.1'); process = 'HOME' },
    @{ id = 'P3'; what = '기본 폴더 밖의 서비스'; expect = 6; dirs = @('C:\RemedyLabCatdv\Server|dt|10.8.0'); outService = 'C:\RemedyLabCatdv\Server';
       screen = '밖의 CatDV Server(위 경로)가 돌고 있거나 서비스로 등록돼' },
    @{ id = 'P4'; what = '기본 폴더 밖에서 도는 서버'; expect = 6; dirs = @('C:\RemedyLabCatdv\Server|dt|10.8.0'); process = 'C:\RemedyLabCatdv\Server' },
    @{ id = 'P5'; what = '고친 설치본 + 기본 폴더 밖의 서비스'; expect = 6; reg = '10.8.1';
       dirs = @('HOME|dt|10.8.1', 'C:\RemedyLabCatdv\Server|dt|10.8.0'); outService = 'C:\RemedyLabCatdv\Server' },
    @{ id = 'P6'; what = '이름만 비슷한 다른 서비스'; expect = 0; otherService = 'C:\RemedyLabCatdv\Other\MediaServer.exe' },
    @{ id = 'P7'; what = '옛 설치본 + 기본 폴더 밖의 서비스'; expect = 2; reg = '10.8.0';
       dirs = @('HOME|dt|10.8.0', 'C:\RemedyLabCatdv\Server|dt|10.8.1'); outService = 'C:\RemedyLabCatdv\Server' },

    @{ id = 'N1'; what = 'CatDV 없음'; expect = 0 }
)

$pass = 0
$fail = 0
$total = 0
function Check([string] $id, [string] $what, [bool] $ok, [string] $evidence) {
    $script:total++
    if ($ok) { $script:pass++ } else { $script:fail++ }
    Note ('{0,-5} {1}  {2} — {3}' -f $id, $(if ($ok) { '통과' } else { '실패' }), $what, $evidence)
}

$addr = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
$session = Connect-LabVm -VmAddress $addr
$g = 'C:\remedy-probe'
$placed = $false
try {
    Note ("시작 {0}  꾸러미={1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Package)
    # 이미 깔린 것이 있으면 시작하지 않는다 — 치우기가 진짜 설치본을 지운다.
    $found = Invoke-Command -Session $session -ScriptBlock {
        @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CatDV Server', 'C:\Program Files\Square Box', 'C:\RemedyLabCatdv') |
            Where-Object { Test-Path -LiteralPath $_ }
        if (Get-Service -Name 'CatDV Server' -ErrorAction SilentlyContinue) { '서비스 CatDV Server' }
        if (Get-Process -Name CatDVServer -ErrorAction SilentlyContinue) { '도는 CatDVServer.exe' }
    }
    if ($found) { throw "이미 있다(진짜 설치본일 수 있어 시작하지 않는다): $($found -join ' · ')" }
    $placed = $true
    Invoke-Command -Session $session -ArgumentList $g -ScriptBlock {
        param($g)
        if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
        New-Item -ItemType Directory -Force "$g\plugins\catdv-check-windows", "$g\out" | Out-Null
    }
    Copy-GuestFile -Session $session -Source $exe -Destination "$g\remedy.exe"
    Copy-GuestRuleFolder -Session $session -Source $ruleDir -Destination "$g\plugins\$rule"

    foreach ($c in $cases) {
        Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $c.reg, $c.dirs, $c.service, $c.outService, $c.process, $c.otherService -ScriptBlock {
            param($tools, $reg, $dirs, $service, $outService, $process, $otherService)
            . ([scriptblock]::Create($tools))
            Clear-Layouts
            if ($reg) { New-UninstallEntry $reg }
            foreach ($d in @($dirs)) { if ($d) { New-ServerFolder ([string]$d) } }
            # 제조사의 서비스는 경로에 빈칸이 있는데도 따옴표를 붙이지 않는다(실측) — 그대로 만든다.
            if ($service) { New-Service -Name 'CatDV Server' -BinaryPathName ($service.Replace('HOME', $home0) + '\CatDVServer.exe') -StartupType Manual | Out-Null }
            if ($outService) { New-Service -Name 'RemedyLabCatdvOut' -BinaryPathName ($outService + '\CatDVServer.exe') -StartupType Manual | Out-Null }
            if ($otherService) { New-Service -Name 'RemedyLabCatdvOther' -BinaryPathName $otherService -StartupType Manual | Out-Null }
            if ($process) {
                $file = $process.Replace('HOME', $home0) + '\CatDVServer.exe'
                Copy-Item -LiteralPath "$env:windir\System32\PING.EXE" -Destination $file -Force
                Start-Process -FilePath $file -ArgumentList @('-n', '600', '127.0.0.1') -WindowStyle Hidden | Out-Null
                Start-Sleep -Seconds 1
            }
        }
        $r = Invoke-GuestExe -Session $session -Path "$g\remedy.exe" -WorkingDirectory $g `
            -Arguments @('scan', '--plugin', "$g\plugins\$rule\plugin.yaml", '--out-dir', "$g\out\$($c.id)")
        $screen = [string]$r.out + [string]$r.err
        [IO.File]::WriteAllText((Join-Path $LogDir "$($c.id).txt"), ("exit={0}`n{1}" -f $r.exit, $screen), $utf8)
        Check $c.id $c.what ($r.exit -eq $c.expect) ("종료 {0} (기대 {1})" -f $r.exit, $c.expect)
        if ($c.screen) { Check "S-$($c.id)" "화면 — $($c.what)" ($screen.Contains($c.screen)) $c.screen }
        # 화면이 비면 '없다' 가 조용히 통과한다 — 취약 줄이 있는 화면에서만 센다.
        if ($c.absent) { Check "A-$($c.id)" "화면에 없다 — $($c.what)" ($screen.Contains($c.screen) -and -not $screen.Contains($c.absent)) $c.absent }
    }
}
finally {
    try {
        if ($placed) {
            Invoke-Command -Session $session -ArgumentList $guestTools.ToString(), $g -ScriptBlock {
                param($tools, $g)
                . ([scriptblock]::Create($tools))
                Clear-Layouts
                if (Test-Path -LiteralPath $g) { [System.IO.Directory]::Delete('\\?\' + $g, $true) }
            }
        }
    } finally { Remove-PSSession $session }
}
Note ("끝 {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
# 칸 수까지 본다 — 경우를 짓다 빠지면 남은 경우가 조용히 사라지고 '실패 0' 이 남는다. rc 묶음은 판정 줄만 읽으므로 실패 칸으로 센다.
# V 15 · K 8 · F 6 · M 2 · C 4 · P 7 · N 1 · 화면 9
$expected = 52
if ($total -ne $expected) { Check '칸수' '칸 수가 다르다' $false "$total (기대 $expected)" }
Note ("판정 {0}/{1} · 실패 {2}" -f $pass, $total, $fail)
if ($fail -eq 0) { exit 0 } else { exit 1 }
