<#
.SYNOPSIS
    룰 규모 시험대(Windows) — 합성 룰 N 개 꾸러미로 메뉴 첫 화면 · 찾기 · 빠른/정밀 검사 · 요약 · 결과 파일 · 꾸러미 크기 ·
    서명 확인 시간을 한 번에 잰다(목표 remedy_룰규모_장기운영 기준 S1 · 처음은 remedy_전체검사_운영기반 기준 6 의 '모두
    검사만' 벤치였다). 리눅스 짝은 `linux\bench-scan-all.sh`, 러너에서는 `.github\workflows\scale.yml` 이 부른다.

.DESCRIPTION
    꾸러미 — 크기마다 하나 · 같은 일회용 키 · 같은 빌드:
      current  이 트리의 Windows 룰 그대로(`xtask threats --dirs windows`).
      수 N     룰 N 개(데이터 룰은 세지 않는다). 디스크 전체를 걷는 룰(`%FIXED_DISKS%`)과 데이터 룰은 지금 수 그대로 한
               번씩 넣고(2026-12-12 결정 — 새로 느는 룰은 대부분 제품 설치 자리를 보는 점검 룰이다), 나머지 N − (디스크 룰
               수) 개는 그 밖의 룰(점검 · 탐지 전용 · 치료 · 원격)을 차례로 복제해 채운다 — 구성 비율이 지금과 같고 한 룰의
               비용(검사 범위 · 술어 · YARA)은 실제 룰의 것이다. 복제본은 id 앞에 `bNNNN-`, 이름 끝에 ` #N` 을 달고, 더한
               날(`added`)을 하루 한 건 꼴로 편다(새로 추가된 항목이 지금처럼 몇 개만 선다).
    원격 점검 룰이 들므로 동반 프로그램 `remedy-net.exe` 도 같은 키로 서명해 넣는다. **측정용 룰이다** — `plugins\` ·
    릴리스에 넣지 않는다. 그 키는 이 개발 빌드 밖에서 아무것도 증명하지 않고, 개인키는 짓고 나서 지운다.

    조립은 메뉴 하네스와 같다 — 일회용 키쌍 → 앵커 박은 release 빌드(공유 산출물은 곧바로 되돌린다 · `Restore-SharedBin`)
    → 서명(`sign plugin` 에 `--dir` 을 여러 번 — 키를 한 번만 푼다) → `xtask package`. 꾸러미는 압축 하나로 옮긴다.

    잰다 — 꾸러미마다(metrics.txt 의 `<크기>_<칸>` · 회차는 `<크기>-<검사>-<회>_<칸>` · 칸의 뜻은 리눅스 짝과 같다):
      게스트(`guest\Verify-Menu.ps1 -Bench`) — 첫 화면까지(서명 확인 N 개 · 화면 그리기) · 빠른 검사 · 정밀 검사(검사 줄이
      둘일 때)를 각각 -Runs 번 차례로(첫 빠른 검사가 그 기계의 첫 회차다) · 요약 줄 · 요약 + 다음 할 일 줄 · 덮는 항목 수 ·
      그 회차의 결과 파일 · 찾기 키 수(묶음 · 찾기 화면이면 `php` 결과의 마지막 항목) · 엔진 CPU 초 · 룰마다 검사 시간
      내역(회차 로그의 걷기 · 읽기 · 해시 · 서명 · 그 밖을 앞 룰과의 차로 — 회차 합 · 가장 느린 룰 · 룰 종류마다의 합은
      metrics.txt 에, 룰마다의 줄은 `<크기>-timing.txt` 에 회차마다 앞의 40개).
      -Diag 면(목표 remedy_룰규모_장기운영 차례 2) 기계의 처음 상태(가동 시간 · 디스크 · Defender) · 회차마다 기계 전체의
      물리 디스크 읽기 · MsMpEng CPU 의 차 · 끝에 꾸러미 룰의 루트를 다른 프로세스로 데운 채 걷기를 더하고 timing 은 모든
      룰을 싣는다. -Prewalk 면 첫 회차 전에 그 루트를 다른 프로세스로 먼저 걷는다 — 첫 회차의 걷기가 엔진 탓인지 OS ·
      디스크가 차가운 탓인지 가른다. 둘 중 하나라도 주면 회차마다 한 줄인 `<크기>-diag.txt` 를 남긴다(디스크 읽기 ·
      MsMpEng 칸은 -Diag 일 때만 찬다).
      호스트(`host\Invoke-MenuKeysVerify.ps1` — 가상 콘솔 80x24) — 첫 화면 방향키 · 배너 첫 줄 칸. 이 스크립트를 부른 셸이
      관리자가 아니면 첫 화면이 권한 묻기라 배너 칸이 그 화면을 잰다 — `<크기>_menu_keys_admin` 에 남기고 표에 적는다
      (러너는 관리자다).

    판정은 **'끝까지 돌았는가'** 다 — 게스트가 0 으로 끝나고, 검사가 모두 시한 안에 0 · 2 · 6 으로 끝나며, 요약 머리줄의
    항목 수가 고르는 화면의 그 검사 줄 수와 같고, 요약이 그 항목 전부를 덮는다. 시간 · 줄 수의 한도는 잰 값을 보고 목표
    파일이 정한다.

    갈래 셋:
      (인자 없이)          짓고 랩 VM 에서 잰다 — 빌드는 VM 을 켜기 전에 한다(둘을 겹치면 커밋 여유가 모자란다). 꾸러미마다
                           스냅숏으로 되돌린다 — 그래야 꾸러미마다 첫 빠른 검사가 그 기계의 첫 회차다(-NoRevert 면 첫
                           꾸러미만 · `<크기>_first_on_machine`).
      -BuildOnly -Out      꾸러미만 짓는다 → <Out>\pkgs\<크기>.zip (러너의 짓는 잡).
      -Packages -Runner    지은 압축으로 재기만 — 이 러너가 랩이다(`Initialize-RunnerLab.ps1` 뒤 · 되돌리지 않는다). 짓는
                           잡을 따로 두는 까닭: 같은 러너에서 지으면 MSVC 링커 · Visual Studio 폴더를 먼저 읽어 첫 회차가 데워진다.

.EXAMPLE
    .\Invoke-ScanAllBench.ps1 -Sizes "current 50" -Runs 1
    .\Invoke-ScanAllBench.ps1 -BuildOnly -Out D:\dl\scale
    .\Invoke-ScanAllBench.ps1 -Packages D:\dl\scale\pkgs -Sizes 200 -Runner -Out D:\dl\scale\m200
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    # 잴 꾸러미 — current 와 수. 빈칸이나 쉼표로 가른다(-File 로 부를 때 배열이 한 덩어리로 오므로 글 하나로 받는다).
    [string] $Sizes = "current 50 200 500 1000",
    [int] $Runs = 3,
    # 결과 폴더(없으면 testbed\harness\results\bench-<시각>).
    [string] $Out,
    [switch] $BuildOnly,
    # -BuildOnly 가 지은 압축의 폴더(<크기>.zip).
    [string] $Packages,
    # 이 기계(GitHub 호스팅 러너)가 랩이다 — 되돌리지 않는다.
    [switch] $Runner,
    [string] $VmAddress,
    [pscredential] $Credential,
    [string] $LabRoot = "C:\remedy-lab",
    [string] $Snapshot,
    [string] $Vmx,
    # 되돌리지 않고 지금 켜진 VM 에서 잰다.
    [switch] $NoRevert,
    # 진단 칸을 더한다(위 설명 · 게스트의 -BenchDiag).
    [switch] $Diag,
    # 첫 회차 전에 꾸러미 룰의 루트를 다른 프로세스로 먼저 걷는다(게스트의 -BenchPrewalk).
    [switch] $Prewalk
)

$ErrorActionPreference = "Stop"
# Copy-Item -ToSession 의 진행 막대가 한국어 콘솔에서 예외를 낸다(2026-12-09).
$ProgressPreference = "SilentlyContinue"
$repoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
. (Join-Path $PSScriptRoot "VmSession.ps1")

$sizeList = @($Sizes -split '[\s,]+' | Where-Object { $_ })
foreach ($s in $sizeList) {
    if ($s -ne "current" -and $s -notmatch '^\d+$') { throw "크기는 current 나 수다: $s" }
}
if ($Runs -lt 1) { throw "-Runs 는 1 이상이다: $Runs" }
if ($BuildOnly -and $Packages) { throw "-BuildOnly 와 -Packages 는 함께 주지 않는다" }

$triple    = "x86_64-pc-windows-msvc"
$binPath   = Join-Path $repoRoot "target\$triple\release\remedy.exe"
$netPath   = Join-Path $repoRoot "target\$triple\release\remedy-net.exe"
$xtaskExe  = Join-Path $repoRoot "target\debug\xtask.exe"
if (-not $Out) { $Out = Join-Path $repoRoot ("testbed\harness\results\bench-" + (Get-Date -Format "yyyyMMdd-HHmmss")) }
New-Item -ItemType Directory -Force $Out | Out-Null
$hostOut   = (Resolve-Path -LiteralPath $Out).ProviderPath
$benchStage = Join-Path $env:TEMP ("remedy-bench-" + (Get-Date -Format "yyyyMMddHHmmss"))
$savedPw   = $env:REMEDY_SIGN_PASSWORD
$session   = $null
$query     = "php"
New-Item -ItemType Directory -Force $benchStage | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem

# `xtask` 를 부르고 표준 출력 줄만 돌려준다. stderr 는 PowerShell 5.1 이 ErrorRecord 로 감싸 `Stop` 아래에서
# 스크립트를 죽이므로(`Invoke-CargoBuild` 의 주석과 같은 까닭) 잠깐 `Continue` 로 받고, 실패했을 때만 찍는다.
function Invoke-Xtask {
    param([Parameter(Mandatory = $true)][string] $What, [Parameter(Mandatory = $true)][string[]] $Argv)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $lines = & $xtaskExe @Argv 2>&1
    $rc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($rc -ne 0) {
        $lines | ForEach-Object { Write-Host "    $_" }
        throw "$What 실패 (exit $rc)"
    }
    @($lines | Where-Object { $_ -is [string] })
}

# 앵커 박은 release 빌드 하나 — 지은 파일을 무대로 베끼고 공유 산출물은 **곧바로 되돌린다(실패해도)**. 다른 하네스가 이
# 자리의 앵커 없는 바이너리를 배포한다. 앞에 파일이 없었으면 앵커 판을 지운다(`VmSession.ps1` 의 `Restore-SharedBin`).
function New-AnchoredBin {
    param([string] $Package, [string] $Built, [string] $Anchor, [string] $Dest)
    $had = Test-Path -LiteralPath $Built
    $bak = Join-Path $benchStage ((Split-Path -Leaf $Built) + ".shared-bak")
    if ($had) { Copy-Item -LiteralPath $Built -Destination $bak -Force }
    $env:REMEDY_TRUST_ANCHOR = $Anchor
    try {
        Invoke-CargoBuild "앵커 박은 $Package" @("build", "-q", "--release", "--target", $triple, "-p", $Package)
        Copy-Item -LiteralPath $Built -Destination $Dest -Force
    } finally {
        $env:REMEDY_TRUST_ANCHOR = $null
        $back = Restore-SharedBin -Bin $Built -Backup $bak -HadBin $had -RepoRoot $repoRoot
    }
    if (-not $back) { throw "공유 release 실행 파일을 되돌리지 못했다 — 앵커 박은 판이 남았을 수 있다(백업 $bak): $Built" }
    Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue
}

# plugin.yaml 의 `added:` 날짜(없으면 $null).
function Get-AddedDay {
    param([string] $Dir)
    $y = [System.IO.File]::ReadAllText((Join-Path $Dir "plugin.yaml"))
    $m = [regex]::Match($y, '(?m)^added: *"?(\d{4}-\d{2}-\d{2})')
    if ($m.Success) { [datetime]::ParseExact($m.Groups[1].Value, "yyyy-MM-dd", $null) } else { $null }
}

# 복제본 하나 — id 앞에 bNNNN- · 이름 블록(`name:` 아래 ko · en)의 값 끝에 ` #N` · 더한 날. 나머지 줄은 그대로다. 더한
# 날은 이미 적힌 룰만 바꾼다 — 새로 적으면 min_core 가 1.25.0 아래인 룰이 린트 오류로 '입력 오류' 가 된다(2026-12-12
# 리눅스 첫 회차). 날짜가 하루 한 건 꼴이라 새로 추가된 항목은 그래도 넷 이하다.
function Set-CloneYaml {
    param([string] $Path, [string] $Id, [int] $Index, [string] $Day)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $inName = $false
    $yamlLines = New-Object System.Collections.Generic.List[string]
    foreach ($line in ([System.IO.File]::ReadAllText($Path) -split "`n")) {
        if ($line -match '^id: (.+)$') { $yamlLines.Add("id: $Id-$($Matches[1])"); continue }
        if ($line -match '^added:.*?(\r?)$') { $yamlLines.Add("added: `"$Day`"$($Matches[1])"); continue }
        if ($line -match '^name:') { $inName = $true; $yamlLines.Add($line); continue }
        if ($inName -and $line -match '^  (ko|en): "(.*)"(\r?)$') {
            $yamlLines.Add("  $($Matches[1]): `"$($Matches[2]) #$Index`"$($Matches[3])")
            continue
        }
        if ($line -match '^\S') { $inName = $false }
        $yamlLines.Add($line)
    }
    [System.IO.File]::WriteAllText($Path, ($yamlLines -join "`n"), $utf8)
}

# 꾸러미 하나 → <$ZipDir>\<이름>.zip. 경로는 짧은 상대 경로로 넘긴다 — 룰 1,000개면 인자가 2,000개라 Windows 명령줄
# 한도(32,767 글자) 안에 두려면 짧아야 한다.
function New-BenchPackage {
    param([string] $Name, [string[]] $Pool, [string[]] $Disk, [string[]] $Data, [datetime] $Base, [string] $ZipDir)
    $pkgRoot = Join-Path $benchStage $Name
    New-Item -ItemType Directory -Force (Join-Path $pkgRoot "r") | Out-Null
    $rel = New-Object System.Collections.Generic.List[string]
    $asIs = @($Disk) + @($Data)
    if ($Name -eq "current") { $asIs = @($Pool) + $asIs }
    foreach ($src in @($asIs | Where-Object { $_ })) {
        $leaf = Split-Path -Leaf $src
        $dst = Join-Path $pkgRoot "r\$leaf"
        Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
        foreach ($m in @("MANIFEST", "MANIFEST.minisig")) {
            Remove-Item -LiteralPath (Join-Path $dst $m) -Force -ErrorAction SilentlyContinue
        }
        $rel.Add("r\$leaf")
    }
    if ($Name -ne "current") {
        $fill = [int]$Name - @($Disk).Count
        if ($fill -lt 1) { throw "크기 $Name 이 디스크 전체 룰 수($(@($Disk).Count))보다 크지 않다" }
        for ($i = 1; $i -le $fill; $i++) {
            $id = 'b{0:D4}' -f $i
            $dst = Join-Path $pkgRoot "r\$id"
            Copy-Item -LiteralPath $Pool[($i - 1) % $Pool.Count] -Destination $dst -Recurse -Force
            foreach ($m in @("MANIFEST", "MANIFEST.minisig")) {
                Remove-Item -LiteralPath (Join-Path $dst $m) -Force -ErrorAction SilentlyContinue
            }
            $day = $Base.AddDays(-($fill - $i)).ToString("yyyy-MM-dd")
            Set-CloneYaml -Path (Join-Path $dst "plugin.yaml") -Id $id -Index $i -Day $day
            $rel.Add("r\$id")
        }
    }
    Push-Location $pkgRoot
    try {
        $signArgs = @("sign", "plugin") + @($rel | ForEach-Object { "--dir"; $_ }) +
                    @("--secret-key", (Join-Path $benchStage "sec.key"), "--signed-at", "2026-12-12T00:00:00Z")
        $null = Invoke-Xtask "$Name 서명" $signArgs
        $pkgArgs = @("package") + @($rel | ForEach-Object { "--plugin"; $_ }) +
                   @("--bin", (Join-Path $benchStage "remedy.exe"), "--companion", (Join-Path $benchStage "companion\remedy-net"),
                     "--out", "pkg", "--public-key", (Join-Path $benchStage "pub.key"))
        $null = Invoke-Xtask "$Name 꾸러미" $pkgArgs
    } finally { Pop-Location }
    $zip = Join-Path $ZipDir "$Name.zip"
    Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    [System.IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $pkgRoot "pkg"), $zip)
    Remove-Item -LiteralPath $pkgRoot -Recurse -Force
    $zip
}

# 짓기 — 일회용 키 · 앵커 박은 remedy.exe · remedy-net.exe · 동반 서명 · 크기마다 꾸러미. 압축 경로들을 돌려준다.
function New-BenchPackageSet {
    param([string] $ZipDir)
    Write-Step "일회용 키 · 앵커 박은 빌드"
    $env:REMEDY_SIGN_PASSWORD = "bench-scan-all-ephemeral"
    Push-Location $repoRoot
    try {
        Invoke-CargoBuild "xtask" @("build", "-q", "-p", "xtask")
        $null = Invoke-Xtask "키 생성" @("sign", "keygen", "--public-key", (Join-Path $benchStage "pub.key"),
                                         "--secret-key", (Join-Path $benchStage "sec.key"))
        $anchor = (Get-Content (Join-Path $benchStage "pub.key"))[1].Trim()
        New-AnchoredBin -Package "remedy-cli" -Built $binPath -Anchor $anchor -Dest (Join-Path $benchStage "remedy.exe")
        $companion = Join-Path $benchStage "companion\remedy-net"
        New-Item -ItemType Directory -Force $companion | Out-Null
        New-AnchoredBin -Package "remedy-net" -Built $netPath -Anchor $anchor -Dest (Join-Path $companion "remedy-net.exe")
        $null = Invoke-Xtask "동반 프로그램 서명" @("sign", "companion", "--dir", $companion, "--secret-key",
                                               (Join-Path $benchStage "sec.key"), "--signed-at", "2026-12-12T00:00:00Z")
        Write-Ok "앵커 박은 remedy.exe · remedy-net.exe (공유 산출물은 되돌렸다)"
        $listed = Invoke-Xtask "룰 목록" @("threats", "--dirs", "windows")
    } finally { Pop-Location }

    # 룰 셋 갈래 — 데이터 · 디스크 전체(지금 수 그대로) · 그 밖(복제해 채운다). 주석 줄의 표지는 세지 않는다.
    $pool = @(); $disk = @(); $data = @()
    foreach ($t in @($listed | Where-Object { $_ } | ForEach-Object { Join-Path $repoRoot $_ })) {
        $y = [System.IO.File]::ReadAllText((Join-Path $t "plugin.yaml"))
        $code = ($y -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        if ($y -match '(?m)^kind: data') { $data += $t }
        elseif ($code -match '(?i)%FIXED_DISKS%') { $disk += $t }
        else { $pool += $t }
    }
    if ($pool.Count -eq 0) { throw "복제할 룰이 없다 — xtask threats --dirs windows 를 볼 것" }
    $days = @(@($pool) + @($disk) | ForEach-Object { Get-AddedDay $_ } | Where-Object { $_ } | Sort-Object)
    $base = $(if ($days.Count) { $days[-1] } else { [datetime]"2026-12-01" })
    Write-Ok ("복제할 룰 {0}개 · 디스크 전체 {1}개 · 데이터 {2}개 · 더한 날 바탕 {3:yyyy-MM-dd}" -f $pool.Count, $disk.Count,
              $data.Count, $base)
    $zips = [ordered]@{}
    foreach ($s in $sizeList) {
        Write-Step "꾸러미 $s"
        $zips[$s] = New-BenchPackage -Name $s -Pool $pool -Disk $disk -Data $data -Base $base -ZipDir $ZipDir
        Write-Ok ("{0} · 압축 {1:N1} MB" -f $zips[$s], ((Get-Item -LiteralPath $zips[$s]).Length / 1MB))
    }
    # 개인키는 짓고 나서 지운다 — 꾸러미에 들지 않는다.
    Remove-Item -LiteralPath (Join-Path $benchStage "sec.key") -Force -ErrorAction SilentlyContinue
    $zips
}

# 꾸러미 하나를 잰다 — 게스트 벤치 · 호스트 메뉴 키. 지표를 $metrics 에 더하고 끝까지 돌았는지를 돌려준다.
function Measure-BenchPackage {
    param([string] $Name, [string] $Zip)
    Write-Step "꾸러미 $Name — 게스트 벤치(회수 $Runs)"
    # 꾸러미 자체 — 호스트에 풀어 센다(짓지 않고 받은 압축도 같은 자리에서).
    $hostPkg = Join-Path $benchStage "pkg-$Name"
    Remove-Item -LiteralPath $hostPkg -Recurse -Force -ErrorAction SilentlyContinue
    [System.IO.Compression.ZipFile]::ExtractToDirectory($Zip, $hostPkg)
    $files = @(Get-ChildItem -LiteralPath $hostPkg -Recurse -File)
    $rules = @(Get-ChildItem -LiteralPath (Join-Path $hostPkg "plugins") -Directory | Where-Object {
        -not ([System.IO.File]::ReadAllText((Join-Path $_.FullName "plugin.yaml")) -match '(?m)^kind: data')
    }).Count
    $metrics["${Name}_rules"] = $rules
    $metrics["${Name}_pkg_files"] = $files.Count
    $metrics["${Name}_pkg_bytes"] = [long](($files | Measure-Object -Property Length -Sum).Sum)
    $metrics["${Name}_zip_bytes"] = (Get-Item -LiteralPath $Zip).Length

    # 지난 회차가 남긴 결과 파일까지 지운다 — 게스트가 실패하면 남은 파일을 이번 결과로 읽게 된다.
    Invoke-Command -Session $session -ArgumentList $LabRoot, $Name -ScriptBlock {
        param($lab, $n)
        Get-Process remedy -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch { } }
        foreach ($p in @("$lab\bench\$n", "$lab\bench\$n-result.json", "$lab\bench\$n-screens.txt")) {
            Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue
        }
        New-Item -ItemType Directory -Force "$lab\bench" | Out-Null
    }
    Copy-Item -LiteralPath $Zip -Destination "$LabRoot\bench\$Name.zip" -ToSession $session -Force
    Invoke-Command -Session $session -ArgumentList $LabRoot, $Name -ScriptBlock {
        param($lab, $n)
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory("$lab\bench\$n.zip", "$lab\bench\$n")
        Remove-Item "$lab\bench\$n.zip" -Force
    }
    $guestArgs = @(
        "-Bin", "$LabRoot\bench\$Name\remedy.exe", "-PayloadDir", "$LabRoot\bench\no-payload",
        "-OutFile", "$LabRoot\bench\$Name-result.json", "-TranscriptFile", "$LabRoot\bench\$Name-screens.txt",
        "-Bench", "-BenchRuns", "$Runs", "-BenchQuery", $query)
    if ($Diag) { $guestArgs += "-BenchDiag" }
    if ($Prewalk) { $guestArgs += "-BenchPrewalk" }
    $rc = Invoke-GuestScript -Session $session -Root $LabRoot -ScriptName "Verify-Menu.ps1" -Arguments $guestArgs -PassThruExitCode
    # 벤치 갈래의 게스트는 결과를 다 쓴 뒤에만 0 으로 끝난다 — 0 이 아니면 그 꾸러미는 실패다.
    if ($rc -ne 0) { Write-Bad "게스트 스크립트 종료 $rc" }
    foreach ($f in @("$Name-result.json", "$Name-screens.txt")) {
        Copy-Item "$LabRoot\bench\$f" -Destination (Join-Path $hostOut $f) -FromSession $session -Force
    }
    $b = (Get-Content (Join-Path $hostOut "$Name-result.json") -Raw -Encoding UTF8 | ConvertFrom-Json).bench
    foreach ($k in @("scan_lines", "menu_rows", "expect_quick", "expect_full")) { $metrics["${Name}_$k"] = $b.$k }
    $r = 0
    foreach ($one in @($b.start)) { $r++; $metrics["$Name-start-${r}_secs"] = $one.secs }
    foreach ($kind in @("quick", "full")) {
        $r = 0
        foreach ($one in @($b.$kind | Where-Object { $_ })) {
            $r++
            foreach ($k in @("secs", "exit", "timed_out", "peak_ws_kib", "lines", "items", "covered", "listed",
                             "summary_lines", "after_lines", "out_bytes", "out_files", "cpu_s",
                             "t_rules", "t_total", "t_walk", "t_read", "t_mb", "t_hash", "t_sign", "t_other", "t_top", "t_slow",
                             "disk_read_mb", "disk_reads", "mp_cpu_s")) {
                if ($null -ne $one.$k) { $metrics["$Name-$kind-${r}_$k"] = $one.$k }
            }
        }
    }
    foreach ($k in @("screen", "keys", "ok", "matches", "pages")) { $metrics["${Name}_find_$k"] = $b.find.$k }
    [System.IO.File]::WriteAllText((Join-Path $hostOut "$Name-timing.txt"), ((@($b.timing) -join "`n") + "`n"),
                                   (New-Object System.Text.UTF8Encoding($false)))
    # 진단 — 기계의 처음 상태 · 미리 걷기 · 데운 걷기를 칸으로 옮기고, 회차마다 한 줄인 표를 따로 남긴다.
    if ($Diag -or $Prewalk) {
        foreach ($part in @("machine", "prewalk", "postwalk")) {
            if ($null -eq $b.$part) { continue }
            foreach ($prop in $b.$part.PSObject.Properties) { $metrics["${Name}_${part}_$($prop.Name)"] = $prop.Value }
        }
        $metrics["${Name}_walk_roots"] = $b.walk_roots
        $diagLines = New-Object System.Collections.Generic.List[string]
        $diagLines.Add("$Name — 기계: " + (@($b.machine.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" }) -join " · "))
        $diagLines.Add("$Name — 걷는 루트 $(@($b.walk_roots -split ';' | Where-Object { $_ }).Count)개: $($b.walk_roots)")
        foreach ($part in @("prewalk", "postwalk")) {
            if ($null -eq $b.$part) { continue }
            $diagLines.Add("$Name — $(if ($part -eq 'prewalk') { '미리 걷기(다른 프로세스 · 첫 회차 전)' } else { '데운 걷기(다른 프로세스 · 끝)' }): " +
                           (@($b.$part.PSObject.Properties | ForEach-Object { "$($_.Name) $($_.Value)" }) -join " · "))
        }
        $diagLines.Add("회차 | 벽 s | CPU s | 디스크 읽기 MB | MsMpEng CPU s | 룰 | 걷기 s | 읽기 s | 읽은 MB | 서명 s | 그 밖 s | 가장 느린 룰 | 큰 종류")
        foreach ($kind in @("quick", "full")) {
            $r = 0
            foreach ($one in @($b.$kind | Where-Object { $_ })) {
                $r++
                $diagLines.Add(("{0}-{1} | {2} | {3} | {4} | {5} | {6} | {7} | {8} | {9} | {10} | {11} | {12} | {13}" -f $kind, $r,
                    $one.secs, $one.cpu_s, $one.disk_read_mb, $one.mp_cpu_s, $one.t_rules, $one.t_walk, $one.t_read, $one.t_mb,
                    $one.t_sign, $one.t_other, $one.t_slow, $one.t_top))
            }
        }
        [System.IO.File]::WriteAllText((Join-Path $hostOut "$Name-diag.txt"), (($diagLines -join "`n") + "`n"),
                                       (New-Object System.Text.UTF8Encoding($false)))
    }

    # 첫 화면 꼴 — 메뉴 키 하네스를 그대로 부르고 첫 화면의 두 칸만 옮긴다(묶음 · 찾기 화면에서는 그 하네스의 `3` 이 찾기
    # 줄로 들어가 뒤 칸의 뜻이 달라진다). 이 기계의 셸이 관리자가 아니면 첫 화면은 권한 묻기다.
    Write-Step "꾸러미 $Name — 첫 화면 꼴(가상 콘솔 80x24)"
    $mk = Join-Path $hostOut "menu-keys-$Name"
    # 관리자가 아니면 첫 화면은 권한 묻기라 배너 칸이 그 화면을 잰다 — 어느 쪽이었는지 남긴다(러너 · 랩은 관리자다).
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    $metrics["${Name}_menu_keys_admin"] = $(if ($elevated) { 1 } else { 0 })
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "Invoke-MenuKeysVerify.ps1") `
        -Package $hostPkg -Out $mk *> (Join-Path $hostOut "menu-keys-$Name.txt")
    $ErrorActionPreference = $prev
    $tsv = @(Get-Content -LiteralPath (Join-Path $mk "checks.tsv") -Encoding UTF8 -ErrorAction SilentlyContinue)
    foreach ($pair in @(@("first_arrow", "룰 고르기(첫 화면)"), @("banner_top", "배너 첫 줄이 보인다(첫 화면)"))) {
        $row = @($tsv | Where-Object { ($_ -split "`t")[0] -eq $pair[1] })
        $metrics["${Name}_$($pair[0])"] = $(if ($row.Count) { ($row[0] -split "`t")[1] } else { "" })
    }
    Remove-Item -LiteralPath $hostPkg -Recurse -Force -ErrorAction SilentlyContinue

    $done = ($rc -eq 0) -and [bool]((Get-Content (Join-Path $hostOut "$Name-result.json") -Raw -Encoding UTF8 | ConvertFrom-Json).verdict)
    $line = "{0}: 첫 화면 {1}초 · 빠른 1회 {2}초 · 정밀 1회 {3}초 · 요약 {4}줄 · 찾기 키 {5}" -f $Name,
            $metrics["$Name-start-1_secs"], $metrics["$Name-quick-1_secs"], $metrics["$Name-full-1_secs"],
            $metrics["$Name-quick-1_summary_lines"], $metrics["${Name}_find_keys"]
    if ($done) { Write-Ok $line } else { Write-Bad $line }
    $done
}

$metrics = [ordered]@{ sizes = ($sizeList -join " "); runs = $Runs }
# 러너 이미지의 판(GitHub 호스팅 러너가 주는 환경 변수) — 진단의 기계 칸과 함께 읽는다.
if ($env:ImageVersion) { $metrics.image = "$env:ImageOS $env:ImageVersion" }
$ok = $true
try {
    # ── 1. 꾸러미 — 지은 압축을 받거나, VM 을 켜기 전에 짓는다 ─────────────
    $zips = [ordered]@{}
    if ($Packages) {
        foreach ($s in $sizeList) {
            $z = Join-Path $Packages "$s.zip"
            if (-not (Test-Path -LiteralPath $z)) { throw "꾸러미 압축이 없다: $z" }
            $zips[$s] = (Resolve-Path -LiteralPath $z).ProviderPath
        }
    } else {
        $zipDir = $(if ($BuildOnly) { Join-Path $hostOut "pkgs" } else { $benchStage })
        New-Item -ItemType Directory -Force $zipDir | Out-Null
        $zips = New-BenchPackageSet -ZipDir $zipDir
        if ($BuildOnly) { Write-Ok "꾸러미만 지었다 → $zipDir" }
    }

    if (-not $BuildOnly) {
        # ── 2 · 3. 랩에서 잰다 — 러너 자신(되돌리지 않는다)이거나, 꾸러미마다 깨끗한 스냅숏으로 되돌린 랩 VM ──
        # 꾸러미마다 되돌려야 그 꾸러미의 첫 빠른 검사가 그 기계의 첫 회차다(러너는 꾸러미마다 새 러너다 · Reset-Vm 약 78초).
        $VmAddress = Resolve-LabValue $VmAddress 'windows_lab' 'windows_lab.network.ip' 'VmAddress'
        $revert = (-not $Runner) -and (-not $NoRevert)
        if ($revert) {
            $Vmx      = Resolve-LabValue $Vmx 'windows_lab' 'windows_lab.identity.vmx' 'Vmx'
            $Snapshot = Resolve-LabValue $Snapshot 'windows_lab' 'windows_lab.snapshots.current' 'Snapshot'
        }
        foreach ($s in $sizeList) {
            if ($revert -or -not $session) {
                if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue; $session = $null }
                if ($revert) { & (Join-Path $PSScriptRoot "Reset-Vm.ps1") -Vmx $Vmx -Snapshot $Snapshot -VmAddress $VmAddress }
                $session = Connect-LabVm -VmAddress $VmAddress -Credential $Credential
                Copy-GuestFile -Session $session -Source (Join-Path (Split-Path -Parent $PSScriptRoot) "guest\Verify-Menu.ps1") `
                               -Destination "$LabRoot\scripts\Verify-Menu.ps1"
            }
            $metrics["${s}_first_on_machine"] = $(if ($revert -or $s -eq $sizeList[0]) { 1 } else { 0 })
            if (-not (Measure-BenchPackage -Name $s -Zip $zips[$s])) { $ok = $false }
        }
    }
} catch {
    $ok = $false
    Write-Bad $_.Exception.Message
} finally {
    if ($session) {
        try {
            Invoke-Command -Session $session -ArgumentList $LabRoot -ScriptBlock {
                param($lab)
                Get-Process remedy -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch { } }
                Remove-Item "$lab\bench" -Recurse -Force -ErrorAction SilentlyContinue
            }
        } catch { Write-Warn "랩의 벤치 폴더를 치우지 못했다: $($_.Exception.Message)" }
        Remove-PSSession $session -ErrorAction SilentlyContinue
    }
    $env:REMEDY_SIGN_PASSWORD = $savedPw
    # 지우는 자리는 이 스크립트가 지은 임시 폴더뿐이다 — 뿌리를 확인한 뒤에만 지운다. 공유 산출물을 되돌리지 못했으면
    # New-AnchoredBin 이 백업을 이 폴더에 두고 멈췄다 — 그때는 비밀키만 지우고 남긴다.
    $leftBak = @(Get-ChildItem -LiteralPath $benchStage -Filter *.shared-bak -ErrorAction SilentlyContinue)
    Remove-Item -LiteralPath (Join-Path $benchStage "sec.key") -Force -ErrorAction SilentlyContinue
    if ($leftBak.Count -gt 0) {
        $ok = $false
        Write-Bad "공유 release 실행 파일의 백업을 남긴다 — 그 자리에 되돌린다: $benchStage"
    } elseif ($benchStage -like (Join-Path $env:TEMP "remedy-bench-*")) {
        Remove-Item -LiteralPath $benchStage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($BuildOnly) { if ($ok) { exit 0 } else { exit 1 } }

$metricsText = ($metrics.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "`n"
[System.IO.File]::WriteAllText((Join-Path $hostOut "metrics.txt"), $metricsText + "`n",
                               (New-Object System.Text.UTF8Encoding($false)))
# N 마다 한 줄 — 리눅스 짝의 table.txt 와 같은 칸.
function Get-Median {
    param([object[]] $Values)
    $v = @($Values | Where-Object { $null -ne $_ -and "$_" -ne "" } | ForEach-Object { [double]$_ } | Sort-Object)
    if ($v.Count -eq 0) { return "-" }
    $v[[int][math]::Floor(($v.Count - 1) / 2)]
}
$table = New-Object System.Collections.Generic.List[string]
$table.Add("크기 | 룰 | 꾸러미 MB | 첫 화면 s | 빠른 1회 s | 빠른 2회~ s | 정밀 1회 s | 정밀 2회~ s | 요약 줄 | 요약+다음 줄 | 찾기 키 | 방향키 · 배너")
foreach ($s in $sizeList) {
    $starts = @(1..$Runs | ForEach-Object { $metrics["$s-start-${_}_secs"] })
    $warmQ = @(2..([math]::Max(2, $Runs)) | Where-Object { $_ -le $Runs } | ForEach-Object { $metrics["$s-quick-${_}_secs"] })
    $warmF = @(2..([math]::Max(2, $Runs)) | Where-Object { $_ -le $Runs } | ForEach-Object { $metrics["$s-full-${_}_secs"] })
    $table.Add(("{0} | {1} | {2:N1} | {3} | {4} | {5} | {6} | {7} | {8} | {9} | {10} | {11} · {12}" -f $s,
        $metrics["${s}_rules"], ([double]$metrics["${s}_pkg_bytes"] / 1MB), (Get-Median $starts),
        $metrics["$s-quick-1_secs"], (Get-Median $warmQ), $metrics["$s-full-1_secs"], (Get-Median $warmF),
        $metrics["$s-quick-1_summary_lines"], $metrics["$s-quick-1_after_lines"], $metrics["${s}_find_keys"],
        $metrics["${s}_first_arrow"], ("$($metrics["${s}_banner_top"])" +
            $(if ("$($metrics["${s}_menu_keys_admin"])" -eq "0") { "(관리자 아님)" } else { "" }))))
}
[System.IO.File]::WriteAllText((Join-Path $hostOut "table.txt"), (($table -join "`n") + "`n"),
                               (New-Object System.Text.UTF8Encoding($false)))
Write-Host ""
$table | ForEach-Object { Write-Host $_ }
Write-Host "결과: $hostOut"
if ($ok) { exit 0 } else { exit 1 }
