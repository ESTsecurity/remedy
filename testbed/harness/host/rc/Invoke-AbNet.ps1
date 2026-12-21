#Requires -Version 5.1
<#
.SYNOPSIS
    rc 묶음 — 동반 프로그램 remedy-net 의 A/B 를 이 기계(Windows)에서(`Invoke-RcBundle.ps1` 이 부른다).

.DESCRIPTION
    지난 공개본(A)과 이번 판(B)을 나란히:
      url       - 루프백 모의 서버(`testbed/harness/linux/rc/net-mock.py` · python)가 헤더 판 넷을 알린다
      image     - 저장한 이미지 tar(리눅스 `rc/save-images.sh` 가 만든다)
      container - Docker Desktop 에 띄운, 런타임이 계속 도는 컨테이너 둘(여기서 띄우고 끝에 지운다)
    경우마다 종료 코드와 화면 · 결과 JSON(진행 줄을 빼고 버전 · 시각 · 회차 · 경로를 가린 뒤)이 같아야 한다. image · container 는
    제품마다(`--runtime php` · `node`) 견준다 — 1.18.0 의 기본(all)은 Apache 도 본다(Apache 는 `Invoke-NetApache.ps1`).
    url 은 PHP 만 견준다 — 1.19.0 의 url 기본(all)은 Apache 도 보고, 그 앞의 판은 url 에 `--runtime` 이 없다(PHP 만 본다).
    그래서 `url --help` 가 `--runtime` 을 아는 판에만 `--runtime php` 를 준다.
    이용 조건(화면의 덩이와 결과의 `terms_version`)은 판정이 아니라서 가린다 — 1.18.0 에 Apache 를 더해 문구가 바뀌었다.
    summary.txt: 경우마다 `이름 A=코드 B=코드 screen-diff=… json-diff=… same|DIFFERENT`, 끝 줄 `same N - different M`.

.EXAMPLE
    .\testbed\harness\host\rc\Invoke-AbNet.ps1 -PackageA <A 폴더> -PackageB <B 폴더> -ImagesDir <이미지 tar 폴더> -OutDir <폴더>
#>
param(
    [Parameter(Mandatory = $true)][string] $PackageA,
    [Parameter(Mandatory = $true)][string] $PackageB,
    [Parameter(Mandatory = $true)][string] $ImagesDir,
    [Parameter(Mandatory = $true)][string] $OutDir
)
$ErrorActionPreference = 'Continue'
$mockPy = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'linux\rc\net-mock.py'
if (-not (Test-Path -LiteralPath $mockPy)) { throw "net-mock.py 가 없다: $mockPy" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$summary = Join-Path $OutDir 'summary.txt'
Set-Content -Path $summary -Value '' -Encoding utf8
$script:same = 0
$script:diff = 0
function Note([string] $line) { $line; Add-Content -Path $summary -Value $line -Encoding utf8 }
function Mask([string] $text) {
    # 이용 조건 ~ 약관 동의: 덩이(ko)와 terms_version — 글자는 코드로 적는다(이 파일의 다른 한글 정규식과 같다)
    $terms = [string][char]0xC774 + [char]0xC6A9 + ' ' + [char]0xC870 + [char]0xAC74
    $consent = [string][char]0xC57D + [char]0xAD00 + ' ' + [char]0xB3D9 + [char]0xC758
    $t = $text -replace ('(?ms)^' + $terms + '\r?$.*?^' + $consent + ':[^\r\n]*\r?\n'), ''
    # remedy-net 의 진행 줄(crates/remedy-net/src/scan/run.rs 의 progress — '점검 중 — ' · 'checking — ')은 줄째 뺀다 — API 횟수 ·
    # 받은 양과 줄 수가 회차마다 달라지고 판정을 담지 않는다(리눅스 ab-net-mask.sh 와 같은 규칙 · 판정 줄과 요약 줄은 그대로 견준다)
    $progress = [string][char]0xC810 + [char]0xAC80 + ' ' + [char]0xC911
    $t = $t -replace ('(?m)^(' + $progress + '|checking) ' + [char]0x2014 + ' [^\r\n]*(\r?\n|\z)'), ''
    $t = $t -replace '"terms_version": *"[^"]*"', '"terms_version": "TV"'
    $t = $t -replace '1\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?', 'V'
    $t = $t -replace '[0-9]{8}T[0-9]{6}Z(-[0-9]+)?', 'T'
    $t = $t -replace '[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9:.]+Z?', 'T'
    $t = $t -replace 'run-[0-9]+-[0-9a-f]+-[0-9a-f]+', 'RUN'
    $t = $t -replace 'remedy-net-(url|image|container)-[^ ",\\/]*\.json', 'R.json'
    $t = $t -replace '(out-)?[a-z]+-[ab]-', 'X-'
    $t = $t -replace '"[a-z_]*(ms|seconds|elapsed)[a-z_]*": *[0-9.]+', '"D": 0'
    $t = $t -replace '"run_id": *"[^"]*"', '"run_id": "R"'
    $t = $t -replace ('[0-9]+(\.[0-9]+)? ?(ms|s|' + [char]0xCD08 + ')\b'), 'D'
    $t
}
function Json([string] $dir) {
    if (-not (Test-Path $dir)) { return '' }
    (Get-ChildItem $dir -Recurse -File -Filter '*.json' | Sort-Object FullName | ForEach-Object {
            [IO.File]::ReadAllText($_.FullName) }) -join "`n"
}
function Run([string] $pkg, [string[]] $argv, [string] $log) {
    $net = Join-Path $pkg 'remedy-net\remedy-net.exe'
    $env:REMEDY_LANG = 'ko'
    $p = Start-Process -FilePath $net -ArgumentList (($argv | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ') `
        -NoNewWindow -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    Remove-Item Env:REMEDY_LANG
    $p.ExitCode
}
function Compare-Case([string] $name, [string[]] $argvA, [string[]] $argvB, [string] $outA, [string] $outB) {
    $la = Join-Path $OutDir "$name-a.txt"
    $lb = Join-Path $OutDir "$name-b.txt"
    $ra = Run $PackageA $argvA $la
    $rb = Run $PackageB $argvB $lb
    $sa = (Mask ([IO.File]::ReadAllText($la) + [IO.File]::ReadAllText("$la.err"))) -split "`n"
    $sb = (Mask ([IO.File]::ReadAllText($lb) + [IO.File]::ReadAllText("$lb.err"))) -split "`n"
    $sd = @(Compare-Object $sa $sb -SyncWindow 0).Count
    $ja = (Mask (Json $outA)) -split ','
    $jb = (Mask (Json $outB)) -split ','
    $jd = @(Compare-Object $ja $jb -SyncWindow 0).Count
    $ok = ($ra -eq $rb) -and $sd -eq 0 -and $jd -eq 0
    if ($ok) { $script:same++ } else { $script:diff++ }
    Note ('{0,-34} A={1} B={2} screen-diff={3} json-diff={4} {5}' -f $name, $ra, $rb, $sd, $jd, $(if ($ok) { 'same' } else { 'DIFFERENT' }))
}
# 판 줄도 표준 출력을 파일로 받아 UTF-8 로 읽는다 — 파이프로 받으면 콘솔 코드 페이지로 풀려, Bash 에서 띄운 powershell.exe(949)
# 에서는 한글이 깨진 채 summary.txt 에 적혔다(2026-12-21 · 판정 무관).
function NetVersion([string] $exe) {
    $tmp = [IO.Path]::GetTempFileName()
    try {
        Start-Process -FilePath $exe -ArgumentList '--version' -NoNewWindow -Wait -RedirectStandardOutput $tmp `
            -RedirectStandardError "$tmp.err"
        [IO.File]::ReadAllLines($tmp)
    } finally {
        Remove-Item -LiteralPath $tmp, "$tmp.err" -ErrorAction SilentlyContinue
    }
}
Note ("A: " + (NetVersion (Join-Path $PackageA 'remedy-net\remedy-net.exe') | Select-Object -Last 1))
Note ("B: " + (NetVersion (Join-Path $PackageB 'remedy-net\remedy-net.exe') | Select-Object -Last 1))

# -- url --
function UrlRuntime([string] $pkg) {
    $help = (& (Join-Path $pkg 'remedy-net\remedy-net.exe') url --help 2>$null) -join "`n"
    if ($help -match '--runtime') { @('--runtime', 'php') } else { @() }
}
$rtA = @(UrlRuntime $PackageA)
$rtB = @(UrlRuntime $PackageB)
Note ('url: A ' + ($rtA -join ' ') + ' / B ' + ($rtB -join ' '))
$port = 18370
foreach ($v in '8.3.38', '8.3.2', '8.2.35-1~deb12u1', '8.2.32-1~deb12u1') {
    $port++
    # 그 포트에 리스너가 이미 있으면 멈춘다 — 앞 회차가 남긴 모의 서버가 대신 답하지 않게(2026-12-04 · 11-25 회차가 남긴
    # 서버가 9일 돌았다). 이 기계의 HTTPServer 는 주소 재사용을 켜서 둘째 서버도 같은 포트에 그냥 붙는다.
    $held = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
    if ($held.Count -gt 0) {
        $owners = ($held | ForEach-Object { $_.OwningProcess } | Sort-Object -Unique) -join ','
        Note ('url-{0} : 포트 {1} 에 리스너가 이미 있다(pid {2}) — 멈춘다' -f $v, $port, $owners)
        throw ('포트 {0} 에 리스너가 이미 있다(pid {1})' -f $port, $owners)
    }
    # 5.1 의 Start-Process 는 빈칸이 든 인자를 감싸 주지 않는다 — 경로는 따옴표로
    $mock = Start-Process -FilePath python -ArgumentList @('-I', '-X', 'utf8', ('"' + $mockPy + '"'), $port, $v) -PassThru -WindowStyle Hidden
    # 서버는 finally 에서 끝낸다 — 도중의 예외 · 멈춤(Ctrl+C)에도 남지 않게. 셸째 죽이면 finally 도 돌지 않는다 — 그 서버는
    # 다음 회차가 위의 리스너 확인에서 잡는다. try 안에서는 메서드 예외(파일을 못 읽는 등)가 Compare-Case 를 도중에 끊는다
    # (밖에서는 다음 줄로 갔다) — 그 경우가 요약에서 빠지지 않게 catch 가 DIFFERENT 로 적는다.
    try {
        Start-Sleep -Milliseconds 700
        $oa = Join-Path $OutDir "out-url-a-$port"
        $ob = Join-Path $OutDir "out-url-b-$port"
        $argA = @('url') + $rtA + @('--url', "http://127.0.0.1:$port/", '--consent', 'y', '--out-dir', $oa)
        $argB = @('url') + $rtB + @('--url', "http://127.0.0.1:$port/", '--consent', 'y', '--out-dir', $ob)
        Compare-Case "url-$v" $argA $argB $oa $ob
    } catch {
        $script:diff++
        Note ('{0,-34} 예외 — {1} DIFFERENT' -f "url-$v", $_.Exception.Message)
    } finally {
        if ($mock) {
            Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
            $mock.WaitForExit(5000) | Out-Null
        }
    }
}

# -- image --
foreach ($tar in Get-ChildItem $ImagesDir -Filter '*.tar' | Sort-Object Name) {
    $n = $tar.BaseName
    foreach ($r in 'php', 'node') {
        $oa = Join-Path $OutDir "out-image-a-$n-$r"
        $ob = Join-Path $OutDir "out-image-b-$n-$r"
        Compare-Case "image-$n-$r" @('image', $tar.FullName, '--runtime', $r, '--consent', 'y', '--out-dir', $oa) `
            @('image', $tar.FullName, '--runtime', $r, '--consent', 'y', '--out-dir', $ob) $oa $ob
    }
}

# -- container (Docker Desktop) --
$php = (& docker run -d php:8.3.35-cli php -r 'sleep(600);' 2>$null | Select-Object -Last 1)
$node = (& docker run -d node:22.18.0-bookworm-slim node -e 'setTimeout(function(){}, 600000)' 2>$null | Select-Object -Last 1)
foreach ($pair in @(@('php', $php), @('node', $node))) {
    $name, $id = $pair
    if (-not $id) { Note "container-$name : did not start"; $script:diff++; continue }
    foreach ($r in 'php', 'node') {
        $oa = Join-Path $OutDir "out-container-a-$name-$r"
        $ob = Join-Path $OutDir "out-container-b-$name-$r"
        Compare-Case "container-$name-$r" @('container', $id, '--runtime', $r, '--consent', 'y', '--out-dir', $oa) `
            @('container', $id, '--runtime', $r, '--consent', 'y', '--out-dir', $ob) $oa $ob
    }
}
& docker rm -f $php $node 2>$null | Out-Null
Note ("same {0} - different {1}" -f $script:same, $script:diff)
