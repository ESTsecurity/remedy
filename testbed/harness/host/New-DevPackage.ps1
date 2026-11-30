#Requires -Version 5.1
<#
.SYNOPSIS
    공개 전 Windows 하네스용 개발 꾸러미 — 일회용 키 · 그 키를 앵커로 박은 remedy.exe · 그 키로 서명한 룰 · `xtask package`.

.DESCRIPTION
    Windows 룰의 하네스(`Invoke-ApacheVerify.ps1 -Package` 등)는 꾸러미 폴더를 받는다. 배포본은 배포 키로 서명된 룰만
    받으므로 PR 전에는 이 개발 꾸러미로 잰다. 정식 파일로 다시 재는 것은 출시 전 필수 점검 ① 이다(docs/긴급-대응.md).
    차례는 `Invoke-MenuVerify.ps1 -Build` 와 같다:

      1  일회용 키쌍(`xtask sign keygen` — 암호는 환경 변수로만 준다. 없으면 TTY 를 기다리며 멈춘다)
      2  그 공개키를 앵커로 박아 `remedy-cli` 릴리스 빌드 — **공유 산출물은 곧바로 되돌린다**(빌드 바로 뒤의 `finally` —
         빌드가 실패해도 · 앞에 파일이 없었으면 앵커 판을 지운다 · `VmSession.ps1` 의 `Restore-SharedBin`). 되돌리지 못하면
         끝에 한 번 더 해 보고, 그래도 못 하면 백업(`<Out>\remedy.exe.shared-bak`)을 남기고 실패로 끝난다
      3  `-Rule` 의 룰 폴더를 베껴 그 키로 서명
      4  `xtask package` → `<Out>\pkg`(remedy.exe · README.txt · plugins\…). 비밀키는 끝에 지운다(실패해도)
      5  `-Extra` 의 폴더에서 룰 파일만(맨 위 `*.yaml` · 있으면 `rules\`) `<Out>\<폴더 이름>` 으로 베껴 같은 키로 서명한다 —
         꾸러미에는 넣지 않는다. 픽스처 같은 다른 하위 폴더는 베끼지 않아 서명 범위 밖이다. 시연 게이트의 새 위협 ·
         PHP2Shell 장 룰(`testbed\demo\newthreat` · `testbed\demo\php2shell`)을 이 꾸러미의 실행 파일로 돌 때 쓴다
         (`Invoke-DemoVerify.ps1 -DevPackage <Out>`). 서명 도구는 폴더의 신원(id · 판)을 `plugin.yaml` 에서 읽으므로,
         그 파일이 없는 폴더(PHP2Shell 룰 셋)는 이름순 첫 `*.yaml` 을 `plugin.yaml` 로 베껴 함께 서명한다 — 그 사본도
         서명 목록에 든다

    네트워크 점검 룰(`network:`)은 동반 프로그램이 함께 들어야 해서 다루지 않는다 — 그런 룰은 `Invoke-MenuVerify.ps1 -Build`
    의 차례를 쓴다. 종료 코드: 0 = 꾸러미를 지었다 · 1 = 못 지었다.

.EXAMPLE
    .\testbed\harness\host\New-DevPackage.ps1 -Rule apache-http2-check-windows -Out D:\dl\devpkg
    .\testbed\harness\host\New-DevPackage.ps1 -Rule evilai-locust -Extra testbed\demo\newthreat, testbed\demo\php2shell -Out D:\dl\demodev
#>
param(
    [Parameter(Mandatory = $true)][string[]] $Rule,
    [Parameter(Mandatory = $true)][string] $Out,
    # 꾸러미 밖에 같은 키로 서명해 둘 폴더 — 저장소 뿌리에서의 상대 경로나 절대 경로(머리말 5).
    [string[]] $Extra
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
. (Join-Path $PSScriptRoot 'VmSession.ps1')
if (Test-Path -LiteralPath $Out) { throw "이미 있다: $Out — 빈 자리를 준다" }
foreach ($r in $Rule) {
    $y = Join-Path $repo "plugins\$r\plugin.yaml"
    if (-not (Test-Path -LiteralPath $y)) { throw "룰이 없다: plugins\$r" }
    if (Select-String -LiteralPath $y -Pattern '^network:' -Quiet) {
        throw "$r 는 네트워크 점검 룰이다 — 동반 프로그램이 함께 들어야 한다(Invoke-MenuVerify.ps1 -Build 의 차례)"
    }
}
# `-Extra` 는 짓기 전에 거른다 — 받는 자리 이름(`<Out>\<폴더 이름>`)이 룰 · 꾸러미 자리와 겹치지 않아야 한다.
$extraDirs = @()
foreach ($x in @($Extra | Where-Object { $_ })) {
    $xp = if ([IO.Path]::IsPathRooted($x)) { $x } else { Join-Path $repo $x }
    if (-not (Test-Path -LiteralPath $xp -PathType Container)) { throw "폴더가 없다: $x" }
    $xp = (Resolve-Path -LiteralPath $xp).ProviderPath.TrimEnd('\')
    $xLeaf = Split-Path -Leaf $xp
    if ((@($Rule) + @('pkg') + @($extraDirs | ForEach-Object { Split-Path -Leaf $_ })) -contains $xLeaf) {
        throw "-Extra 의 폴더 이름이 룰 · 꾸러미 자리와 겹친다: $xLeaf"
    }
    if (-not (Get-ChildItem -LiteralPath $xp -Filter '*.yaml' -File)) { throw "-Extra 폴더에 *.yaml 이 없다: $x" }
    $extraDirs += $xp
}
New-Item -ItemType Directory -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path
$triple = 'x86_64-pc-windows-msvc'
$bin = Join-Path $repo "target\$triple\release\remedy.exe"
$bak = Join-Path $Out 'remedy.exe.shared-bak'
# 공유 산출물을 되돌렸는가 — 앵커 빌드를 시작할 때 거짓이 되고, 빌드를 감싼 `finally` 가 다시 정한다.
$restored = $true
Push-Location $repo
try {
    $env:REMEDY_SIGN_PASSWORD = 'dev-package-ephemeral'
    & cargo run -q -p xtask -- sign keygen --public-key "$Out\pub.key" --secret-key "$Out\sec.key" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '키 생성 실패' }
    # 앵커는 공개키 파일의 base64 줄이다. 첫 줄은 주석이다.
    $anchor = (Get-Content -LiteralPath "$Out\pub.key")[1].Trim()
    $hadBin = Test-Path -LiteralPath $bin
    if ($hadBin) { Copy-Item -LiteralPath $bin -Destination $bak -Force }
    $restored = $false
    $env:REMEDY_TRUST_ANCHOR = $anchor
    try {
        & cargo build -q --release --target $triple -p remedy-cli
        if ($LASTEXITCODE -ne 0) { throw '앵커 박은 빌드 실패' }
        Copy-Item -LiteralPath $bin -Destination "$Out\remedy.exe" -Force
    } finally {
        $env:REMEDY_TRUST_ANCHOR = $null
        # **곧바로 되돌린다 — 실패해도.** 다른 하네스 · 캡처가 집는 공유 산출물은 앵커 없는 판이어야 한다(머리말 2).
        $restored = Restore-SharedBin -Bin $bin -Backup $bak -HadBin $hadBin -RepoRoot $repo
    }
    if (-not $restored) { throw "공유 release 실행 파일을 되돌리지 못했다 — 앵커 박은 판이 남았을 수 있다: $bin" }
    $args2 = @()
    foreach ($r in $Rule) {
        Copy-Item -LiteralPath (Join-Path $repo "plugins\$r") -Destination "$Out\$r" -Recurse -Force
        & cargo run -q -p xtask -- sign plugin --dir "$Out\$r" --secret-key "$Out\sec.key" --signed-at '2026-11-14T00:00:00Z' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "$r 서명 실패" }
        $args2 += @('--plugin', "$Out\$r")
    }
    & cargo run -q -p xtask -- package @args2 --bin "$Out\remedy.exe" --out "$Out\pkg" --public-key "$Out\pub.key" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '꾸러미 만들기 실패' }
    foreach ($xp in $extraDirs) {
        $xLeaf = Split-Path -Leaf $xp
        $xDst = Join-Path $Out $xLeaf
        # 룰 파일만 베낀다(머리말 5) — 서명 도구는 폴더 아래 모든 파일을 서명 목록에 담는다.
        New-Item -ItemType Directory -Path $xDst | Out-Null
        foreach ($xYaml in Get-ChildItem -LiteralPath $xp -Filter '*.yaml' -File) {
            Copy-Item -LiteralPath $xYaml.FullName -Destination (Join-Path $xDst $xYaml.Name)
        }
        $xRules = Join-Path $xp 'rules'
        if (Test-Path -LiteralPath $xRules -PathType Container) {
            Copy-Item -LiteralPath $xRules -Destination (Join-Path $xDst 'rules') -Recurse
        }
        if (-not (Test-Path -LiteralPath (Join-Path $xDst 'plugin.yaml'))) {
            $idYaml = Get-ChildItem -LiteralPath $xDst -Filter '*.yaml' -File | Sort-Object Name | Select-Object -First 1
            Copy-Item -LiteralPath $idYaml.FullName -Destination (Join-Path $xDst 'plugin.yaml')
        }
        & cargo run -q -p xtask -- sign plugin --dir $xDst --secret-key "$Out\sec.key" --signed-at '2026-11-14T00:00:00Z' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "$xLeaf 서명 실패" }
    }
    "꾸러미: $Out\pkg"
    Get-ChildItem -LiteralPath "$Out\pkg\plugins" -Directory | ForEach-Object { "  룰 $($_.Name)" }
    foreach ($xp in $extraDirs) { "  꾸러미 밖 $Out\$(Split-Path -Leaf $xp)" }
} finally {
    # 빌드 뒤 되돌리기가 실패했으면 한 번 더 — 그래도 못 하면 백업을 남긴다(머리말 2).
    if (-not $restored) {
        $restored = Restore-SharedBin -Bin $bin -Backup $bak -HadBin $hadBin -RepoRoot $repo
        if (-not $restored -and $hadBin) { Write-Bad "공유 release 실행 파일의 백업을 남긴다 — 그 자리에 되돌린다: $bak" }
    }
    # 일회용 비밀키는 실패해도 지운다.
    if (Test-Path -LiteralPath "$Out\sec.key") { Remove-Item -LiteralPath "$Out\sec.key" -Force }
    $env:REMEDY_SIGN_PASSWORD = $null
    Pop-Location
}
