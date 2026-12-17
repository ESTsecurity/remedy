/*
   nemesiis.yar — NemesIIS(CVE-2026-142748) 컴파일 로더의 빌드 기록(.compiled)

   공격자는 ASP.NET 의 런타임 컴파일에 VB.NET 코드를 주입해, IIS 의 임시 컴파일 캐시(Temporary ASP.NET Files)에
   메모리 로더를 컴파일해 둔다. 그 페이지의 빌드 기록 파일(<페이지>.<16진>.compiled · XML)의 virtualPath 속성에 주입한
   코드와 운반체 경로가 그대로 남는다. 패치는 이 파일을 지우지 않는다.

   ── 문자열의 출처 — 공개 출처 원문과 글자로 대조했다(2026-12-17) ─────────────────────────
   - ThreatDown(2026-12-14 · From NemesIIS exploit to Weaxor ransomware in 57 seconds) 본문:
       "Inspect Temporary ASP.NET Files for anomalous .compiled files referencing WinSxS/…/default.aspx or
        Reflection.Assembly.Load"
   - Huntress YARA(2026-12-09 · NemesIIS_VB_CodeDOM_Breakout_CVE_2026_142748)의 운반체 문자열:
       "/Windows/WinSxS/" · "\\Windows\\WinSxS\\" · "aspnet_webadmin"
   지어낸 문자열은 없다. 구조 표지 "<preserve" 는 정상 .compiled 의 뿌리 요소다(랩에서 IIS 로 컴파일한 정상 파일로 잼).

   ── 왜 이 조건인가 ─────────────────────────────────────────────────────────
   정상 .compiled 는 앱 안의 가상 경로(/default.aspx · /web.config 등)와 해시만 담는다 — 코드도, WinSxS 경로도 들지
   않는다. 그래서 빌드 기록 안의 로더 호출이나 운반체 경로(WinSxS 의 aspnet_webadmin)는 그것만으로 주입의 흔적이다.
   따옴표 꼴(곧은 · 굽은)과 줄 구분자(U+2028)는 표본마다 갈려(ThreatDown 의 그림 둘) 조건에 넣지 않는다 — 넣은
   문자열에는 따옴표가 없다. 오탐 실측은 plugins/nemesiis-compromise-1-check/RELEASE.md 의 G9 줄.
*/

rule nemesiis_compiled_loader
{
    meta:
        description = "NemesIIS - ASP.NET build record (.compiled) of a page compiled from injected loader code"
        reference = "https://www.threatdown.com/blog/from-nemesiis-exploit-to-weaxor-ransomware-in-57-seconds/"

    strings:
        $preserve = "<preserve" ascii wide
        $loader = "Reflection.Assembly.Load" ascii wide nocase
        $webadmin = "aspnet_webadmin" ascii wide nocase
        $winsxs_forward = "/Windows/WinSxS/" ascii wide nocase
        $winsxs_back = "\\Windows\\WinSxS\\" ascii wide nocase

    condition:
        filesize < 1MB and $preserve and ($loader or ($webadmin and 1 of ($winsxs_*)))
}
