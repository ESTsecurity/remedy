// CatDV Server 점검(CVE-2026-156441 · CVE-2026-156442) — 설치 폴더의 `Release Notes.html` 에서 버전을 읽는 규칙이다.
//
// 제조사는 이 파일을 설치본마다 함께 깔고, `Version History` 제목 바로 뒤의 첫 `<dt>` 에 그 설치본의 버전을 적는다
// (실측 2026-12-28 — 7.4.3 · 9.3.3 · 10.6.0 · 10.7.9 · 10.8.0 · 10.8.1 의 리눅스 묶음). 그 뒤의 `<dt>` 는 지난 버전들이므로
// 첫 줄만 본다. 7.4.3 은 `<dt>` 다음 줄에 버전을 적으므로 줄바꿈을 받는다. 패치 빌드(10.8.0p9 · 10.8.1p5)는 이 파일에
// 패치 표지 없이 10.8.0 · 10.8.1 로만 적는다.
//
// 고친 버전은 10.8.1 이다(Quantum 공지 "Permanent Remediation Fix 10.8.1" · CVE 기록 "before 10.8.1").
//
// 아래 버전 정규식은 점으로 나눈 버전의 대소 비교를 옮긴 것이다 — 실제 버전과 경계 값 715가지로 맞는지 검사했다(어긋남 0).

// 이 파일에서 버전을 읽을 수 있는가 — 첫 버전 줄이 `10.8.1 (` 꼴인가.
rule catdv_version_readable
{
    meta:
        description = "CatDV Server release notes whose first version line can be read"
    strings:
        $v = /Version History<\/h2>\s{0,64}<dl>\s{0,64}<dt>\s{0,64}[0-9]{1,3}(\.[0-9]{1,4}){1,3}(p[0-9]{1,3})?[\s(<]/
    condition:
        $v
}

// 첫 버전 줄이 고친 버전 10.8.1 보다 낮은가.
rule catdv_version_affected
{
    meta:
        description = "CatDV Server release notes whose first version is below 10.8.1"
    strings:
        $v = /Version History<\/h2>\s{0,64}<dl>\s{0,64}<dt>\s{0,64}([0-9](\.[0-9]{1,4}){1,3}|10\.[0-7](\.[0-9]{1,4}){0,2}|10\.8(\.0(\.[0-9]{1,4})?)?)(p[0-9]{1,3})?[\s(<]/
    condition:
        $v
}
