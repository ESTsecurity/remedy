// 양자 내성 암호(PQC) 키 교환 점검 — 설정 파일의 줄을 본다(pqc-kex-check-linux).
//
// sshd 의 KexAlgorithms 는 처음 나온 줄이 이긴다 · `+` · `^` 로 시작하면 기본 목록에 더하고 `-` 로 시작하면 기본 목록에서
// 뺀다 — 기호 없이 목록을 통째로 적은 줄만 기본 목록을 갈음한다. 줄 하나가 두 꼴에 함께 걸리지 않게 전체 줄과 PQC 가 든
// 전체 줄을 따로 세어 견준다(YARA 정규식에는 '들지 않음' 이 없다). PQC 하이브리드는 OpenSSH 의 이름으로 mlkem(ML-KEM ·
// 10.0 의 기본) · sntrup(Streamlined NTRU Prime · 9.0 의 기본)이다. PQC 가 든 줄은 목록 맨 앞에 PQC 가 오는 꼴(RHEL 10 정책 ·
// 흔한 손 설정)도 받는다 — 첫 글자 칸이 그 앞글자를 먹어 놓친 적이 있다(2026-12-04 하네스 s02 · s06).

rule sshd_kex_list_without_pq
{
    meta:
        description = "a KexAlgorithms line that replaces the default list with one that has no post-quantum hybrid"
    strings:
        $full = /(^|\n)[ \t]*KexAlgorithms([ \t]+|[ \t]*=[ \t]*)[^+^\-# \t\r\n][^\r\n]*/ nocase
        $full_pq = /(^|\n)[ \t]*KexAlgorithms([ \t]+|[ \t]*=[ \t]*)(mlkem|sntrup|[^+^\-# \t\r\n][^\r\n]*(mlkem|sntrup))/ nocase
    condition:
        #full > #full_pq
}

rule sshd_kex_list_with_pq
{
    meta:
        description = "a KexAlgorithms line that replaces the default list with one that has a post-quantum hybrid"
    strings:
        $full_pq = /(^|\n)[ \t]*KexAlgorithms([ \t]+|[ \t]*=[ \t]*)(mlkem|sntrup|[^+^\-# \t\r\n][^\r\n]*(mlkem|sntrup))/ nocase
    condition:
        $full_pq
}

rule sshd_kex_removes_pq
{
    meta:
        description = "a KexAlgorithms line that removes a post-quantum hybrid from the default list"
    strings:
        $minus = /(^|\n)[ \t]*KexAlgorithms([ \t]+|[ \t]*=[ \t]*)-[^\r\n]*(mlkem|sntrup)/ nocase
    condition:
        $minus
}

// RHEL 계열의 sshd 는 sshd_config.d 의 한 파일(9 는 50-redhat.conf · 10 은 40-redhat-crypto-policies.conf)로 시스템 암호
// 정책의 sshd 몫을 싣는다.
rule sshd_includes_crypto_policy
{
    meta:
        description = "an Include line that loads the system crypto policy for sshd"
    strings:
        $inc = /(^|\n)[ \t]*Include[ \t]+\/etc\/crypto-policies\/back-ends\/opensshserver\.config/ nocase
    condition:
        $inc
}

// 시스템 암호 정책의 OpenSSL 몫 — `Groups = …` 줄에 ML-KEM 그룹이 없으면 그 정책을 따르는 TLS 서버는 PQC 그룹을 내지
// 않는다(RHEL 9 의 DEFAULT · 2026-12-04 실측). Groups 줄이 없으면 OpenSSL 의 기본 목록이다. 줄은 그룹 이름(X25519 · secp ·
// ffdhe 등)이 든 것만 센다 — 소스 코드의 `groups = …` 는 그 뜻의 줄이 아니다(2026-12-04 G9).
rule openssl_groups_without_mlkem
{
    meta:
        description = "an OpenSSL Groups line without an ML-KEM group"
    strings:
        $groups = /(^|\n)[ \t]*Groups[ \t]*=[^\r\n]*(x25519|x448|secp|prime256|ffdhe|brainpool|mlkem)/ nocase
        $groups_pq = /(^|\n)[ \t]*Groups[ \t]*=[^\r\n]*mlkem/ nocase
    condition:
        #groups > #groups_pq
}

// /etc/crypto-policies/config — 지금 정책의 이름이 DEFAULT 그대로인가(하위 정책 `DEFAULT:…` 은 아니다). 그 파일은 주석 몇
// 줄과 정책 이름 한 줄이다 — 큰 문서의 `DEFAULT` 한 줄은 그 뜻이 아니다(2026-12-04 G9 · bash 설명서 HTML).
rule crypto_policy_is_default
{
    meta:
        description = "the system crypto policy is DEFAULT"
    strings:
        $d = /(^|\n)[ \t]*DEFAULT[ \t]*(\r?\n|$)/
    condition:
        filesize < 4096 and $d
}
