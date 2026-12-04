# pqc-kex-check-linux — 릴리스 기록

**버전 0.1.2** · 대상: 서버의 TLS · SSH 키 교환이 양자 내성 하이브리드(ML-KEM 등)를 쓰는가 — 리눅스의 OpenSSL 라이브러리 ·
openssh-server 의 판과 시스템 암호 정책 · sshd 설정 · **점검**(바꾸지 않는다) · 결과는 *적용 · 미적용* 으로 말한다 · 코어 1.32.0 이상

**범위는 키 교환뿐이다** — 공개 인증서는 아직 PQC 서명으로 발급되지 않는다(인증서 · 서명 알고리즘은 보지 않는다).

## 0 을 내는 갈래

| 갈래 | 근거 | 하네스 칸 |
|---|---|---|
| TLS 서버 패키지가 있고 시스템 OpenSSL 라이브러리가 3.5 이상 · 시스템 암호 정책이 없거나 그 TLS 그룹에 ML-KEM 이 든다 | OpenSSL 3.5 출시 노트 — 기본 키 공유에 X25519MLKEM768 · 실측(2026-12-04 — Debian 13 · Alpine 3.22 · AlmaLinux 10 · Fedora 44 · SUSE 16 의 깐 그대로에서 X25519MLKEM768 하나만 제시해 붙었다) | `a02-debian13` · `a05-alma10` · `a07-alpine322` · `t03-rocky9-file-pq` |
| 옛 호환 라이브러리(libssl1.1 등)가 3.5 이상과 함께 깔렸다 | 서버는 새 라이브러리로 지어진다 — 3.5 이상이 하나라도 있으면 판으로 가르지 않는다 | `t06-deb13-compat` |
| openssh-server 가 8.9 이상이고 sshd 설정 · sshd 가 싣는 정책이 PQC 하이브리드를 빼지 않는다 | OpenSSH 8.9 · 9.0 · 10.0 출시 노트(기본 키 교환 — sntrup761x25519 · mlkem768x25519) · 실측(Debian 12 · Ubuntu 22.04 · 24.04 의 sshd -T 에 sntrup · Debian 13 · Ubuntu 26.04 · Alpine 3.22 ~ 3.24 · AlmaLinux · Oracle · CentOS Stream 10 · Fedora 44 에 mlkem) | `a02-debian13` · `s04-deb13-plus` · `s09-alma10-ssh` · `s10-deb13-comment` |
| TLS 서버 패키지 · openssh-server 가 둘 다 없다 | 판정할 서버가 없다 — OpenSSL 라이브러리만 있는 기계는 이 룰이 보는 서버가 아니다 | `t08-debian12-bare` |

## 이 룰이 보지 않는 것

- 서버 설정의 그룹 지정 — nginx `ssl_ecdh_curve` · Apache `SSLOpenSSLConfCmd Curves|Groups` · HAProxy `curves` 가 ML-KEM 을
  빼면 판으로 0 이어도 PQC 를 쓰지 않는다(다음 차수 후보)
- 자기 TLS 구현을 쓰는 서버(Java · Go · Node.js · Rust 등) · 메일 서버(Postfix · Dovecot) · 패키지 밖 직접 빌드 · 컨테이너 안 ·
  `/usr/etc/ssh` 의 SUSE 배포판 기본 설정
- TLS 를 실제로 내는 서버 블록이 있는지 · sshd 가 도는지 — 판 · 설정으로만 판정한다
- 시스템 암호 정책이 DEFAULT 가 아닌 미리 지은 정책(FUTURE · LEGACY · FIPS)의 내용 — 확인 필요로 알린다
- 실제 연결(원격 점검 — 2차) · Windows(Schannel · Windows OpenSSH)

## 0.1.2 — 화면의 판정 낱말 (2026-12-04)

화면이 이 룰의 결과를 *적용 · 미적용* 으로 말한다 — `terms: adoption`(코어 1.32.0 의 칸 · `docs/plugin-guide/24-check-plugins.md`).
이 룰은 PQC 키 교환을 적용했는지 보는 점검이라 *취약* 이 맞지 않는다. 결과 줄은 *미적용 항목이 있습니다* · *미적용 항목을
찾지 못했습니다*, 요약은 *미적용 N건* 이다. 판정 · 종료 코드 · 줄의 문구 · YARA 는 0.1.1 그대로다(머리 주석의 판정 표와 판정식
주석의 *취약* 도 *미적용* 으로, 머리 문단의 HNDL 문장은 안심 문체로 고쳤다). `terms` 는 코어 1.32.0 부터 있어 `min_core` 를 1.32.0 으로 올렸다(낮은 코어는 이 칸을
모른다 — 린트가 막는다). 0.1.1 의 *다음 차수 후보* 첫 줄(화면의 판정 낱말)을 이 버전이 닫는다.

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| lint | 지금 Latest 엔진(1.32.0) | 오류 0 · 경고 0(PR 전 — 같은 커밋 e1ae85c 의 musl 개발 빌드 1.32.0 · PR CI 가 Latest 로 다시 잰다) | `remedy plugin lint plugins/pqc-kex-check-linux/plugin.yaml` |
| G1 | 청정 환경 무해성 | (커밋 전 검사 — PR 본문의 *잰 것*) | `cargo xtask g1` |
| G9 | 룰의 검체 오탐(YARA) | **해당 없음** — `.yar` 가 0.1.0 과 같은 바이트다 | 0.1.0 의 G9 |
| 하네스 | `testbed/harness/linux/pqc-kex-verify.sh` | 38/38(PR 전 · musl 개발 빌드 1.32.0 · 2026-12-04 21:03 KST) — PR CI 가 러너에서 다시 돈다. 변이 시험: `terms` 줄을 뺀 사본에서는 R5 ~ R8 넷이 실패한다(34/38 · 옛 화면의 *취약* 56줄) | 칸 25 · 점검 38(R5 ~ R8 이 화면의 판정 낱말을 본다 — 2 칸의 *미적용 항목이 있습니다* · *미적용 N건*, 0 칸의 *미적용 항목을 찾지 못했습니다*, 6 칸의 확인 필요 문구, 모든 화면의 *취약* 0 줄) |

## 0.1.1 — 안내 문구 (2026-12-04)

미적용 줄 일곱(라이브러리 판 · 정책의 TLS 그룹 둘 · sshd 판 · KexAlgorithms 줄 · 정책의 sshd 키 교환 둘)의 꼬리를 안심 문체로
바꿨다 — 0.1.0 의 *"…지금 저장해 두었다가 나중에 해독하는 공격에 노출됩니다"* 를 빼고 *"지금 쓰는 암호가 바로 풀리는 것은
아니며, 오래 보호해야 할 통신(접속)이면 …을 권합니다"* 꼴로 할 일을 적는다. 머리 *"양자 내성 키 교환 미적용 — "* 와 판정 ·
종료 코드 · YARA 는 그대로다. 받는 사람이 읽는 글은 공식 · 안심 문체로 쓴다(`docs/이슈-처리.md` *공개 글의 문체*).

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| lint | 지금 Latest 엔진(1.31.0) | 오류 0 · 경고 0 | `remedy plugin lint plugins/pqc-kex-check-linux/plugin.yaml` |
| G1 | 청정 환경 무해성 | (커밋 전 검사 — PR 본문의 *잰 것*) | `cargo xtask g1` |
| G9 | 룰의 검체 오탐(YARA) | **해당 없음** — `.yar` 가 0.1.0 과 같은 바이트다 | 0.1.0 의 G9 |
| 하네스 | `testbed/harness/linux/pqc-kex-verify.sh` | 34/34(PR 전 · 개발 빌드 1.31.0 · 2026-12-04 15:07 KST — R1 이 새 줄의 머리 *양자 내성 키 교환 미적용* 을 본다) — PR CI 가 러너에서 다시 돈다 | 칸 25 · 점검 34 |

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| 화면의 판정 낱말 — *취약* 대신 *적용 · 미적용* | 이 룰은 적용 여부를 보는 점검이라 화면의 *취약 N건 · 취약합니다* 가 맞지 않는다 — 그 낱말은 엔진이 점검 룰(`kind: check`)에 하나로 정한다 | 엔진(점검 룰이 판정 낱말 묶음을 고르는 칸 — 2차 엔진 출시와 함께) |

## 0.1.0 — 1차 (2026-12-04)

긴급 경로의 1차다(코어 그대로 · `docs/긴급-대응.md`). 범위는 지금 엔진이 볼 수 있는 것 — 리눅스의 패키지 기록(OpenSSL
라이브러리 · openssh-server · TLS 서버 패키지)과 시스템 암호 정책 · sshd 설정 파일의 줄. 실제로 접속해 보는 점검(서버에 PQC
그룹만 제시)은 원격 점검 엔진(remedy-net)의 일이라 2차다. 차수를 받은 때 2026-12-04 12:58 KST.

### 판정

| 무엇 | 결과 | 하네스 칸 |
|---|---|---|
| TLS 서버 패키지(nginx · Apache · HAProxy · lighttpd)가 있고 시스템 OpenSSL 라이브러리가 모두 3.5 아래 | 취약(2) | `a01-debian12` · `a03-ubuntu2404` · `t07-alpine-ssl33` |
| 위 서버가 있고 OpenSSL 이 3.5 이상인데 시스템 암호 정책의 TLS 그룹에 ML-KEM 이 없다(RHEL 9 계열 · Amazon Linux 2023 의 DEFAULT) | 취약(2) | `a04-rocky9` · `a06-al2023` · `t01-rocky9-tls` · `t04-rocky9-file-nopq` |
| openssh-server 가 8.9 아래(8.9 부터 sshd 의 기본 목록 뒤쪽에 sntrup761x25519 — 8.5 에서는 기본으로 꺼져 있었다 · 출시 노트 8.5 · 8.9) | 취약(2) | `s07-deb12-ssh88` |
| sshd 설정의 KexAlgorithms 가 PQC 하이브리드 없는 목록으로 기본을 갈음한다 · sshd 가 싣는 시스템 암호 정책의 키 교환에 PQC 하이브리드가 없다(RHEL 9 계열 · Amazon Linux 2023) | 취약(2) | `s03-deb13-nopq` · `s01-rocky9-ssh` |
| TLS 서버가 있는데 OpenSSL 라이브러리 패키지를 찾지 못함 | 확인 필요(6) | `t05-deb13-nolib` |
| 시스템 암호 정책이 DEFAULT 가 아닌 미리 지은 정책 | 확인 필요(6) | `t02-rocky9-future` |
| PQC 가 든 KexAlgorithms 줄과 없는 줄(또는 PQC 없는 정책)이 함께 있다 · PQC 를 기본 목록에서 빼는 줄(`-`) | 확인 필요(6) | `s02-rocky9-ssh-pqline` · `s06-deb13-mixed` · `s05-deb13-minus` |
| openssh-server 판을 읽지 못함 | 확인 필요(6) | `s08-deb12-sshver` |
| 위 *0 을 내는 갈래* | 0 | 위 표 |

깐 그대로의 일곱 칸(`a01` ~ `a07`)은 기대 종료 코드를 그 컨테이너에서 잰 정답으로 정한다 — nginx 에 X25519MLKEM768 하나만
제시해 붙는지와 `sshd -T` 의 키 교환에 mlkem · sntrup 이 드는지(`testbed/harness/linux/fixtures/pqc-kex/truth.sh`). 배포판이 판 ·
정책을 고치면 정답과 룰이 함께 0 이 되어야 지난다.

**sntrup761x25519 도 양자 내성 하이브리드로 센다** — OpenSSH 가 그렇게 센다(pq.html *"OpenSSH has offered post-quantum key
agreement (KexAlgorithms) by default since release 9.0 (April 2022), initially via the sntrup761x25519-sha512 algorithm."* —
OpenSSH 는 9.0 부터 sntrup761x25519-sha512 로 양자 내성 키 교환을 기본으로 써 왔다 · 10.1 은 양자 내성이 아닌 키 교환에
경고한다). 표준(ML-KEM · mlkem768x25519-sha256)으로 옮기는 것은 *꼭 할 일* 로 안내한다(OpenSSH 10 이상).

### 배포판에 새로 깔아 잰 것 (2026-12-04 13:0x ~ 13:2x KST)

openssl · openssh-server(· nginx)를 새로 깔고 기본 설정 그대로 — TLS 서버(`openssl s_server` · nginx)에 X25519MLKEM768 하나만
제시한 연결 · `sshd -T` 의 키 교환 목록.

| 배포판 | OpenSSL | PQC 그룹만 제시한 TLS | OpenSSH | sshd 키 교환의 PQC |
|---|---|---|---|---|
| Debian 12 | 3.0.22 | 실패(그룹을 모른다) | 9.2p1 | sntrup |
| Debian 13 | 3.5.9 | 됨(nginx 1.26.3 도) | 10.0p2 | mlkem |
| Ubuntu 20.04 · 22.04 · 24.04 | 1.1.1f · 3.0.2 · 3.0.13 | 실패 | 8.2p1 · 8.9p1 · 9.6p1 | 없음 · sntrup · sntrup |
| Ubuntu 26.04 | 3.5.5 | 됨 | 10.2p1 | mlkem |
| Rocky 8 | 1.1.1k | 실패 | 8.0p1 | 없음 |
| Rocky · AlmaLinux · Oracle 9(9.9) | 3.5.9 | **실패 — 정책 DEFAULT 의 Groups 에 ML-KEM 이 없다**(nginx 1.20.1 도) | 9.9p1 | **없음 — 정책** |
| AlmaLinux · Oracle 10 · CentOS Stream 10 | 3.5.9 | 됨 | 9.9p1 | mlkem(정책) |
| Amazon Linux 2 | 1.0.2k | 실패 | 7.4p1 | 없음 |
| Amazon Linux 2023 | 3.5.8 | **실패 — 정책**(nginx 1.30.7 도) | 9.9p1 | **없음 — 정책** |
| Alpine 3.21 | 3.3.7 | 실패 | 9.9p2 | sntrup · mlkem |
| Alpine 3.22 · 3.23 · 3.24 | 3.5.10 | 됨 | 10.0p1 · 10.2p1 · 10.3p1 | mlkem |
| openSUSE Leap 15.6 | 3.1.4 | 실패 | 9.6p1 | sntrup |
| openSUSE Leap 16.0 | 3.5.0 | 됨 | 10.0p2 | sntrup · mlkem |
| Fedora 44 | 3.5.9 | 됨 | 10.2p1 | mlkem |

정책 파일은 `/etc/crypto-policies/back-ends/*.config` 이 `/usr/share/crypto-policies/<정책>/*.txt` 로 가는 링크이고, sshd 는
`/etc/ssh/sshd_config.d` 의 한 파일(RHEL 9 · Amazon Linux 2023 `50-redhat.conf` · RHEL 10 `40-redhat-crypto-policies.conf` ·
SUSE 15.6 `40-suse-crypto-policies.conf`)의 `Include` 로 정책을 싣는다.

### 게이트

| 게이트 | 무엇 | 결과 | 근거 |
|---|---|---|---|
| lint | 지금 Latest 엔진(1.31.0) | 오류 0 · 경고 0 | `remedy plugin lint plugins/pqc-kex-check-linux/plugin.yaml` |
| G1 | 청정 환경 무해성 | (커밋 전 검사 — PR 본문의 *잰 것*) | `cargo xtask g1` |
| G9 | 룰의 검체 오탐(YARA) | 통과(2026-12-04 14:04 KST) — 하네스 이미지 일곱(Debian 12 · 13 · Ubuntu 24.04 · Rocky 9 · Alma 10 · Amazon Linux 2023 · Alpine 3.22)을 푼 정상 설치 43,422 파일에 규칙 여섯. 맞음은 모두 그 뜻의 파일 — 시스템 암호 정책의 ssh · openssl 몫(`/usr/share/crypto-policies/**`)과 정책 이름 파일 · sshd 의 정책 Include 파일(`sshd_config.d/40-redhat-crypto-policies.conf` · `50-redhat.conf`). 못 훑음 6123 = 이미지의 링크 수 | 출시 전 필수 점검 ④ — 처음 잰 판에서 OpenSSL Groups 규칙이 Python 소스 · xkb 파일에, 정책 이름 규칙이 bash 설명서 HTML 에 맞아 좁혔다 |
| 하네스 | `testbed/harness/linux/pqc-kex-verify.sh` | 34/34(PR 전 · 개발 빌드 1.31.0 · 2026-12-04 13:33 KST) — PR CI 가 러너에서 다시 돈다 | 칸 25 · 점검 34 — A 9 · T 9 · S 12 · R 4 |

### 다음 차수 후보

| 범위 | 까닭 | 필요한 것 |
|---|---|---|
| 원격 점검 — 주소 하나에 PQC 그룹만 제시해 연결되는지(지원 · 기본 적용을 가른다) | 판 · 설정으로는 서버 설정의 그룹 지정 · 자기 TLS 구현을 보지 못한다 · remedy-net 의 TLS(rustls + ring)에 ML-KEM 이 없다 | 엔진(remedy-net — 2차 · 평소 경로) |
| 주소 목록 · 대역 일괄 점검과 결과 표 | 내부망 점검 | 엔진(3차) |
| 서버 설정의 그룹 지정(nginx `ssl_ecdh_curve` · Apache · HAProxy) | 1차 범위 밖 | 설정 파일 줄(YARA) · 하네스 칸 |
| Windows — Schannel(Windows Server 2025 의 ML-KEM 하이브리드는 2026-07 업데이트부터 · 기본은 꺼짐) · Windows OpenSSH | 1차는 리눅스 | 레지스트리 · 판 실측(랩) |
| 메일 서버(Postfix · Dovecot) · 자기 TLS 구현의 서버 | 1차 범위 밖 | 제품마다의 판 · 설정 |
