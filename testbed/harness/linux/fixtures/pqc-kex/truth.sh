#!/bin/sh
# 하네스 표: 컨테이너 안(`linux/pqc-kex-verify.sh` 가 붙여 부른다) | PQC 키 교환 점검의 정답 — 그 기계의 nginx 에 PQC 그룹 하나만 제시해 붙는가 · `sshd -T` 의 키 교환 목록에 PQC 가 있는가
# pqc-kex-verify.sh 가 경우마다 컨테이너 안에서 부른다 — 그 기계의 실제 동작을 잰다(룰 판정과 견줄 정답).
#
#   sh /b/truth.sh                     # 한 줄: tls=<pq|nopq|none|broken> ssh=<pq|nopq|none|broken>
#
# - tls — nginx 가 깔렸으면 127.0.0.1:8443 에 TLS 서버 하나를 띄우고(일회용 자체 서명 인증서 · 설정은 /tmp 에), 그 기계의
#   openssl 로 X25519MLKEM768 하나만 제시해 붙는지 본다. 그룹 없이 붙는 것(고전 연결)이 먼저 돼야 잰 것으로 친다 — 서버가
#   뜨지 않았으면 broken 이다.
# - ssh — openssh-server 가 깔렸으면 호스트 키를 만들고(`ssh-keygen -A`) `sshd -T` 의 실효 키 교환 목록에 mlkem · sntrup
#   (PQC 하이브리드)이 드는지 본다.
# 망은 쓰지 않는다(네트워크 없는 컨테이너 — 루프백만).
tls=none
ssh=none
NG=$(command -v nginx 2>/dev/null)
[ -n "$NG" ] || { [ -x /usr/sbin/nginx ] && NG=/usr/sbin/nginx; }
if [ -n "$NG" ]; then
    mkdir -p /tmp/pqc-ng/logs
    cd /tmp/pqc-ng || exit 0
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 1 -subj /CN=t > /dev/null 2>&1
    printf '%s\n' 'worker_processes 1;' 'pid /tmp/pqc-ng/n.pid;' 'error_log /tmp/pqc-ng/logs/e.log;' \
        'events { worker_connections 16; }' 'http { access_log off;' \
        '  server { listen 127.0.0.1:8443 ssl; ssl_certificate /tmp/pqc-ng/c.pem; ssl_certificate_key /tmp/pqc-ng/k.pem; return 200 ok; } }' \
        > n.conf
    "$NG" -c /tmp/pqc-ng/n.conf -p /tmp/pqc-ng > /dev/null 2>&1
    sleep 1
    if echo Q | timeout 10 openssl s_client -connect 127.0.0.1:8443 -brief 2>&1 | grep -q 'Protocol version'; then
        if echo Q | timeout 10 openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768 -brief 2>&1 | grep -q 'Protocol version'; then
            tls=pq
        else
            tls=nopq
        fi
    else
        tls=broken
    fi
    "$NG" -c /tmp/pqc-ng/n.conf -p /tmp/pqc-ng -s stop > /dev/null 2>&1
fi
SD=""
for s in /usr/sbin/sshd /usr/bin/sshd; do [ -x "$s" ] && { SD=$s; break; }; done
if [ -n "$SD" ]; then
    ssh-keygen -A > /dev/null 2>&1
    mkdir -p /run/sshd /var/run/sshd 2> /dev/null
    kex=$("$SD" -T 2> /dev/null | grep -i '^kexalgorithms ')
    if [ -z "$kex" ]; then
        ssh=broken
    elif echo "$kex" | grep -qiE 'mlkem|sntrup'; then
        ssh=pq
    else
        ssh=nopq
    fi
fi
echo "tls=$tls ssh=$ssh"
