/*
 * 정상 설치 게이트의 시험 픽스처 — 실검체 없음. 이 픽스처에만 있는 표지 문자열을 찾는다(정상 파일에 맞을 일이 없다).
 * 이 규칙이 맞는가는 시험의 대상이 아니다 — 정규 파일에서 이 규칙을 평가해 0 으로 끝나는가가 대상이다.
 */
rule remedy_lab_clean_link_marker
{
    strings:
        $m = "remedy-lab-clean-link-marker-0f3c2a91"
    condition:
        $m
}
