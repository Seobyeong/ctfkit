# 제외 판단의 건전성 검사 (퍼징)

`python bench/soundness.py --write` 가 만든 파일입니다. 출제 모드(`ctfkit make`)로 약점을 심은 RSA·AES 문제를 만들어 start 와 같은 길(파일로 쓰고 분석)로 넣고,
ctfkit 이 **심은 약점의 공격을 '제외' 로 지운 적이 있는지** 셉니다. 틀린 제외는 정답 경로를 지우는 실수입니다.

- 문제 1800개 (약점 9종 × 200, 소스 모양을 무작위로 바꿈), 646초
- **틀린 제외: 0 / 1600** (약점 있는 문제 중. 입력을 받는 서버에서 'nc 접속' 을 지운 것도 셈)
- **지어낸 플래그: 0 / 1800**
- **소스로 알아보지 못한 문제: 0 / 1800** (분석을 건너뛰면 틀리지도 돕지도 않는다)

| 약점 | 공격 | 문제 | 틀린 제외 | 자동 풀이 | 문제당 지운 공격 |
| --- | --- | --- | --- | --- | --- |
| fermat | 페르마 (가까운 소수) | 200 | 0 | 200 (100%) | 3.8 |
| small-e | 작은 e (e제곱근) | 200 | 0 | 200 (100%) | 3.7 |
| wiener | 비너 (작은 d) | 200 | 0 | 200 (100%) | 3.0 |
| small-factor | 작은 소인수 | 200 | 0 | 200 (100%) | 4.0 |
| shared-prime | 공통 소인수 | 200 | 0 | 200 (100%) | 5.0 |
| none | (대조군: 약점 없음) | 200 | 0 | 0 (0%) | 5.0 |
| ecb-oracle | ECB 한 바이트씩 복구 | 200 | 0 | - (서버 문제) | 4.0 |
| padding-oracle | 패딩 오라클 | 200 | 0 | - (서버 문제) | 3.0 |
| cbc-flip | CBC 비트 플립 | 200 | 0 | - (서버 문제) | 3.0 |

## 소스 모양별

| 약점 | 소스 모양 | 문제 | 틀린 제외 | 자동 풀이 |
| --- | --- | --- | --- | --- |
| cbc-flip | fastapi 인자 | 19 | 0 | - |
| cbc-flip | flask request | 32 | 0 | - |
| cbc-flip | flask 경로 | 25 | 0 | - |
| cbc-flip | input() | 24 | 0 | - |
| cbc-flip | raw_input (파이썬 2) | 29 | 0 | - |
| cbc-flip | socketserver | 23 | 0 | - |
| cbc-flip | sys.argv | 23 | 0 | - |
| cbc-flip | sys.stdin | 25 | 0 | - |
| ecb-oracle | fastapi 인자 | 30 | 0 | - |
| ecb-oracle | flask request | 22 | 0 | - |
| ecb-oracle | flask 경로 | 23 | 0 | - |
| ecb-oracle | input() | 26 | 0 | - |
| ecb-oracle | raw_input (파이썬 2) | 28 | 0 | - |
| ecb-oracle | socketserver | 20 | 0 | - |
| ecb-oracle | sys.argv | 27 | 0 | - |
| ecb-oracle | sys.stdin | 24 | 0 | - |
| fermat | next_prime | 37 | 0 | 37 |
| fermat | p+2 반복 | 49 | 0 | 49 |
| fermat | 목록에 이어 붙이기 | 31 | 0 | 31 |
| fermat | 작은 간격 더하기 | 44 | 0 | 44 |
| fermat | 함수 안 | 39 | 0 | 39 |
| none | 기본 | 97 | 0 | 0 |
| none | 목록으로 | 103 | 0 | 0 |
| padding-oracle | fastapi 인자 | 27 | 0 | - |
| padding-oracle | flask request | 27 | 0 | - |
| padding-oracle | flask 경로 | 20 | 0 | - |
| padding-oracle | input() | 28 | 0 | - |
| padding-oracle | raw_input (파이썬 2) | 23 | 0 | - |
| padding-oracle | socketserver | 28 | 0 | - |
| padding-oracle | sys.argv | 29 | 0 | - |
| padding-oracle | sys.stdin | 18 | 0 | - |
| shared-prime | 소수 재사용 | 112 | 0 | 112 |
| shared-prime | 함수 기본값 | 88 | 0 | 88 |
| small-e | 16진수 | 46 | 0 | 46 |
| small-e | e 를 두 번 넣음 | 55 | 0 | 55 |
| small-e | e 상수 | 47 | 0 | 47 |
| small-e | pow 에 바로 | 52 | 0 | 52 |
| small-factor | 비트 수 변수 | 64 | 0 | 64 |
| small-factor | 비트 수 상수 | 61 | 0 | 61 |
| small-factor | 순서 바꿈 | 75 | 0 | 75 |
| wiener | d 를 난수로 | 61 | 0 | 61 |
| wiener | d 를 소수로 | 73 | 0 | 73 |
| wiener | pow(-1) | 66 | 0 | 66 |

## 읽는 법

- 대조군(none)은 풀리면 안 됩니다. '자동 풀이' 가 0 이고 '지운 공격' 이 많을수록 좋습니다 (헛걸음을 많이 막음).
- 약점 있는 문제의 '틀린 제외' 는 0 이어야 합니다. 0 이 아니면 그 소스 모양을 `bench/soundness.py` 출력에서 찾아 고칩니다.
- 이 검사는 생성기가 만드는 모양만 봅니다. 생성기에 없는 모양(다른 라이브러리, 다른 언어)의 건전성은 보장하지 않습니다.
- 자동 풀이가 100% 가 아닌 약점은 ctfkit 이 값으로 직접 해 보는 범위(시험 나눗셈 2^16, 페르마 2^16회 등) 밖인 경우입니다.
