# 사용 예시

> README 에서 옮긴 사용 예시입니다. 명령별 옵션 요약은 [USAGE.md](USAGE.md), 처음이라면 [README 의 빠른 시작](../README.md#빠른-시작)부터.

아래 출력은 모두 실제 실행 결과입니다. 토큰과 RSA 값은 설명용으로 직접 만든 것입니다.

## 문제 파일을 받았을 때

`start` 하나로 작업 폴더를 만들고, 압축을 풀고(안의 압축까지), 모든 파일을 분석하고, 무엇을 봤는지 노트에 적습니다.
아래는 zip 안의 tar.gz 안에 Base64 와 hex 로 두 번 인코딩된 메모가 있던 경우입니다.

```
$ ctfkit start chall.zip
플래그: DH{nested_archive_flag}  [extracted/chall.zip/data/inner.tar.gz.d/secret/memo.txt · 파일 본문 (base64→hex)]
작업 폴더: .\chall
파일 5개 (압축 2개 풂)
  files/chall.zip: zip 압축 → 2개 풂
  extracted/chall.zip/data/inner.tar.gz: tar 압축 → 2개 풂
  extracted/chall.zip/readme.txt: 글자 파일 (14 바이트) | 내용 find the flag
  extracted/chall.zip/data/inner.tar.gz.d/secret/memo.txt: 글자 파일 (64 바이트) | 내용 NDQ0ODdiNmU2NTczNzQ2NTY0NWY2MTcyNjM2ODY5NzY2NTVmNjY2YzYxNjc3ZA==
  extracted/chall.zip/data/inner.tar.gz.d/secret/pic.png: PNG 이미지 (208 바이트)
노트: .\chall\notes.md
```

- 원본은 `files/` 에 복사해 두고 건드리지 않습니다. 풀린 파일은 `extracted/` 에 들어갑니다.
- 플래그를 못 찾으면 파일 형식에 맞는 다음 명령을 알려 주고, 같은 내용을 `notes.md` 에 적어 둡니다.
- **남이 만든 압축 파일을 그대로 믿지 않습니다.** 폴더 밖에 쓰려는 항목(`../`), 지나치게 크게 풀리는 항목(압축 폭탄),
  링크 파일은 풀지 않고 건너뛴 이유를 알려 줍니다. 암호가 걸린 항목도 풀지 않고 알려 줍니다.

## 인코딩된 글자를 받았을 때

```
$ ctfkit auto "NjY2YzYxNjc3YjY4Njk3ZA=="
[+] 플래그 발견 (2단계)
  [1] base64                 -> 666c61677b68697d
  [2] hex                    -> flag{hi}
flag{hi}

$ ctfkit codec decode base64 "ZmxhZ3toZWxsb30="
flag{hello}
```

## 파일 하나를 살펴볼 때

`triage` 하나로 형식 확인, 플래그 검색, 숨은 파일 탐지, ZIP 내용 확인을 한 번에 합니다.
아래는 PNG 뒤에 붙은 ZIP 안의 메모가 Base64 로 인코딩돼 있던 경우입니다.

```
$ ctfkit triage memo.png
플래그: DH{zip_then_base64}  [ZIP:memo.txt (base64)]
형식: PNG 이미지 (4249 바이트)
숨은 파일: 0x1008 ZIP
ZIP: memo.txt(29)
```

플래그를 찾지 못하면 다음에 해 볼 명령을 알려 줍니다.

```
$ ctfkit triage empty.png
[-] 플래그를 찾지 못했습니다. 아래 요약과 '다음' 줄을 참고하세요.
형식: PNG 이미지 (308 바이트)
다음: forensic lsb empty.png / forensic strings empty.png --grep <정규식>
```

설치된 외부 도구가 있으면 `triage`·`start` 가 함께 돌리고, 출력에서 플래그와 눈에 띄는 줄만 추립니다.
도구가 낸 결과에는 도구 이름이 붙습니다. 없어도 내장 구현으로 동작하고, 무엇을 설치하면 더 볼 수 있는지 한 줄로 알려 줍니다.

```
$ ctfkit triage app.exe          # 윈도 프로그램 속 UTF-16 글자도 내장으로 찾음 (strings 가 있으면 그것도 돌림)
플래그: DH{wide_string_flag}  [UTF-16LE 글자 (64 바이트 위치)]
$ ctfkit doctor                   # 어떤 도구가 있고, 없으면 무엇을 못 하는지
```

| 도구 | 쓰는 곳 | 없을 때 |
| --- | --- | --- |
| `file` | 내장 표에 없는 형식 판별 | 내장 매직 바이트 표 |
| `strings` | UTF-16 문자열 속 플래그 | 내장 구현 (1바이트·UTF-16LE·7비트 압축 글자) |
| `exiftool` | 메타데이터 (PNG·PDF·문서 포함) | 내장 EXIF 파서 (JPEG·TIFF 만) |
| `binwalk` | 숨은 파일 탐지 | 내장 시그니처 8종 |
| `zsteg` | PNG·BMP LSB 조합 탐색 | 내장 LSB 1비트 6가지 순서 (Pillow) |
| `checksec` | 내장 파서가 못 읽은 ELF 의 보호 기법 | 내장 ELF 파서 |
| `tshark` | pcap·pcapng 프로토콜 요약 | `forensic pcap` |

외부 도구는 시간 제한(10초)과 출력 상한(1MB)을 두고 실행합니다. `--no-external` 이나 `CTFKIT_NO_EXTERNAL=1` 로 끌 수 있습니다.

단계를 하나씩 보고 싶으면 `forensic` 의 개별 명령을 씁니다.

```
$ ctfkit forensic carve memo.png
[+] 숨은 파일 시그니처 1개:
  오프셋 0x1008 (4104)  ZIP
```

## 암호·해시

```
# 키 없이 시저 암호 해독 (영어 빈도와 가까운 순)
$ ctfkit crack caesar "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj" -n 2
key                score  result
3                   0.62  The quick brown fox jumps over the lazy dog
9                   0.61  Nby kocwe vliqh zir dogjm ipyl nby futs xia

# 해시 종류 판별 후 사전 공격
$ ctfkit hash id 5f4dcc3b5aa765d61d8327deb882cf99
가능한 종류 (3): md5, md4, ntlm
$ ctfkit hash crack 5f4dcc3b5aa765d61d8327deb882cf99 -w words.txt
[+] 찾음: password  (md5, 3개 시도)

# 약한 RSA: 소인수가 가까운 n 을 분해해 평문 복구
$ ctfkit rsa decrypt -n 1208925852309707152975447 -e 65537 -c 298898839777870285982038
[+] 분해 성공: 1099511640127 * 1099511645161
m (hex) = 0x666c61677b7273617d
m (int) = 1889377532527110218109
m (bytes) = flag{rsa}
```

## 웹·JWT

```
# JWT 를 alg:none 으로 바꿔 admin 값을 변조한 토큰 생성
$ ctfkit jwt forge eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiZ3Vlc3QiLCJhZG1pbiI6ZmFsc2V9.7Mc4Ujc5fz2145BmF6Q2f-zwslS_RkT5Kn_2x6YxWxg --alg none --set admin=true
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiZ3Vlc3QiLCJhZG1pbiI6dHJ1ZX0.

# 브라우저에서 복사한 curl 명령을 그대로 재현 (쿠키 유지)
$ ctfkit web curl "curl -X POST -d 'user=admin' http://localhost:8000/login" --cookies jar.txt

# 파라미터 퍼징 (허용된 호스트에만, 속도 제한 내장)
$ ctfkit web fuzz "http://localhost:8000/?id=FUZZ" --words ids.txt --hide 404
```

## 바이너리

```
# 버퍼 오버플로 오프셋: 크래시 때 레지스터 값으로 역산
$ ctfkit pwn cyclic -l 0x61616166
20

$ ctfkit pwn checksec chall          # NX / PIE / Canary / RELRO
$ ctfkit rev info chall --sections   # 아키텍처, 섹션, 함수 심볼

# 풀이 스크립트 뼈대: 분석한 값(ARCH, PIE, CANARY, NX, RELRO)과 단서가 채워진 pwntools 스크립트
$ ctfkit template pwn chall --port 31337 > solve.py
$ ctfkit template rsa -n N -e 3 -c C > rsa.py     # 표준 라이브러리만으로 도는 풀이 (작은 e, 페르마)
```

## 서버가 필요한 문제

워게임 문제의 상당수는 서버에 접속해야 풀립니다. 보통 함께 주는 배포 파일(Dockerfile, docker-compose, xinetd, socat 스크립트)을
`start` 가 읽어 **포트·실행 명령·플래그 위치**를 적고, 같은 프로그램을 내 컴퓨터에 띄우는 명령을 첫 '다음' 으로 냅니다.

```
$ ctfkit start prob                 # chall(ELF) + chall.c + Dockerfile
...
서버: 이미지: ubuntu:22.04, 사용자 ctf
서버: 포트: 8080 (files/Dockerfile)
서버: 실행: `socat TCP-LISTEN:8080,reuseaddr,fork EXEC:./chall,stderr` (files/Dockerfile)
서버: 플래그 위치: /home/ctf/flag (files/Dockerfile)
서버: 로컬에서 띄우기: `ctfkit serve files/chall --port 8080` (127.0.0.1, 가짜 플래그, 주고받은 내용은 serve-log/ 에)
다음: serve files/chall --port 8080
```

`serve` 는 socat 처럼 접속마다 프로그램을 새로 띄우고 입출력을 소켓에 잇습니다. 원격 서버가 닫혔거나 횟수 제한이 있어도
풀이 스크립트를 로컬에서 먼저 맞춰 볼 수 있습니다.

```
$ ctfkit serve files/chall --port 8080
서버: 127.0.0.1:8080 → wsl -- stdbuf -o0 -e0 /mnt/c/.../prob/files/chall
가짜 플래그: DH{local_test_flag} → flag, flag.txt (끝나면 지움)
$ cat serve-log/210357-1.txt       # 접속 하나에서 오간 내용 (>>> 보낸 것, <<< 받은 것)
<<< name?
>>> kim
<<< hi kim
<<< DH{local_test_flag}
# 종료 코드 0
```

- **127.0.0.1 에만 엽니다.** 밖에서는 접속할 수 없습니다. 공격을 대신 하지 않고, 띄우고 기록만 합니다.
- 윈도우에서 리눅스 실행 파일(ELF)은 WSL 로 실행합니다. `.py` 서버는 지금 파이썬으로 실행합니다.
- 가짜 플래그는 프로그램 폴더에 `flag`·`flag.txt` 가 없을 때만 만들고 끝나면 지웁니다. `/flag` 같은 절대 경로는 Docker 로 띄워야 합니다.
- 웹 서버(Flask·Node 등)로 보이면 `serve` 대신 `docker compose up --build` 를 안내합니다.

## 풀이 과정을 요청·응답 그림으로 보기

서버 문제는 "무엇을 보냈고 무엇이 돌아왔나" 가 풀이의 전부입니다. `ctfkit replay` 는 AI 에이전트의 기록(명령·결과)과
서버와 주고받은 바이트 기록을 시간으로 합쳐 **에이전트 | 로컬 | 서버** 세 칸의 시퀀스 다이어그램(HTML 한 파일)으로 그립니다.

![nc 덧셈 퀴즈를 푸는 에이전트의 요청·응답 (▶ 재생 장면)](replay-nc-quiz-B.gif)

> 실제 실행 기록입니다 (모의 문제 nc-quiz: 덧셈 30문제를 연달아 맞히면 플래그, 조건 B). 에이전트는 먼저 빈 입력으로 접속해 보고(2.1~2.2 `wrong`),
> 스크립트를 써서 두 번째 접속에서 30문제를 주고받아 플래그를 받았습니다. 가운데 55개는 접혀 있고, 줄을 누르면 원문과 hex 가 펼쳐집니다.
> 직접 열어 보기: [조건 A](replay-nc-quiz-A.html) · [조건 B](replay-nc-quiz-B.html) (내려받아 브라우저로)

맨 위 그림은 **세 칸 사이에 무엇이 몇 번, 얼마나 오갔는지**를 한눈에 보여 줍니다(화살표 굵기 = 오간 양, 깃발 = 플래그가 나온 곳).
아래 화살표에는 종류 아이콘(명령·파일·HTTP 요청·보낸 줄·받은 응답·결과·오류·플래그)이 붙고, **▶ 재생** 을 누르면 단계가 차례로
나타나며 점이 화살표를 따라 움직입니다. 그림은 모두 HTML 안에 직접 그린 SVG 라 인터넷 연결 없이 열립니다.
위 GIF 는 그 재생 장면을 `python bench/replay_gif.py docs/replay-nc-quiz-B.html docs/replay-nc-quiz-B.gif` 로 찍은 것입니다 (정지 화면: [PNG](replay-nc-quiz-B.png)).

```bash
ctfkit relay ctf.example.com:1337 --port 31338     # 원격 서버 앞의 기록 중계기: 주소만 127.0.0.1:31338 로 바꿔 접속
ctfkit serve chall                                 # 로컬 서버는 serve-log/wire.jsonl 에 같은 기록이 남음
ctfkit replay stream.jsonl --wire wire.jsonl       # 에이전트 기록 + 통신 기록 → replay.html
ctfkit replay --wire serve-log/wire.jsonl          # 사람이 nc·curl 로 푼 것도 (통신 칸만)
```

- **바이트를 바꾸지 않고 그대로 기록합니다** (`wire.jsonl`: 시각·접속 번호·방향·base64). HTTP 는 요청 줄(`GET /login?…`)과
  상태 줄(`200 OK`)로, nc 는 첫 줄로, 바이너리는 hex 로 화살표 위에 적습니다. https 는 암호화된 채로 지나가 내용은 볼 수 없습니다.
- 통신 기록 없이 에이전트 기록만 있으면 `curl` 명령과 출력에서 요청·응답을 **추정해 점선으로** 그리고, 추정이라고 적습니다.
- 명령 하나가 실행되는 동안 오간 통신은 그 명령 아래(번호 `3.1`, `3.2` …)에 들어갑니다. 반복 요청은 접고, 플래그 형식이 보이면 ★.
- 에이전트 기록은 Claude Code 의 `--output-format stream-json` 출력이나 세션 기록(`~/.claude/projects/…/*.jsonl`)을 읽습니다.
  그림의 홈 폴더 경로와 계정 이름은 `~`·`user` 로 바꿔, 남에게 보여 줘도 내 컴퓨터 계정이 나가지 않습니다.
- 에이전트 벤치(`bench/agent.py`)는 서버 문제를 이 중계기 뒤에 띄우고, 실행마다 `replay.html` 을 만듭니다.
- **한계:** 모의 서버 문제 둘 중 웹 SQL 인젝션 문제(web-login)는 에이전트 실행이 모델의 안전 분류기에 막혀 그림이 없습니다.
  그림은 nc 덧셈 퀴즈 한 문제 × 조건 A/B 각 1회뿐이라 비용 비교에는 쓰지 않습니다.

## 예전에 본 문제와 닮았을 때

CTF 문제는 같은 뼈대에 한두 줄만 바꿔 다시 나오는 일이 많습니다. `start` 는 소스를 볼 때마다 **변수 이름·숫자·문자열을 지운 모양**의
지문을 이 컴퓨터에 기록하고(`~/.ctfkit/history.jsonl`, 플래그는 적지 않음), 닮은 예전 문제가 있으면 **달라진 줄**과 함께 알려 줍니다.

```
$ ctfkit start two                  # 예전에 풀었던 RSA 문제에서 q 를 만드는 줄만 바꾼 문제
...
닮은 문제: files/chall.py ↔ files/chall.py (79% 닮음, 2026-12-04 20:52) — 못 찾음 · ~/ctf/one
  달라진 줄 L2: from gmpy2 import next_prime
  달라진 줄 L8: q = next_prime(p)
```

'닮음' 은 구조가 닮았다는 뜻이지 같은 약점이라는 뜻이 아닙니다. 그래서 점수만 보여 주지 않고 **달라진 줄**, 곧 출제자가 바꿨을
가능성이 큰 곳을 보여 줍니다. 예전에 푼 문제를 직접 넣을 수도 있습니다: `ctfkit similar old/chall.py --add --note "페르마"`.

## 연습 문제 만들기 (출제 모드)

```
$ ctfkit make rsa --seed 7          # 약점을 숨긴 무작위 문제 (시드를 빼면 매번 다른 문제)
문제를 만들었습니다: practice-random-7  (chall.py · output.txt)
약점: 숨김 - 소스를 보고 맞혀 보세요
정답: practice-random-7-정답.md  (풀기 전에 열지 마세요)
$ ctfkit make rsa --list            # fermat, small-e, wiener, small-factor, shared-prime, none
$ ctfkit make aes --weak padding-oracle   # 서버 문제 → ctfkit serve <폴더>/chall.py 로 띄워 접속해 푼다 (pycryptodome 필요)
```

같은 약점이라도 소스 모양(소수를 만드는 방법, e 를 적는 방법, 쓸모없는 코드)이 매번 다릅니다. 정답 파일은 문제 폴더 **밖**에 둡니다.
안에 두면 `start` 가 정답 파일에서 플래그를 "찾아" 버리기 때문입니다(만들면서 실제로 겪었습니다).

만든 문제는 ["본 적 있는 문제"](#예전에-본-문제와-닮았을-때) 기록에도 남습니다. 연습한 문제와 구조가 닮은 실제 문제를 `start` 하면 이렇게 이어집니다
(시드 11 로 연습, 시드 99 로 만든 문제를 '실제 문제' 로):

```
닮은 문제: files/chall.py ↔ chall.py (100% 닮음, 2026-12-04 22:16) — 연습 문제 (RSA, 비너 (작은 d) · 정답 …/prac-정답.md) · 메모: ctfkit make rsa 시드 11
```

약점을 숨겨 만든 문제는 기록에도 약점을 적지 않습니다. 적으면 그 문제를 `start` 할 때 닮음 100% 로 답이 보이기 때문입니다.


## 그래픽 화면

명령어를 외우지 않아도 되도록 Tkinter 화면을 제공합니다. 추가 설치 없이 실행됩니다
(Linux 에서 Tkinter 가 없으면 `python3-tk` 패키지를 설치하세요).

```bash
ctfkit ui
```

![ctfkit 그래픽 화면](ui.png)

- **처음이라면 예시 채우기.** 글자를 입력받는 화면마다 바로 실행되는 예시가 들어 있습니다.
- **필수 항목만 먼저 보입니다.** 명령은 분야별로 묶여 있고, 자주 쓰지 않는 옵션은 "옵션 더 보기" 로 접혀 있습니다.
- **빠뜨린 항목을 알려 줍니다.** 실행 버튼 옆에 무엇이 빠졌는지 표시하고, 그 입력 칸을 붉게 강조해 커서를 옮깁니다.
- **플래그를 따로 보여 줍니다.** 결과에서 플래그를 찾으면 결과 위에 크게 표시하고 한 번에 복사합니다.
- **결과는 화면마다 따로 보관합니다.** 다른 도구를 보다가 돌아와도 결과가 그대로 있고,
  "다른 도구로 보내기" 로 결과를 다음 도구의 입력에 바로 넣을 수 있습니다.
- **같은 동작의 CLI 명령을 함께 보여 줍니다.** 복사해서 터미널이나 스크립트에 그대로 쓸 수 있습니다.
- 항목 이름에 마우스를 올리면 기본값과 입력 형식 설명이 뜹니다.
- 단축키: `Ctrl+Enter` 실행, `Esc` 중지, `Ctrl+L` 지우기.
- 작업은 별도 프로세스에서 돌아가므로 퍼징처럼 오래 걸려도 화면이 멈추지 않습니다.

화면은 CLI 의 argparse 정의에서 자동으로 만들어집니다. 명령이나 옵션을 추가하면 화면에도 바로 나타납니다.
