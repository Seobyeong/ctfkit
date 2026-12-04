# ctfkit 사용법 (치트시트)

문제를 풀 때 바로 보고 쓰는 요약. 각 명령의 전체 옵션은 `ctfkit <명령> -h`.

> 입력은 대부분 **인자 / `-f 파일` / stdin(`-` 또는 생략)** 세 가지로 받는다.
> 한글 출력이 깨지는 콘솔이면 `set PYTHONIOENCODING=utf-8`(PowerShell: `$env:PYTHONIOENCODING='utf-8'`).

> **공통 옵션 / 출력 규칙:** stdout 은 최종 답, stderr 는 진행·안내다. `ctfkit -q <명령>` 으로 안내와
> 머리글을 끄고 답만 얻는다(AI·파이프 전달용). 대량 출력(`forensic strings`·`pcap`)은 기본 200줄까지만
> 나오며, `--grep REGEX` 로 맞는 줄만, `--limit N` 으로 N 줄까지(0 이면 전체) 거른다.
>
> | `-q` 를 줬을 때 | 출력 |
> | --- | --- |
> | `auto` | 플래그 한 줄 (못 찾으면 후보의 최종 결과만) |
> | `crack` | 머리글·점수 없이 `키<탭>결과` |
> | `rsa decrypt`·`wiener` | 평문 한 줄 (글자로 안 읽히면 정수) |
> | `hash crack`·`jwt crack` | 찾은 단어만 |
> | `hash id` | 종류 이름만 |
> | `jwt decode` | 헤더, 페이로드를 들여쓰기 없는 JSON 두 줄로 |
> | `forensic carve` | `오프셋 형식` |
> | `forensic zip`·`exif`·`lsb` | 머리글 없이 항목만 |
>
> 출력이 상한에 걸려 잘리면 `-q` 여도 stderr 에 `... +N` 으로 알린다.
>
> **종료 코드:** `0` 찾음(정상) / `1` 못 찾음(플래그 없음, 사전에 없음 등) / `2` 오류(잘못된 입력·없는 파일·사용법 오류).
> 스크립트나 에이전트는 출력을 읽지 않고도 `1` 과 `2` 를 구분할 수 있다.

## 0. guide — 어떤 명령을 쓸지 모를 때

```bash
ctfkit guide                            # "받은 것 → 쓸 명령" 을 한 화면으로 (약 370 토큰)
```
AI 에이전트에게 ctfkit 을 쓰게 할 때는 먼저 이 명령을 한 번 실행하게 하면 된다. `-h` 를 여러 번 읽는 것보다
호출 수와 읽는 양이 훨씬 적다. 세부 옵션이 필요할 때만 `ctfkit <명령> -h` 를 읽는다.

---

## 1. codec — 인코딩/디코딩

```bash
ctfkit codec list                       # 변환 목록 ([key] 표시는 키 필요)
ctfkit codec decode b64 "ZmxhZw=="      # 디코드
ctfkit codec encode hex "flag"          # 인코드
ctfkit codec decode xor -k 0x42 "..."   # 키 필요한 변환: -k
ctfkit codec decode caesar -k 3 "Fdhvdu"
ctfkit codec decode vigenere -k KEY "..."
ctfkit codec decode b64 -f dump.txt     # 파일 입력
echo "ZmxhZw==" | ctfkit codec decode b64   # stdin
```

변환 이름 (26종, `[key]` 는 키 필요):

| 분류 | 이름 |
| --- | --- |
| 진법·바이트 표기 | `base64/b64`(URL-safe 도 받음), `base58/b58`, `base32/b32`, `base85/b85`, `ascii85/a85`, `hex/base16`, `binary/bin`, `decimal/dec`, `octal/oct` |
| 글자 이스케이프 | `url/percent`, `html/entity`, `escape/unicode`(`\uXXXX`·`\xNN`), `qp/quoted-printable` |
| 치환·전치 | `rot13`, `rot47`, `atbash`, `reverse/rev`, `caesar`[key], `railfence/rail`[key], `vigenere/vig`[key] |
| 기타 | `morse`, `a1z26`, `gzip`, `zlib`, `xor`[key] |

`morse` 와 `a1z26` 은 대소문자와 기호를 잃는다. `gzip`·`zlib` 은 디코드가 압축 풀기다.
> `base85`/`ascii85` 는 거의 모든 입력이 "그럴듯하게" 풀려 `auto` 를 오염시키므로 자동 탐색에선
> 빠진다. 필요하면 `codec` 으로 직접 지정해 쓴다.

## 진법 변환 — base

```bash
ctfkit base 255                 # 2/8/10/16 진수로 한 번에 보기
ctfkit base 0xff --to 2         # 16진수 -> 2진수 (11111111)
ctfkit base 777 --from 8 --to 10   # 8진수 777 -> 10진수 (511)
```
입력은 `0x`/`0o`/`0b` 접두사를 자동 인식한다. `--from` 으로 진법을 못 박을 수 있다(2~36).

## 2. auto — 여러 겹 자동 해독

```bash
ctfkit auto "NjY2YzYxNjc3YjY4Njk3ZA=="  # 자동 추정, 플래그까지 경로 출력
ctfkit auto -f blob.txt
ctfkit auto "..." --flag 'myctf\{.*?\}' # 플래그 형식 지정
ctfkit auto "..." -d 8 -b 50            # 깊이·빔 너비 늘리기(안 풀릴 때)
ctfkit auto "..." -n 5                  # 플래그 없을 때 후보 5개 보기
```
- 위 표의 변환을 조건에 맞는 것만 골라 시도한다 (예: 2진수는 0·1·공백만 있을 때, 레일 펜스는 `{` `}` 가 있을 때).
- 가짜 플래그를 막는 규칙이 있다: 글자 입력에 곧바로 XOR 을 시도하지 않고, 글자 암호(시저·레일 펜스·뒤집기 등)는
  한 경로에서 두 번까지만 푼다. 그래서 못 푸는 경우는 `codec`·`crack` 으로 직접 지정한다.
- 입력에 이미 플래그가 있으면 변환하지 않고 그대로 답으로 낸다.

## 3. crack — 키 없이 고전 암호 해독

```bash
ctfkit crack caesar "Fdhvdu flskhu"     # 시저: 25개 중 best
ctfkit crack vigenere -f cipher.txt     # 비즈네르: 키 길이·키 추정
ctfkit crack xor "..."                  # 반복키 XOR 추정 (1·다중 바이트)
ctfkit crack xor -f cipher.bin          # 접두사 없이도 다중 바이트 키 복구
ctfkit crack railfence "D{lgHfa}"       # 레일 펜스: 레일 수 추정
ctfkit crack vigenere "..." -n 10        # 후보 더 보기
```
> 비즈네르는 열별 빈도분석으로 시드 키를 잡은 뒤 영어 바이그램 점수로 언덕 오르기(hill climbing)를
> 해 다듬는다. ~75바이트 안팎까지 키를 1순위로 복구한다. 더 짧거나(키가 길면) 키 일부가 틀릴 수 있다.
>
> XOR 은 플래그 접두사(알려진 평문)가 있으면 바로 키를 구하고, 없으면 해밍 거리로 키 길이를 추정해
> 다중 바이트 반복 키도 복구한다. 데이터가 길수록 더 긴 키까지 복구된다(~500바이트에 10바이트 키).

## 4. hash — 해시 판별·공격·계산

```bash
ctfkit hash id 5f4dcc3b5aa765d61d8327deb882cf99   # 종류 추정
ctfkit hash sum sha256 flag                        # 해시 계산
ctfkit hash sum md5 -f file.bin
ctfkit hash crack <해시> -w rockyou.txt            # 사전 공격(종류 자동 추정)
ctfkit hash crack <해시> -w words.txt -a sha1      # 알고리즘 지정
ctfkit hash hmac sha256 -k secret "message"        # HMAC (-k 0x.. 면 16진수 키)
```

## 4-9. start — 문제 파일을 받으면 먼저

```bash
ctfkit start chall.zip                  # 작업 폴더 chall/ 을 만들고, 풀고, 분석하고, 노트에 적는다
ctfkit start chall.zip --name web-100   # 작업 폴더 이름 지정
ctfkit start ./downloads/               # 폴더 통째로 (구조를 유지해 복사)
ctfkit start chall.zip --root ~/ctf     # 작업 폴더를 만들 위치
ctfkit start chall.zip --depth 7        # 압축 안의 압축을 7단계까지 (기본 5)
ctfkit -q start chall.zip               # 플래그를 찾았으면 플래그만
```

커널·VM 문제처럼 큰 문제를 위해: 압축 항목은 하나에 256MB 까지 푼다 (50MB 넘는 파일은 풀기만 하고 내용 분석은 하지 않는다).
이름으로 확실한 실행 환경(`qemu-system-*`, 커널 `Image`·`bzImage`·`uImage`, UEFI `*.fd`, qemu 패키지)은 분석·제안하지 않고 한 줄로 묶고,
빌드·배포 설정(Dockerfile, `*.config` 등)에서는 값을 모으지 않는다. 패치 파일(`*.patch`, `diff --git`)은 AGENTS.md 맨 앞에 둔다.
rootfs(cpio)는 풀되 배포판 경로(lib·usr·bin·etc)는 개수만 적고, 그 밖의 파일과 커널 트리 밖의 모듈(.ko)만 분석하며 시작 스크립트 이름을 적는다.
내용이 같은 파일은 한 번만 분석하고, 윈도우에서 경로가 260자에 가까워지면 `x/<해시>/` 에 푼다.

플래그를 못 찾았으면 2000바이트 이하 글자 파일(값 파일 제외)의 원문을 AGENTS.md 끝에 넣는다. 에이전트가 원본을 다시 여는 왕복을 줄인다.

AI 에이전트의 셸(Claude Code 의 `CLAUDECODE`, 그 밖의 `AI_AGENT` 환경 변수)에서 실행하면 사람용 파일 목록 대신 `AGENTS.md` 내용을
바로 출력한다. 에이전트가 출력을 읽고 AGENTS.md 를 또 여는 왕복을 줄이려는 것이다. `CTFKIT_AGENT=0` 이면 사람용, `=1` 이면 에이전트용.
AGENTS.md 의 "실행 환경" 절에는 헛걸음하기 쉬운 것만 적는다 (python3 가 없음, 콘솔 인코딩이 UTF-8 이 아님, strings 등이 없음).

만들어지는 폴더:

```
chall/
├── files/            # 원본 복사본 (건드리지 않는다)
├── extracted/        # 풀린 파일. 안쪽 압축은 바로 옆의 이름.d/ 에 풀린다
├── notes.md          # 풀이 노트 틀 + 자동 분석 결과 (파일 표, 찾은 플래그, 다음에 해 볼 명령)
├── commands.log      # 실행한 명령 기록
├── AGENTS.md         # AI 에이전트용 요약: 소스의 사실·제외된 공격·이미 시도한 것·후보 (v0.31)
├── CLAUDE.md         # "@AGENTS.md" 한 줄. Claude Code 가 이 폴더에서 AGENTS.md 를 알아서 읽는다
├── values.json       # 글자 파일의 '이름 = 정수' 값 (있을 때만). 출처는 "_from" 에
└── ai/               # 의미 없는 부분만 줄인 소스 (줄일 것이 있을 때만). [L시작-L끝 생략] 은 원본 줄 번호
```

- 푸는 압축: zip, tar, tar.gz/bz2/xz, gzip. 확장자가 아니라 내용으로 판별한다.
- 모든 파일에 아래 `triage` 분석을 돌린다. 글자 파일은 `auto` 로 해독도 시도한다.
- **풀지 않는 것:** 폴더 밖을 가리키는 경로(`../`, 절대 경로), 50MB 를 넘게 풀리는 항목, 전체 200MB 를 넘는 분량,
  500개를 넘는 항목, 링크·장치 파일, 암호 걸린 항목. 건너뛴 이유는 요약에 나온다.
- 같은 이름의 작업 폴더가 이미 있으면 덮어쓰지 않고 멈춘다. `--name` 으로 다른 이름을 준다.
- 설치된 외부 도구를 함께 돌린다(아래 `doctor`). 없어서 돌리지 못한 도구는 노트에 적는다. `--no-external` 로 끈다.
- 종료 코드: 플래그를 찾았으면 0, 못 찾았으면 1.
- 값 파일에 n·c 가 있으면(e 는 파일이나 소스에서) 작은 e, 작은 소인수(2^16 미만), 페르마 2^16회, 비너, 다른 n 과의 공통 소인수를
  직접 해 본다. 풀리면 `플래그: ... [values.json · RSA 페르마]` 로 끝나고, 아니면 무엇을 해 봤는지 `시도:` 줄과 AGENTS.md 에 적는다.
  factordb 같은 네트워크 조회는 하지 않는다.

## 4-10. brief — AI 에이전트용 요약 (파일 하나)

```bash
ctfkit brief chal.py           # 사실 / 제외 / 후보 한 줄씩 (파이썬 소스만 판정)
ctfkit brief chal.py --code    # 의미 없는 부분만 줄인 소스
ctfkit brief output.txt        # '이름 = 정수' 값, n·c 가 있으면 가벼운 RSA 공격 결과
```
- **제외**는 공격의 전제 조건이 코드상 거짓일 때만 낸다: 작은 e(e ≥ 65537), 비너(e 가 작은 상수), 페르마(소수를 각각 따로 뽑음),
  작은 소인수(소수 64비트 이상), 패딩 오라클·CBC 비트 플립(decrypt 호출이나 입력이 없음, CBC 가 아님), ECB 한 바이트씩(ECB 가 아님,
  암호화 오라클 없음), 키 전수 조사(키가 os.urandom 8바이트 이상), 난수 예측(random 모듈 없이 운영체제 난수만), nc 접속(입력 없음).
- 값을 두 번 넣었거나(`e = 65537` 뒤에 `e = 3`), 모드를 변수로 넘기거나, 소수를 직접 찾는 코드(`isPrime` 반복)가 있으면 판단하지 않는다.
- **후보**는 전제 조건이 보인다는 뜻일 뿐 정답이라는 뜻이 아니다 (`next_prime(p)` → 페르마, `e = 3` → 작은 e, CBC 복호화 + 입력 → 비트 플립).
- `--code` 가 줄이는 것: AES 표준 S-box·역 S-box(정의대로 계산해 비교), 원소 32개 이상의 상수 표, 200자 이상의 hex·base64·그림 글자,
  글자만 찍는 print 3개 이상, 어디서도 부르지 않는 최상위 함수, 숫자만 늘어선 줄(C 배열 등).
  남기는 것: 로직, 표준과 다른 0~255 순열(직접 만든 S-box), 문장, 독스트링, 주석. getattr·eval·exec·pickle 이 보이면 함수는 줄이지 않는다.
- 종료 코드: 판정·값이 있으면 0, 없으면 1.

## 4-11. serve — 서버 문제를 내 컴퓨터에 띄우기

```bash
ctfkit serve chall --port 1337            # 접속마다 ./chall 실행 (윈도우의 ELF 는 WSL 로)
ctfkit serve prob.py --port 1337          # input/print 로 대화하는 파이썬 서버
ctfkit serve chall --flag 'DH{test}' --once   # 가짜 플래그를 정하고, 접속 한 번만 받고 끝냄
```
- 127.0.0.1 에만 연다. 주고받은 내용은 `serve-log/<시각>-<번호>.txt` 에 `>>>`(보낸 것)·`<<<`(받은 것)으로 남는다.
- 가짜 플래그(기본 `DH{local_test_flag}`)는 프로그램 폴더에 `flag`·`flag.txt` 가 없을 때만 만들고 끝나면 지운다.
- `start` 는 Dockerfile·docker-compose·xinetd·socat 스크립트를 읽어 포트·실행 명령·플래그 위치를 적고, 이 명령을 '다음' 첫 줄로 낸다.
  배포 파일이 없어도 입력을 받는 파이썬 소스면 `serve <소스>` 를 낸다.
  웹 서버(Flask·Node 등)로 보이면 `docker compose up --build` 를 안내한다.

## 4-11-1. relay · replay — 주고받은 내용을 기록하고 그림으로

```bash
ctfkit relay host:1337 --port 31338 --out wire.jsonl   # 127.0.0.1:31338 → host:1337, 바이트를 그대로 기록
ctfkit replay RUN_DIR                                  # 폴더 안 stream.jsonl(에이전트)·wire.jsonl(통신) → replay.html
ctfkit replay stream.jsonl --wire wire.jsonl --out x.html --title "문제 이름"
ctfkit replay --wire serve-log/wire.jsonl              # 통신 기록만
```
- `wire.jsonl` 한 줄 = 사건 하나: `{"t": 유닉스 초, "conn": 접속 번호, "ev": open|send|recv|close|error, "b64": 바이트}`.
  send 는 풀이자 → 서버, recv 는 서버 → 풀이자. `serve` 도 `serve-log/wire.jsonl` 에 같은 형식으로 남긴다.
- 그림: 세 칸(에이전트 | 로컬 | 서버). 도구 호출(파란 화살표) 아래에 그 사이에 오간 통신(주황)을 번호와 함께, 결과(회색)는 다시 에이전트로.
  누르면 원문·hex. 한 명령의 통신이 8개를 넘으면 앞 4개·뒤 2개만 두고 접는다. 플래그 형식은 ★.
- 통신 기록이 없을 때 `curl` 명령은 메서드·경로·헤더·본문을 명령에서, 응답을 출력에서 추정해 점선으로 그린다.
- 홈 폴더 경로와 계정 이름은 `~`·`user` 로 바꿔 적는다.
- 맨 위 요약 흐름도: 에이전트·로컬·서버 그림 사이에 명령/결과/요청/응답 횟수와 바이트(굵기는 로그 비례), 플래그가 나온 쪽에 깃발.
  화살표마다 종류 아이콘, `▶ 재생` 은 단계를 차례로 보이며 점이 화살표를 따라 움직인다. 모두 HTML 안의 SVG·CSS·JS.

## 4-12. similar — 이 문제 본 적 있음

```bash
ctfkit similar chall.py                          # 닮은 예전 문제와 달라진 줄
ctfkit similar old/chall.py --add --note "페르마"   # 예전에 푼 문제를 기록에 더함
```
- 지문: 주석을 지우고 변수 이름·숫자·문자열을 종류만 남긴 토큰 4개씩의 해시. 닮음 = 자카드 유사도, 60% 이상만 보여 준다.
- 기록: `~/.ctfkit/history.jsonl` (`CTFKIT_HISTORY` 로 바꿈, `none` 이면 끔). 플래그는 적지 않는다. `start` 가 소스마다 자동으로 찾고 기록한다.
- 달라진 줄: 이름·숫자만 바꾼 줄은 같은 줄로 보고, 구조가 바뀐 줄만 보여 준다 (예전 파일이 지워졌으면 생략).

## 4-13. make — 출제 모드 (연습 문제)

```bash
ctfkit make rsa                     # 약점을 숨긴 무작위 RSA 문제 → practice-random-<시드>/
ctfkit make rsa --weak wiener       # 약점 지정: fermat, small-e, wiener, small-factor, shared-prime, none
ctfkit make rsa --list
ctfkit make aes --weak ecb-oracle   # 서버 문제: ecb-oracle, padding-oracle, cbc-flip (pycryptodome 필요)
ctfkit serve practice-ecb-oracle-<시드>/chall.py --flag '<정답 파일의 플래그>'   # 띄워서 접속해 푼다
```
- 폴더에는 `chall.py`·`output.txt`(RSA) 또는 `chall.py`(AES 서버 문제)만, 정답은 폴더 옆 `<폴더>-정답.md` (안에 두면 `start` 가 정답 파일에서 플래그를 찾는다).
- AES 문제 3종 × 입력 방식 2가지(input, sys.stdin)는 만들고 → `serve` 로 띄우고 → 실제 공격(ECB 한 바이트씩, 패딩 오라클, IV 비트 플립)으로
  풀리는 것을 확인했다.
- 같은 생성기로 `python bench/soundness.py` 가 '제외' 판단의 건전성을 검사한다.
- 만든 문제는 `similar` 기록(CTFKIT_HISTORY)에 '연습 문제' 로 남는다. 닮은 실제 문제를 `start` 하면 닮은 문제로 뜬다. 약점을 숨긴 문제는 기록에도 약점을 적지 않는다.

## 5-0. triage — 파일을 받으면 먼저

```bash
ctfkit triage chall.png                 # 형식·플래그·숨은 파일·ZIP 내용·EXIF·보호 기법을 한 번에
ctfkit -q triage chall.png              # 플래그를 찾았으면 플래그만
ctfkit triage chall.bin --flag 'myctf\{.*?\}'   # 플래그 형식 지정
ctfkit triage chall.png --json          # {"flags":[{"flag":..,"where":..}],"info":{..}} 한 줄
```
- 아래 `forensic`·`pwn checksec` 을 하나씩 실행하는 대신 한 번에 돌려 요약한다.
- ZIP(파일 뒤에 붙은 것 포함)은 항목을 풀어서 플래그를 찾는다. 항목이나 파일 본문이 짧은 글자 데이터면
  `auto` 엔진으로 디코딩도 시도하고, 찾은 경로를 `[ZIP:memo.txt (base64→hex)]` 처럼 보여 준다.
- 플래그를 못 찾으면 `다음:` 줄에 형식에 맞는 다음 명령을 알려 주고, 종료 코드 1 로 끝난다(요약은 그대로 나온다).
- 상한: ZIP 항목 50개, 항목당 1MB, 디코딩 시도는 4KB 이하 글자 데이터만. 암호가 걸린 항목은 개수만 알린다.
- 외부 도구가 설치돼 있으면 함께 돌리고 결과에 도구 이름을 붙인다: `형식(file)`, `exiftool`, `binwalk`, `zsteg`,
  `보호 기법(checksec)`, `프로토콜(tshark)`, 플래그 위치 `[strings -el (UTF-16)]`. 글자 파일에는 돌리지 않는다.
- 도구마다 시간 제한 10초, 출력 상한 1MB. 멈추거나 출력이 끝없는 도구는 끊고 그때까지의 출력만 쓴다.
- `--no-external` 또는 환경 변수 `CTFKIT_NO_EXTERNAL=1` 이면 내장 분석만 한다 (v0.26 과 같은 결과).

## 5-1. doctor — 외부 도구 설치 상태

```bash
ctfkit doctor      # [O] 설치됨(경로) / [ ] 없음 → 없으면 무엇으로 대신하는지. Pillow·capstone 도 함께
```
- 리눅스(WSL): `sudo apt install binutils file libimage-exiftool-perl binwalk tshark checksec && sudo gem install zsteg`
- 윈도에서 `.bat`·`.cmd` 로 설치된 도구에는 `& | < > ^ % ! "` 가 든 파일 이름을 넘기지 않는다(cmd.exe 가 명령으로 해석하므로).

## 5. forensic — 파일 분석

```bash
ctfkit forensic meta  file.png          # 형식·크기·플래그 한눈에 (먼저 이거부터)
ctfkit forensic id    file.bin          # 매직 바이트로 형식 판별
ctfkit forensic strings file -n 6       # 길이 6 이상 문자열
ctfkit forensic strings file --offset   # 오프셋도 같이
ctfkit forensic strings file --grep "DH\{"  # 플래그 후보만 (토큰 절약)
ctfkit forensic strings file --limit 50     # 앞 50줄만 (나머지 개수는 stderr 안내)
ctfkit forensic carve stego.png         # 뒤에 숨겨 붙인 파일 탐지
ctfkit forensic carve stego.png --dump out.zip   # 첫 숨은 파일 추출
ctfkit forensic exif  photo.jpg         # EXIF/TIFF 메타데이터 (Author/Comment/GPS 등)
ctfkit forensic zip   archive.zip       # ZIP 안 파일 목록 (뒤에 붙은 ZIP 도 읽음)
ctfkit forensic pcap  capture.pcap      # 패킷 페이로드에서 문자열 추출
ctfkit forensic lsb  stego.png          # LSB 추출 (저장소에서 pip install ".[image]")
ctfkit forensic lsb  stego.png -b 2 -c r   # 하위 2비트, R 채널만
ctfkit forensic disk Image.E01 -o out  # 디스크 이미지: E01 → 원본 디스크 → NTFS 파일·지운 파일(_deleted/)·ADS(이름~스트림)·미할당 덩어리(_unallocated/)
```
> 추천 순서: `meta` → `strings`로 플래그 훑기 → `exif`로 메타데이터 → `carve`/`zip`으로 첨부 파일 → `lsb`.
> `exif`·`zip`·`pcap` 은 외부 의존성 없이 동작한다(파싱을 직접 구현). pcap 은 classic pcap 만 지원(pcapng 미지원).

## 6. web — HTTP 요청 (allowlist·속도 제한)

```bash
ctfkit web send http://localhost:8000/
ctfkit web send http://host/login -X POST -d 'user=admin&pw=1' -H 'X-A: 1'
ctfkit web send http://host/ --cookies jar.txt --show-headers   # 쿠키 유지+헤더
ctfkit web curl "curl -X POST -d 'a=1' http://host/x"           # curl 그대로 재현
ctfkit web fuzz "http://host/?id=FUZZ" -w ids.txt --hide 404    # 퍼징
ctfkit web fuzz "http://host/" -X POST -d 'pw=FUZZ' -w pw.txt --delay 0.3 --max 500
ctfkit web fuzz "http://host/" -d 'pw=FUZZ' -w pw.txt --match 'FLAG'   # 본문에 FLAG 있는 응답만
ctfkit web oracle "http://host/" -d 'locker_num=FUZZ' --fail 'Wrong!'  # 접두사 오라클 자동 복구
ctfkit web padding-oracle "http://host/dec?e_data=FUZZ&token=x&sig=x" \
  --cipher <base64암호문> --bad 'ValueError' --iv 00000000000000000000000000000000
ctfkit web diff "http://host/?id=1" "http://host/?id=2"   # 두 응답 상태·길이·본문 비교
```
- `FUZZ` 자리를 워드리스트로 치환. URL·본문 양쪽에 사용 가능.
- allowlist 밖 호스트는 차단. 허용하려면 `--allow host` (`.example.com` 처럼 접미사 가능).
- `--delay`(기본 0.5s)·`--max`(기본 200) 로 속도·총량 제한. **학습 목적·허가된 대상만.**
- `fuzz --match REGEX` / `--fail REGEX`: 상태코드가 아니라 **응답 본문**으로 결과를 걸러서 보여준다.
- `oracle`: `secret[0:len(guess)] == guess` 처럼 **입력 길이만큼만 비교**하는 취약점을, 한 글자씩
  (복구한 접두사 + charset 글자) 를 보내며 자동 복구한다. `--success`/`--fail` 정규식으로 "맞은 접두사"를
  판별하고, 복구한 값은 stdout 으로 출력한다 (`--charset` 기본: 소문자+숫자, `--max-length` 기본 32).
  36⁴≈168만 가지를 **36×4 번**으로 줄인다.
- `diff`: 두 URL 에 같은 메서드·헤더·본문으로 요청해 **상태코드·본문 길이·본문(라인 단위 diff)** 을 비교한다.
  파라미터 하나 바꿨을 때 응답이 어떻게 달라지는지(인젝션·권한 차이 등) 빠르게 본다.
- `padding-oracle`: CBC/PKCS7 **패딩 오라클**로 키 없이 암호문을 복호화한다. `--bad`(패딩 틀림) 또는
  `--ok`(패딩 맞음) 정규식으로 서버 응답을 판별하고, 블록 단위로 평문을 복원해 stdout 으로 출력한다.
  `--iv`(hex) 를 주면 첫 블록까지 복원(없으면 0 으로 가정). 요청이 많으므로 **허가된 대상만**.

## 7. crypto — 블록 암호 바이트 조작 (키 불필요)

```bash
ctfkit crypto cbc-flip --cipher <b64> --offset 16 --known 'user' --desired 'admn'  # CBC 비트플립
ctfkit crypto cbc-flip --cipher <b64> --offset 0 --known 'a' --desired 'b' --iv 00..00  # 첫 블록은 IV 조작
ctfkit crypto pkcs7-pad 48656c6c6f --block 16     # hex -> 패딩된 hex
ctfkit crypto pkcs7-unpad <hex> --block 16        # 패딩 떼기 (유효하지 않으면 오류)
```
- `cbc-flip`: 평문 `offset` 위치를 `known`→`desired` 로 바꾸려고 **이전 블록(또는 IV)** 바이트를 XOR 조작한다.
  바뀐 이전 블록의 평문은 깨지므로, 보통 버려도 되는 블록(IV 등)을 대상으로 쓴다.
- 표준 라이브러리만 사용한다. 키/IV 를 알 때의 AES 직접 암복호화는 포함하지 않는다.

## 7-2. rsa — 약한 RSA 공격 (로컬 계산)

```bash
ctfkit rsa factor <n>                                   # n 소인수분해(페르마/폴라드로/시험)
ctfkit rsa decrypt -n <n> -e <e> -c <c>                 # n 분해 → d 계산 → 평문 복구
ctfkit rsa decrypt -n <n> -e <e> -c <c> -p <p> -q <q>   # p,q 를 알면 분해 생략
ctfkit rsa wiener -n <n> -e <e> -c <c>                  # 작은 개인 지수 d 복구(연분수)
ctfkit rsa common-modulus -n <n> --e1 <e1> --c1 <c1> --e2 <e2> --c2 <c2>  # 같은 n·서로소 e
```
- 숫자는 10진수 또는 `0x..` 로 준다. 평문은 정수·16진수·바이트로 보여 준다.
- `factor` 는 **약한 n 만** 분해된다: 소인수가 가깝거나(페르마) 작은 소인수가 있을 때. 큰 임의
  소수 두 개로 만든 강한 n 은 분해되지 않으며, 그때는 `-p -q` 로 직접 지정한다.
- `wiener` 는 대략 `d < n^0.25 / 3` 일 때 성공한다.
- 로컬 계산만 한다 — 주어진 파라미터로 분해·복구할 뿐 원격 서비스를 공격하지 않는다(학습 목적).

## 8. jwt — JWT 디코드·변조·시크릿 공격

```bash
ctfkit jwt decode <token>                             # 헤더·페이로드 디코드
ctfkit jwt decode <token> --verify s3cr3t             # HS 서명까지 검증
ctfkit jwt forge <token> --alg none --set admin=true  # alg:none 으로 서명 없는 변조 토큰
ctfkit jwt forge --alg HS256 --secret key --set role=admin  # 시크릿 알 때 재서명(빈 페이로드부터)
ctfkit jwt crack <token> -w rockyou.txt               # HS256 시크릿 사전 공격
cat token.txt | ctfkit jwt decode                     # 토큰은 stdin 으로도 받는다('-' 생략 가능)
```
- `--set KEY=VALUE` 값은 JSON 으로 먼저 해석한다: `admin=true`→불리언, `id=7`→정수, `role=admin`→문자열.
- `forge` 에 기준 토큰을 주면 그 헤더·페이로드를 이어받아 수정하고, 생략하면 `{"typ":"JWT"}` 빈 페이로드부터 시작한다.
- 표준 라이브러리만 사용한다. 대칭키(HS256/384/512)만 지원하고, 비대칭(RS/ES)은 개인키가 필요해 뺐다.

## 9. rev — 실행 파일(ELF/PE) 정적 분석

```bash
ctfkit rev info  chall            # 아키텍처·엔디언·entry·섹션/심볼 개수 + 함수 심볼
ctfkit rev info  chall --sections # 섹션 목록(주소·오프셋·크기)도 함께
ctfkit rev disasm chall           # entry 부터 32개 명령 디스어셈블 (capstone 필요)
ctfkit rev disasm chall --offset 0x401000 -n 10   # 가상주소부터 10개
ctfkit rev disasm chall --offset +0x40            # 파일 오프셋(+)부터
```
- `info` 는 표준 라이브러리만으로 ELF32/64(LE/BE)·PE32/PE32+ 를 파싱한다.
- `disasm` 은 capstone 이 있어야 한다: `pip install ".[rev]"` (또는 `pip install capstone`).
- 로컬 파일 정적 분석까지만 한다. 원격 서비스 익스플로잇은 다루지 않는다.

## 10. pwn — 포너블 보조 (보호 기법·cyclic·ROP)

```bash
ctfkit pwn checksec chall           # NX/PIE/Canary/RELRO (PE 는 DEP/ASLR/CFG)
ctfkit pwn cyclic 200               # de Bruijn 패턴 200바이트 생성
ctfkit pwn cyclic -l 0x6161616c     # 크래시 때 레지스터 값(리틀엔디언)으로 오프셋 역산
ctfkit pwn cyclic -l faaa           # 또는 패턴에서 본 4글자로
ctfkit pwn rop chall -f 'pop rdi'   # ret 로 끝나는 가젯 중 'pop rdi' 포함만 (capstone 필요)
```
- `checksec`·`cyclic` 은 표준 라이브러리만으로 동작한다(ELF/PE 파싱은 `rev` 와 공용인 `binfmt`).
- `rop` 은 capstone 이 있어야 하고 x86/x64 ELF 를 대상으로 한다: `pip install ".[rev]"`.
- cyclic 기본 부분열 길이는 4(32비트 워드). 64비트는 `-n 8` 로 늘린다.
- 로컬 파일 정적 분석과 오프셋·가젯 계산까지만 한다. 익스플로잇 자동화는 다루지 않는다.

## 10-1. template — 풀이 스크립트 뼈대 (생성만)

```bash
ctfkit template pwn chall > solve.py                 # pwntools. ARCH/PIE/CANARY/NX/RELRO 와 단서 주석이 채워진다
ctfkit template pwn chall --host host1.dreamhack.games --port 31337 -o solve.py
ctfkit template web http://host1.dreamhack.games:12345/ > web.py   # requests 세션·get/post·플래그 검색
ctfkit template remote prob.py --host host3.dreamhack.games --port 12345 > solve.py   # nc 문제. 소스의 print(f"..{값}")·input("..") 순서대로, 표준 라이브러리 소켓
ctfkit template rsa -n N -e 3 -c C > rsa.py          # 표준 라이브러리만. small_e()·fermat()·decrypt(p, q)
ctfkit template rsa --values values.json > rsa.py    # start 가 만든 값 파일에서 n·e·c 를 읽는다 (숫자를 스크립트에 적지 않음)
```
- 실행하지 않는다. 맨 위에 필요한 라이브러리(pwntools, requests)를 적는다.
- `pwn`: 같은 폴더에 `libc*.so*`·`ld*.so*` 가 있으면 `libc = ELF(...)` 와 로더 실행을 넣는다.
  `python3 solve.py REMOTE` 로 원격, `GDB` 로 gdb 를 붙인다 (pwntools 의 args).
- 눈에 띄는 함수(win, flag, shell ...), 입력 함수(gets, strcpy, read ...), printf, NX·Canary·PIE·RELRO 에 따라 단서 주석을 단다.
- `-o` 파일이 이미 있으면 `--force` 없이는 덮어쓰지 않는다 (고쳐 쓰던 스크립트를 지우지 않게).

## 10-2. config — 대회별 설정 (플래그 형식·허용 호스트)

```bash
cd ~/ctf/picoctf2026                       # 대회 폴더 하나에 설정 하나
ctfkit config set flag 'picoCTF\{.*?\}'    # --flag 를 주지 않은 모든 명령이 이 형식을 쓴다
ctfkit config add allow .picoctf.net       # web 이 요청해도 되는 호스트 추가 ('.' 로 시작하면 하위 도메인 전체)
ctfkit config remove allow .picoctf.net
ctfkit config unset flag                   # 기본값으로
ctfkit config show                         # 지금 적용되는 값과 그 파일
```
- 파일은 `.ctfkit.json`. 현재 폴더에서 위로 올라가며 처음 만나는 것을 쓴다. 그 아래 작업 폴더 어디서 실행해도 같다.
- 적용: `auto`·`triage`·`start`·`forensic meta`·`crack`·그래픽 화면 강조·`template web`. `--flag` 를 주면 그것이 우선한다.
- 설정한 정규식이 `abc\{` 처럼 글자 접두사로 시작하면 XOR 알려진 평문 공격에도 그 접두사를 쓴다.
- **작업 폴더 안의 `.ctfkit.json` 은 읽지 않는다** (문제 압축에 들어 있을 수 있으므로). 작업 폴더 안에서 `config set` 을 하면 대회 폴더에 쓴다.
- 허용 호스트는 기본값에 더할 뿐이다. `.com` 처럼 넓은 접미사나 `http://` 가 붙은 값은 거부한다.
- 환경 변수 `CTFKIT_CONFIG=파일` 이면 그 파일만, `CTFKIT_CONFIG=none` 이면 설정 파일을 쓰지 않는다.

## 11. workspace (ws) — 문제별 작업 관리

```bash
ctfkit workspace new web-100            # 폴더 + 풀이 노트(.md) 템플릿 생성
ctfkit ws list                          # 작업 폴더 목록 (ws 는 별칭)
ctfkit ws log web-100 ctfkit web send http://host/   # 실행 명령 기록
ctfkit ws info web-100                   # 노트 경로·기록 수 요약
ctfkit ws --root ./ctf new crypto-50     # 상위 경로 지정
```

---

## 12. ui — 그래픽 화면

```bash
ctfkit ui                               # 위의 모든 명령을 화면에서 실행
```

실행 또는 `Ctrl+Enter`로 시작하고, 오래 걸리는 작업은 중지 버튼이나 `Esc`로 멈춘다. `Ctrl+L`은 결과를 지운다.
선택 옵션이 많은 명령은 "옵션 더 보기"를 눌러야 나머지 옵션이 보인다. 플래그를 찾으면 결과 위에 따로 표시된다.
결과 위의 `$ ctfkit ...` 줄은 같은 동작의 CLI 명령이다 (입력을 stdin으로 넘기면 `< 입력`으로 표시).

- **예시 채우기:** 실행 버튼 옆. 그 화면에서 바로 돌아가는 예시 값을 넣는다 (파일이 필요한 화면에는 없다).
- **입력 문제:** 필수 항목이 비었거나 숫자 칸에 글자를 넣으면 실행 버튼 옆에 이유가 뜨고, 그 칸이 붉게 표시된다.
- **화면별 결과:** 결과는 실행한 화면(명령 + 탭)에 남는다. 실행 중에 다른 화면으로 옮겨도 작업은 계속되고,
  끝나면 상태 줄에 어느 화면의 작업인지 표시된다.
- **다른 도구로 보내기:** 결과 머리글. 지금 결과를 고른 도구의 입력 칸에 넣고 그 화면으로 옮긴다.
- **설명 풍선:** 항목 이름에 마우스를 올리면 `-h` 에 나오는 설명(기본값, 형식 예시)이 뜬다.

## 전형적인 풀이 흐름

```bash
# 1) 인코딩 문자열을 받았다
ctfkit auto "ZmxhZ3t...}="                # 안 풀리면 crack / codec 수동

# 0) 문제 파일을 받았다
ctfkit start chall.zip                    # 폴더·압축 풀기·분석·노트를 한 번에

# 2) 파일(이미지 등)을 받았다
ctfkit triage chall.png                   # 먼저 한 번에. 부족하면 아래 명령으로
ctfkit forensic meta chall.png
ctfkit forensic carve chall.png --dump hidden.zip

# 3) 해시를 받았다
ctfkit hash id <해시> && ctfkit hash crack <해시> -w rockyou.txt

# 4) 웹 문제
ctfkit web curl "curl ..."                # 브라우저/버프에서 복사한 curl 재현
ctfkit web fuzz "http://host/?p=FUZZ" -w wl.txt --hide 404

# 작업 기록을 남기며
ctfkit ws new <문제> && ctfkit ws log <문제> <실행한 명령>
```
