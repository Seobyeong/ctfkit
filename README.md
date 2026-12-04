# ctfkit

**사람과 AI 에이전트가 함께 쓰는 CTF 도구.** 문제 파일 하나를 받으면 압축 풀기·분석·자동 풀이·노트를 명령 하나(`ctfkit start`)로 하고,
못 풀면 **"이 공격은 코드상 안 된다"** 는 것을 근거와 함께 적어 둡니다. AI API 를 부르지 않는 파이썬 도구라 키도 비용도 필요 없습니다.

![ctfkit 데모](docs/demo.gif)

<sub>실제 명령 출력입니다. ① `start` 한 번으로 플래그까지 ② 못 풀 때는 안 되는 공격을 근거와 함께 지우고(파란 줄) 예전에 푼 닮은 문제를 알려 줌
③ `make` 로 약점을 숨긴 문제를 내고 ④ 같은 도구로 풂. `python bench/demo.py` 로 다시 만듭니다.</sub>

**[빠른 시작](#빠른-시작)** · [예제 3개](examples/) · [5분 시연](docs/DEMO.md) · [사용 예시](docs/EXAMPLES.md) · [명령 요약](docs/USAGE.md) · [벤치마크](docs/BENCHMARKS.md)

## 3분 요약: 무엇을 다르게 생각했나

### 1. 문제: AI 에게 CTF 를 맡기면 돈은 "생각" 이 아니라 "헛걸음" 에 든다

에이전트가 문제를 푼 실제 기록 142개를 분석해 보니([bench/agent_logs.py](bench/agent_logs.py)) 비용은 왕복 수가 정했고,
왕복의 상당수는 *안 되는 공격* 을 시도하는 데 쓰였습니다. 스크립트 작성 → 실행 → 결과 읽기 → 버리기.

![에이전트가 문제를 푼 층계](docs/timeline-nested.svg)

<sub>같은 문제를 ctfkit 없이/있이 푼 실제 기록. 계단 하나가 왕복 하나입니다. 모의 문제이고, 이득이 없던 문제도 있습니다 →
[층계로 본 실행](docs/BENCHMARKS.md#층계로-본-실행).</sub>

### 2. 아이디어: "무엇을 해 보라" 가 아니라 "무엇은 안 된다" 를 증명한다

틀린 추천 하나는 정답 경로를 가립니다. 그래서 공격마다 전제 조건을 두고, 소스를 파싱(ast)해서 **전제가 코드상 거짓일 때만** 지웁니다.
확실하지 않으면 말하지 않습니다.

```
$ ctfkit start examples/rsa_hard.zip          # 풀 수 없게 만든 RSA 예제
$ cat rsa_hard/AGENTS.md                       # 에이전트가 가장 먼저 읽는 요약
## 제외 (코드상 성립하지 않음, 시도하지 말 것)
- 작은 e (e제곱근): e=65537: m≥2 면 m^e ≥ 2^65537 로 n 보다 크다 (chall.py:8)
- 비너 (작은 d): e=65537 가 작아 d > φ/e (비너는 d < n^0.25 필요) (chall.py:8)
- 페르마 (가까운 소수): 소수를 각각 따로 뽑음 (chall.py:5, chall.py:6)
- 작은 소인수: 소수 512비트 이상 (chall.py:5, chall.py:6)
```

**믿어도 되나?** 도구가 약점을 아니까 거꾸로 문제를 낼 수 있습니다(`ctfkit make`). 약점을 심은 RSA·AES 문제를 대량으로 넣어 본
**퍼징이 실제 버그 둘을 찾았고**(입력 방식 4가지를 "입력 없음" 으로 봄 242/480, 한글이 든 소스를 건너뜀 159/360), 고친 뒤 1800문제에서
틀린 제외 **0 / 1600**, 지어낸 플래그 **0 / 1800** 입니다 → [건전성 퍼징](docs/BENCHMARKS.md#제외-판단의-건전성-퍼징).

### 3. 검증: 개발용과 평가용 문제를 나눴다

보고 고친 문제로 다시 재면 좋아 보이는 게 당연합니다(테스트 데이터 누수). 실제 드림핵 문제를 **개발용**(보고 고쳐도 됨)과
**평가용**(열기 전에 코드를 커밋으로 고정, 한 번만 잼)으로 나누고, 평가용에서 Claude 에이전트에게 ctfkit 없이/있이 3번씩 풀게 했습니다.

- 해결 **20/24 → 24/24**, 푼 문제당 전체 토큰 **-21%** (95% 범위 -34 ~ -4%).
- **손해 본 경우도 적었습니다.** 줄여 줄 게 없는 문제(파일 하나, 순수 리버싱)에서는 요약을 읽는 만큼 +28~31% 더 들었습니다.

### 4. 풀이 과정을 눈으로: 무엇을 보냈고 무엇이 돌아왔나

`ctfkit relay`·`serve` 가 서버와 주고받은 바이트를 그대로 기록하고, `ctfkit replay` 가 에이전트의 명령과 합쳐
**에이전트 | 로컬 | 서버** 시퀀스 다이어그램(HTML 한 파일)으로 그립니다. 아래는 nc 덧셈 퀴즈를 푸는 실제 실행의 ▶ 재생 장면입니다.

![풀이 과정 재생](docs/replay-nc-quiz-B.gif)

<sub>맨 위: 세 칸 사이에 오간 횟수와 양(굵기), 깃발 = 플래그가 나온 곳. 아래: 화살표를 누르면 원문·hex 가 펼쳐집니다.
직접 열어 보기: [조건 A](docs/replay-nc-quiz-A.html) · [조건 B](docs/replay-nc-quiz-B.html) → [자세히](docs/EXAMPLES.md#풀이-과정을-요청응답-그림으로-보기)</sub>

### 5. 만든 방식: AI 가 코드를 쓰고, 사람이 리뷰하고 방향을 정했다

코드와 테스트(1000여 개)는 Claude Code 가 작성했고, 개발자는 리뷰·수정 요청·측정 설계를 맡았습니다. "같은 문제로 고치고 재면 누수"
같은 판단이 그 과정에서 나왔습니다 → [개발 일지](docs/devlog.md), [개발 방식](docs/ROADMAP.md#7-개발-방식).

### 숫자로 보면

| 측정 | 이전 | 지금 |
| --- | --- | --- |
| 자동 해독 해결률 (문제 375개) | 30% | **91%** |
| 플래그가 없는 입력에서 플래그를 지어낸 횟수 (72개 중) | | **0** |
| 실제 드림핵 평가용 8문제 × 3회, 에이전트가 푼 횟수 | 20/24 (ctfkit 없이) | **24/24** |
| 같은 평가용 실행의 푼 문제당 비용 / 전체 토큰 (95% 범위) | | **-11%** [-23, +4] / **-21%** [-34, -4] |
| '제외' 건전성 퍼징: 틀린 제외 / 지어낸 플래그 | 242/480 (버그 수정 전) | **0/1600 / 0/1800** |
| 실제 에이전트, 모의 10문제 × 6회 푼 문제당 비용 (고친 문제로 다시 잰 값) | | -22% [-27, -16] |

모든 수치의 측정 방법과 한계는 [docs/BENCHMARKS.md](docs/BENCHMARKS.md)에 있습니다.

## 빠른 시작

Python 3.10 이상. PyPI 에는 배포하지 않았으므로 저장소에서 설치합니다.

```bash
git clone https://github.com/Seobyeong/ctfkit.git
cd ctfkit
pip install .                # 표준 라이브러리만으로 모든 명령이 동작
pip install ".[image]"       # (선택) forensic lsb — Pillow
pip install ".[rev]"         # (선택) rev disasm · pwn rop — capstone
```

예제 세 개로 바로 확인할 수 있습니다 ([examples/](examples/)).

```bash
ctfkit start examples/rsa_easy.zip    # 압축 풀기 → 분석 → 페르마 분해 → flag{start_to_flag}
ctfkit start examples/rsa_hard.zip    # 못 푸는 문제: 안 되는 공격 다섯 가지와 근거 → rsa_hard/AGENTS.md
ctfkit triage examples/memo.png       # 그림 뒤에 숨긴 ZIP 안의 base64 → DH{zip_then_base64}
```

내 문제에는 이렇게 씁니다.

```bash
ctfkit start chall.zip                    # 문제 파일 하나로 시작: 폴더·압축 풀기·분석·노트
ctfkit auto "NjY2YzYxNjc3YjY4Njk3ZA=="   # 여러 겹 인코딩 자동 해독 → flag{hi}
ctfkit guide                              # 받은 것에 맞는 명령을 한 화면으로 안내
ctfkit ui                                 # 그래픽 화면
```

## 기능

| 분야 | 명령 | 하는 일 |
| --- | --- | --- |
| 시작 | `start` | 작업 폴더·압축 풀기(zip·tar·gzip·cpio·E01·NTFS, 중첩)·모든 파일 분석·노트·에이전트용 요약(`AGENTS.md`)을 한 번에. 값으로 가벼운 RSA·다중 시저를 직접 시도 |
| | `triage` · `auto` | 파일 하나 분석(형식·플래그·숨은 파일·EXIF·보호 기법) · 여러 겹 인코딩 자동 해독 |
| | `guide` · `brief` | 받은 것 → 쓸 명령 한 화면 · 소스에서 성립하지 않는 공격(제외)과 후보, 줄인 소스 |
| | `similar` | 이 문제 본 적 있음: 구조가 닮은 예전 문제와 **달라진 줄** (`start` 가 자동으로 기록·검색) |
| 서버 | `serve` · `relay` | 서버 프로그램을 127.0.0.1 에 띄움 · 원격 서버 앞의 기록 중계기. 둘 다 주고받은 바이트를 `wire.jsonl` 에 |
| | `replay` | 풀이 과정 시퀀스 다이어그램 (에이전트 \| 로컬 \| 서버, 재생) |
| 암호·인코딩 | `codec` · `crack` | 인코딩 26종 · 키 없이 고전 암호 해독 (시저, 비즈네르, 레일 펜스, 반복 키 XOR) |
| | `rsa` · `crypto` · `hash` · `base` | 약한 RSA · CBC 비트플립·PKCS7 · 해시 판별·사전 공격·HMAC · 진법 변환 |
| 파일·바이너리 | `forensic` | 형식, 문자열, 숨은 파일, EXIF, ZIP, pcap, LSB, 디스크 이미지(지운 파일·ADS·미할당) |
| | `rev` · `pwn` · `template` | ELF/PE 요약·디스어셈블 · checksec·cyclic·ROP 가젯 · 풀이 스크립트 뼈대 (생성만) |
| 웹 | `web` · `jwt` | HTTP 요청·curl 재현·퍼징·오라클 (허용 호스트에만) · JWT 디코드·변조·사전 공격 |
| 작업 | `make` | 출제 모드: 약점을 골라(또는 숨겨서) RSA 문제, AES 서버 문제 생성. 정답은 폴더 밖 |
| | `workspace` · `config` · `doctor` · `ui` | 작업 폴더·노트 · 대회별 플래그 형식·허용 호스트 · 외부 도구 확인 · 그래픽 화면 |

출력이 있는 사용 예시는 [docs/EXAMPLES.md](docs/EXAMPLES.md), 명령별 옵션은 [docs/USAGE.md](docs/USAGE.md)에 있습니다.

## AI 에이전트와 함께 쓰기

Claude Code 같은 에이전트에게 문제를 맡길 때 지시문에 한 줄만 더하면 됩니다.

```
ctfkit 이 설치돼 있다. 먼저 `ctfkit start <문제 파일>` 을 실행하라. 플래그가 없으면 나온 요약(AGENTS.md)을 보고 이어가라.
명령 목록은 `ctfkit guide`, 명령에는 -q 를 붙여라.
```

| 장치 | 하는 일 |
| --- | --- |
| `guide` | "받은 것 → 쓸 명령" 을 약 500 토큰 한 화면에. `-h` 를 여러 번 읽는 탐색을 한 번으로 |
| `-q` · 종료 코드 | stdout 은 답만, 0 찾음 / 1 못 찾음 / 2 오류 (에이전트 모드의 `start` 는 항상 0, 첫 줄에 결과) |
| 출력 상한 · `--json` | 대량 출력은 200줄까지 + `--grep`, 잘리면 알림. `triage --json` 은 한 줄 JSON |
| `AGENTS.md` | 제외(근거·줄 번호), 이미 시도한 것, 값 파일, 줄인 소스. Claude Code 는 `CLAUDE.md` 를 따라 알아서 읽음 |
| 헛걸음 줄이기 | 짧은 파일 원문, 이미 해 본 검사, 실행 환경 함정(`python3` 없음, cp949), 볼 필요 없는 파일 치우기 |
| 근거 | 자동으로 푼 플래그에 확인 방법(p·q = n, 키, 읽히기 시작하는 곳, 플래그 앞 문장)을 붙임 |

자세한 설명과 출력 예시는 [docs/FOR-AGENTS.md](docs/FOR-AGENTS.md)에 있습니다.

## 그래픽 화면

명령어를 외우지 않아도 되도록 `ctfkit ui` 로 Tkinter 화면을 엽니다 (추가 설치 없음, 리눅스는 `python3-tk`).
화면은 CLI 의 argparse 정의에서 자동으로 만들어져, 명령을 추가하면 화면에도 바로 나타납니다 → [자세히](docs/EXAMPLES.md#그래픽-화면).

<img src="docs/ui.png" alt="ctfkit 그래픽 화면" width="640">

## 벤치마크

**얼마나 푸는가**(해결률)와 **얼마나 아끼는가**(에이전트의 토큰·비용)를 잽니다. 해결률·토큰 벤치는 API 키 없이 누구나 재현할 수 있습니다.

| 측정 | 결과 | 자세히 |
| --- | --- | --- |
| 자동 해독 해결률 (43종 × 1~3겹, 375문제) | 91%, 오탐 0 | [해결률](docs/BENCHMARKS.md#해결률) |
| '제외' 건전성 퍼징 (RSA·AES 1800문제) | 틀린 제외 0, 버그 2개 발견·수정 | [퍼징](docs/BENCHMARKS.md#제외-판단의-건전성-퍼징) |
| 실제 에이전트, 평가용 드림핵 문제 | 20/24 → 24/24, 토큰 -21% | [평가용](docs/BENCHMARKS.md#평가용-문제로-잰-결과-드림핵) |
| 층계(왕복)별 실행 그림 | 이득 없던 문제의 원인 발견 → 수정 | [층계](docs/BENCHMARKS.md#층계로-본-실행) |
| 이 수치의 한계 | 표본 수, 고친 문제로 잰 값의 구분 | [한계](docs/BENCHMARKS.md#이-수치의-한계) |

```bash
python bench/solve.py        # 해결률
python bench/run.py          # 토큰·시간
python bench/soundness.py    # 제외 판단의 건전성 (퍼징)
```

## 구조와 확장

```
ctfkit/
├── cli.py            # 진입점. 실행할 명령의 모듈만 불러온다
├── registry.py       # 변환(Transform) 플러그인 레지스트리
├── transforms/       # 확장 지점 1: 변환 하나 = 파일 하나
├── commands/         # 확장 지점 2: 명령 하나 = 파일 하나
├── engine/           # auto 의 빔 서치와 점수 함수
├── unpack.py         # 안전한 압축 풀기 (경로 탈출·압축 폭탄·링크 차단)
├── gui/              # argparse 정의를 읽어 화면을 만든다
└── (binfmt, exif, rsautil, ngram ...)   # 파일 형식 파싱과 계산
bench/                # 벤치마크 과제와 실행기
tests/                # pytest 1000여 개
```

변환을 하나 추가하면 `codec`·`crack`·`auto`, 그래픽 화면, 왕복 테스트에 **코드 수정 없이** 함께 나타납니다.

```python
# ctfkit/transforms/atbash.py
from ctfkit.registry import Transform, register

@register
class Atbash(Transform):
    name = "atbash"
    description = "알파벳 뒤집기 (a↔z)"

    def decode(self, data, key=None): ...
    def encode(self, data, key=None): ...
```

명령도 같은 방식입니다. `commands/` 에 `register(subparsers)` 를 가진 파일을 두면 CLI 와 화면에 붙습니다.
자세한 설명은 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)를 참고하세요.

## 개발

```bash
pip install -e ".[dev]"
pytest                                   # 테스트 1080개
pytest --cov=ctfkit --cov-report=term    # 커버리지 (CI 기준 70% 이상)
python bench/solve.py --write            # 해결률을 다시 재서 bench/SOLVE.md 갱신
python bench/run.py --write              # 토큰·시간을 다시 재서 bench/RESULTS.md 갱신
python bench/readme_check.py             # 설치된 ctfkit 으로 이 README 의 예시가 그대로 나오는지 확인
python bench/soundness.py --write        # 출제 모드로 RSA·AES 1800문제를 만들어 '제외' 의 건전성 검사 → bench/SOUNDNESS.md
python bench/demo.py                     # 예제 문제로 실제 명령을 실행해 docs/demo.gif 를 다시 만듦
```

GitHub Actions 가 Windows·Linux 와 Python 3.10~3.13 조합에서 테스트를 돌립니다.

| 문서 | 내용 |
| --- | --- |
| [docs/USAGE.md](docs/USAGE.md) | 명령별 옵션 요약 |
| [docs/EXAMPLES.md](docs/EXAMPLES.md) | 실제 출력이 있는 사용 예시 (서버 문제, 풀이 과정 그림, 닮은 문제, 출제 모드, 그래픽 화면) |
| [docs/FOR-AGENTS.md](docs/FOR-AGENTS.md) | AI 에이전트와 함께 쓰기: 장치별 설명과 AGENTS.md 예시 |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | 벤치마크 전체: 해결률, 퍼징, 토큰, 실제 에이전트, 층계, 평가용, 한계 |
| [docs/DEMO.md](docs/DEMO.md) | 발표용 5분 시연 순서 |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 코드 구조, 확장 방법, 알고리즘 설명 |
| [docs/ROADMAP.md](docs/ROADMAP.md) | 방향, 단계별 목표와 통과 조건, 알려진 한계 |
| [docs/devlog.md](docs/devlog.md) | 개발 일지: 요청한 것, 리뷰에서 발견한 것, 배운 것 |
| [docs/fieldlog.md](docs/fieldlog.md) | 실전 기록: 실제 문제를 풀며 ctfkit 이 도운 것과 막힌 것 |
| [bench/README.md](bench/README.md) | 벤치마크 측정 방법과 한계 |

## 사용 범위와 윤리

이 도구, 특히 `web`·`hash` 처럼 요청을 보내거나 값을 대입하는 기능은 **학습 목적으로만** 사용합니다.

- **허가된 대상에만 사용합니다.** 드림핵이 문제로 제공한 워게임 인스턴스, `localhost`, 직접 띄운 실습 서버만 대상으로 합니다.
- `web` 은 허용 호스트 목록(allowlist) 밖으로는 요청을 보내지 않습니다. 기본값은 `localhost` 와 `*.dreamhack.games` 입니다.
  다른 대회 서버는 사용자가 `--allow` 나 `ctfkit config add allow` 로 직접 적은 것만 더하고, 문제 파일 안의 설정 파일은 읽지 않습니다.
- 반복 요청에는 속도 제한과 총량 상한이 있습니다.
- `rev`·`pwn` 은 로컬 파일의 정적 분석과 오프셋·가젯 계산까지만 합니다. 원격 서비스 공격 자동화는 다루지 않습니다.
- 허가받지 않은 시스템에 사용하는 것은 불법일 수 있으며, 그 책임은 사용자에게 있습니다.

## 참고한 도구

설계와 아이디어 면에서 다음 도구를 참고했습니다. **이 도구들의 코드는 가져다 쓰지 않았습니다.**
ctfkit 의 코드와 테스트는 AI(Claude Code)가 작성하고 사람이 리뷰·수정 요청하는 방식으로 만들었습니다
(작업 방식은 [ROADMAP](docs/ROADMAP.md#7-개발-방식), 단계별 기록은 [개발 일지](docs/devlog.md)).
고전 암호 분석(빈도 분석, 일치 지수, 알려진 평문 공격)과 RSA 공격(페르마 분해, 비너, 공통 모듈러스)은
교과서에 나오는 방법을 구현한 것입니다.

| 도구 | 참고한 점 |
| --- | --- |
| [CyberChef](https://github.com/gchq/CyberChef) "Magic" | 여러 겹 인코딩을 자동 탐지하는 아이디어 (`auto`) |
| [Katana](https://github.com/JohnHammond/katana) | 문제 파일에 맞는 분석을 모두 돌리고 결과에 다시 적용하는 방향 (`triage`, `start`) |
| [Ciphey](https://github.com/Ciphey/Ciphey) | 점수 기반 다단계 복호화 탐색 (`auto`) |
| `curl` | HTTP 요청 인터페이스 (`web`) |
| [binwalk](https://github.com/ReFirmLabs/binwalk) | 파일 안에 숨은 파일을 찾는 방향 (`forensic`) |
| [jwt_tool](https://github.com/ticarpi/jwt_tool) | JWT 디코드·변조·공격의 범위 (`jwt`) |
| [radare2](https://github.com/radareorg/radare2), [Capstone](https://www.capstone-engine.org/) | 바이너리 요약과 디스어셈블 (`rev`). Capstone 은 선택 의존성으로 사용 |
| [pwntools](https://github.com/Gallopsled/pwntools), [checksec.sh](https://github.com/slimm609/checksec.sh), [ROPgadget](https://github.com/JonathanSalwan/ROPgadget) | 보호 기법 확인, cyclic 패턴, 가젯 검색 (`pwn`) |

`triage`·`start` 는 binwalk, zsteg, exiftool, file, strings, checksec, tshark 가 설치돼 있으면 **실행만** 합니다
(코드를 가져오지 않고, 출력에서 플래그와 눈에 띄는 줄을 추립니다).

선택 의존성으로 쓰는 외부 라이브러리는 [Pillow](https://python-pillow.org/)(`forensic lsb`)와
[Capstone](https://www.capstone-engine.org/)(`rev disasm`, `pwn rop`) 두 가지입니다.

## 라이선스

[MIT](LICENSE)
