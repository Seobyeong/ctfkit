# 바로 해 보는 예제

설치(`pip install .`) 뒤 저장소 폴더에서 그대로 실행하면 됩니다. 세 문제 모두 직접 만든 것이고, 만드는 코드는
[bench/demo.py](../bench/demo.py)·[bench/readme_check.py](../bench/readme_check.py)에 있습니다.

| 파일 | 명령 | 볼 것 |
| --- | --- | --- |
| `rsa_easy.zip` | `ctfkit start examples/rsa_easy.zip` | 압축 풀기 → 소스·출력 분석 → 붙어 있는 두 소수를 페르마로 분해 → `flag{start_to_flag}` |
| `rsa_hard.zip` | `ctfkit start examples/rsa_hard.zip` | **풀 수 없는 문제.** 플래그 대신 "제외" 줄: 코드상 성립하지 않는 공격 다섯 가지와 그 근거(줄 번호). 작업 폴더의 `AGENTS.md` 를 열어 보세요 |
| `memo.png` | `ctfkit triage examples/memo.png` | 그림 뒤에 붙은 ZIP → 안의 base64 → `DH{zip_then_base64}` |

`rsa_hard.zip` 이 이 도구의 핵심 아이디어를 보여 줍니다. 소수를 `getPrime(512)` 로 **따로** 뽑았으니 페르마는 안 되고,
`e = 65537` 이니 작은 e·비너도 안 됩니다. ctfkit 은 이것을 소스에서 읽어 "시도하지 말 것" 으로 적어, 사람이든 AI 에이전트든
안 되는 공격에 시간과 토큰을 쓰지 않게 합니다. 확실하지 않으면 아무것도 지우지 않습니다.
