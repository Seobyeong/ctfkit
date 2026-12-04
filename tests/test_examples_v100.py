"""examples/ 의 세 예제가 examples/README.md 에 적은 대로 나오는지 (처음 보는 사람이 가장 먼저 돌려 볼 명령)."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctfkit.cli import main  # noqa: E402

EX = ROOT / "examples"


@pytest.fixture(autouse=True)
def _human_mode(monkeypatch):
    for k in ("CLAUDECODE", "AI_AGENT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CTFKIT_AGENT", "0")


def _run(args, capsys):
    try:
        main(args)
    except SystemExit:
        pass
    r = capsys.readouterr()
    return r.out + r.err


def test_rsa_easy_solved_by_start(tmp_path, capsys):
    out = _run(["start", str(EX / "rsa_easy.zip"), "--root", str(tmp_path)], capsys)
    assert "flag{start_to_flag}" in out


def test_rsa_hard_lists_ruled_out_attacks(tmp_path, capsys):
    out = _run(["start", str(EX / "rsa_hard.zip"), "--root", str(tmp_path)], capsys)
    assert "flag{" not in out
    for attack in ("작은 e", "비너", "페르마", "작은 소인수"):
        assert attack in out
    agents = (tmp_path / "rsa_hard" / "AGENTS.md").read_text(encoding="utf-8")
    assert "## 제외" in agents and "chall.py:5" in agents


def test_memo_png_hidden_zip(capsys):
    out = _run(["triage", str(EX / "memo.png")], capsys)
    assert "DH{zip_then_base64}" in out
