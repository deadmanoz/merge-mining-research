from __future__ import annotations

import csv
import importlib.util
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

from stale_blocks_analysis import reconcile_publication

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "prep" / "publish_stale_ancestry.py"
ANCESTRY_SCRIPT = REPO / "scripts" / "analysis" / "reconcile_unknown_stale_ancestry.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("publish_stale_ancestry_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_ancestry_module():
    spec = importlib.util.spec_from_file_location(
        "reconcile_unknown_stale_ancestry_test", ANCESTRY_SCRIPT
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("option", sorted(_load_module()._PROTECTED_ANCESTRY_OPTIONS))
@pytest.mark.parametrize("joined", (False, True))
def test_publication_rejects_every_fixed_ancestry_option(
    option: str, joined: bool
) -> None:
    module = _load_module()
    argv = [f"{option}=override"] if joined else [option, "override"]

    with pytest.raises(ValueError, match="fixed by the publication workflow"):
        module._reject_protected_options(argv)


@pytest.mark.parametrize("option", sorted(_load_module()._PROTECTED_ANCESTRY_OPTIONS))
def test_publication_rejects_abbreviated_fixed_ancestry_options(option: str) -> None:
    module = _load_module()

    with pytest.raises(ValueError, match="fixed by the publication workflow"):
        module._reject_protected_options([option[:-1]])


@pytest.mark.parametrize(
    "argv",
    (["--allow-p"], ["--data-d=/tmp/redirected"]),
)
def test_publication_stops_protected_abbreviations_before_any_stage(
    argv: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_module()
    commands: list[list[str]] = []
    monkeypatch.setattr(module, "_run", lambda command: commands.append(command))

    assert module.main(argv) == 2
    assert commands == []


@pytest.mark.parametrize("option", sorted(_load_module()._PROTECTED_ANCESTRY_OPTIONS))
def test_ancestry_parser_disables_protected_option_abbreviations(option: str) -> None:
    ancestry = _load_ancestry_module()
    parser = ancestry.build_parser()
    required = [
        "--parent-verdicts-csv",
        "/tmp/parents.csv",
        "--observations-csv",
        "/tmp/observations.csv",
        "--error-candidates-csv",
        "/tmp/error-candidates.csv",
    ]

    with pytest.raises(SystemExit, match="2"):
        parser.parse_args([*required, option[:-1]])


def test_invalid_canonical_error_module_stops_before_ancestry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load_module()
    commands: list[list[str]] = []

    def fail_validation(**_kwargs) -> None:
        raise RuntimeError("invalid canonical module")

    monkeypatch.setattr(
        module.error_block_validation,
        "validate_error_module",
        fail_validation,
    )
    monkeypatch.setattr(module, "_run", lambda command: commands.append(command))

    assert module.main(["--rpc-source-label", "test-node"]) == 1
    assert commands == []


@pytest.mark.parametrize("candidate_count", [0, 1])
def test_publication_installs_only_descendant_interfaces_after_zero_error_candidates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    candidate_count: int,
) -> None:
    module = _load_module()
    ancestry_calls = 0
    installed: list[dict[Path, Path]] = []

    def run_stage(command: list[str]) -> None:
        nonlocal ancestry_calls
        ancestry_calls += 1
        assert Path(command[command.index("--data-dir") + 1]) == tmp_path
        assert (
            Path(command[command.index("--epoch-reference-dir") + 1])
            == tmp_path / "bitcoin-epoch-reference"
        )
        candidate_path = Path(command[command.index("--error-candidates-csv") + 1])
        candidate_path.parent.mkdir(parents=True, exist_ok=True)
        with candidate_path.open("w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["classification"])
            writer.writeheader()
            if candidate_count:
                writer.writerow({"classification": "error_block"})

    monkeypatch.setattr(module, "_run", run_stage)
    monkeypatch.setattr(
        module.error_block_validation,
        "validate_error_module",
        lambda **_kwargs: ([object()] * 39, {index: {} for index in range(86)}),
    )
    monkeypatch.setattr(
        module,
        "load_stale_descendant_parents",
        lambda *_args, **_kwargs: {index: object() for index in range(21)},
    )
    monkeypatch.setattr(
        module,
        "load_stale_descendant_observations",
        lambda *_args, **_kwargs: tuple(range(32)),
    )
    monkeypatch.setattr(
        module,
        "_install_transaction",
        lambda staged: installed.append(staged),
    )

    result = module.main(
        ["--data-dir", str(tmp_path), "--rpc-source-label", "test-node"]
    )
    captured = capsys.readouterr()
    error = captured.err

    assert ancestry_calls == 1
    if candidate_count:
        assert result == 1
        assert installed == []
        assert "blocking consensus-invalid ancestry diagnostic row" in error
        assert "admit only authenticated full-PoW violations" in error
    else:
        assert result == 0
        assert len(installed) == 1
        assert set(installed[0]) == {
            tmp_path / "stale_descendants.csv",
            tmp_path / "stale_descendant_observations.csv",
        }
        assert "39-parent/86-observation error-block module" in captured.out


def test_selected_data_tree_fails_closed_without_its_validation_inputs(
    tmp_path: Path,
) -> None:
    parents = tmp_path / "stale_descendants.csv"
    observations = tmp_path / "stale_descendant_observations.csv"
    parents.write_text("retained parents\n")
    observations.write_text("retained observations\n")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--data-dir", str(tmp_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert "canonical error-module validation failed" in result.stderr
    assert str(tmp_path) in result.stderr
    assert parents.read_text() == "retained parents\n"
    assert observations.read_text() == "retained observations\n"


def test_successful_rollback_cleans_backups_and_allows_next_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_module()
    first = tmp_path / "stale_descendants.csv"
    second = tmp_path / "stale_descendant_observations.csv"
    staged_first = tmp_path / "staged-parents.csv"
    staged_second = tmp_path / "staged-observations.csv"
    first.write_text("old parents\n")
    second.write_text("old observations\n")
    staged_first.write_text("new parents\n")
    staged_second.write_text("new observations\n")
    real_replace = module.os.replace
    installs = 0

    def fail_second_install(source, destination):
        nonlocal installs
        if ".next-" in Path(source).name:
            installs += 1
            if installs == 2:
                raise OSError("second install failed")
        return real_replace(source, destination)

    monkeypatch.setattr(module.os, "replace", fail_second_install)

    with pytest.raises(OSError, match="second install failed"):
        module._install_transaction({first: staged_first, second: staged_second})

    assert first.read_text() == "old parents\n"
    assert second.read_text() == "old observations\n"
    assert not list(tmp_path.glob(".*.next-*"))
    assert not list(tmp_path.glob(".*.previous-*"))

    module._install_transaction({first: staged_first, second: staged_second})

    assert first.read_text() == "new parents\n"
    assert second.read_text() == "new observations\n"
    assert not list(tmp_path.glob(".*.next-*"))
    assert not list(tmp_path.glob(".*.previous-*"))


@pytest.mark.parametrize("recovery_kind", ("previous", "next"))
def test_different_pid_recovery_file_blocks_install_without_mutating_targets(
    tmp_path: Path, recovery_kind: str
) -> None:
    module = _load_module()
    first = tmp_path / "stale_descendants.csv"
    second = tmp_path / "stale_descendant_observations.csv"
    staged_first = tmp_path / "staged-parents.csv"
    staged_second = tmp_path / "staged-observations.csv"
    first.write_text("old parents\n")
    second.write_text("old observations\n")
    staged_first.write_text("new parents\n")
    staged_second.write_text("new observations\n")
    foreign_pid = module.os.getpid() + 1
    recovery_file = first.with_name(f".{first.name}.{recovery_kind}-{foreign_pid}")
    recovery_file.write_text("operator recovery evidence\n")

    with pytest.raises(
        ValueError, match="stale transaction recovery file blocks publication"
    ):
        module._install_transaction({first: staged_first, second: staged_second})

    assert first.read_text() == "old parents\n"
    assert second.read_text() == "old observations\n"
    assert staged_first.read_text() == "new parents\n"
    assert staged_second.read_text() == "new observations\n"
    assert recovery_file.read_text() == "operator recovery evidence\n"
    assert set(tmp_path.iterdir()) == {
        first,
        second,
        staged_first,
        staged_second,
        recovery_file,
    }


def test_incomplete_rollback_preserves_all_backups_and_blocks_next_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _load_module()
    first = tmp_path / "stale_descendants.csv"
    second = tmp_path / "stale_descendant_observations.csv"
    staged_first = tmp_path / "staged-parents.csv"
    staged_second = tmp_path / "staged-observations.csv"
    first.write_text("old parents\n")
    second.write_text("old observations\n")
    staged_first.write_text("new parents\n")
    staged_second.write_text("new observations\n")
    real_replace = module.os.replace
    replacements = 0

    def fail_second_install_and_rollback(source, destination):
        nonlocal replacements
        if ".next-" in Path(source).name:
            replacements += 1
            if replacements == 2:
                raise OSError("second install failed")
            if replacements == 3:
                raise OSError("rollback failed")
        return real_replace(source, destination)

    monkeypatch.setattr(module.os, "replace", fail_second_install_and_rollback)

    with pytest.raises(OSError, match="second install failed"):
        module._install_transaction({first: staged_first, second: staged_second})

    backups = sorted(tmp_path.glob(".*.previous-*"))
    assert len(backups) == 2
    assert {backup.read_text() for backup in backups} == {
        "old parents\n",
        "old observations\n",
    }
    assert not list(tmp_path.glob(".*.next-*"))

    with pytest.raises(
        ValueError, match="stale transaction recovery file blocks publication"
    ):
        module._install_transaction({first: staged_first, second: staged_second})

    assert sorted(tmp_path.glob(".*.previous-*")) == backups


def test_validate_publication_rpc_source_label_accepts_role_label_and_rejects_leaks(
    tmp_path: Path,
) -> None:
    justfile_lines = (REPO / "justfile").read_text(encoding="utf-8").splitlines()
    baseline_defs = [
        line.strip() for line in justfile_lines if line.strip().startswith("baseline='")
    ]
    assert len(baseline_defs) == 1
    assert (
        baseline_defs[0]
        .removeprefix("baseline='")
        .startswith(reconcile_publication._LEAK_BASELINE_RE.pattern + "|")
    )

    reconcile_publication.validate_publication_rpc_source_label(
        "core-reference",
        leak_tokens_path=tmp_path / "absent.leak-tokens",
    )

    leak_tokens = tmp_path / ".leak-tokens"
    leak_tokens.write_text(
        "# synthetic operator tokens\n\n  # indented comment\n"
        r"internal-box-[0-9]+" + "\n" + r"alice\.ops" + "\n",
        encoding="utf-8",
    )
    reconcile_publication.validate_publication_rpc_source_label(
        "core-reference",
        leak_tokens_path=leak_tokens,
    )

    disallowed = (
        "internal-box-02",
        "node-alice.ops",
        ".".join(("192", "168", "1", "10")),
        ".".join(("node-10", "20", "0", "4")),
        ".".join(("host-100", "64", "1", "2")),
    )
    for label in disallowed:
        with pytest.raises(
            ValueError,
            match="--rpc-source-label matched a disallowed private-infrastructure token",
        ) as exc_info:
            reconcile_publication.validate_publication_rpc_source_label(
                label,
                leak_tokens_path=leak_tokens,
            )
        message = str(exc_info.value)
        assert label not in message
        assert "internal-box" not in message
        assert "alice" not in message


def test_validate_publication_rpc_source_label_fails_closed_on_bad_leak_tokens_file(
    tmp_path: Path,
) -> None:
    bad_regex = tmp_path / "bad-regex.leak-tokens"
    bad_regex.write_text("# header\n\n[unterminated-secret\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 3") as regex_exc:
        reconcile_publication.validate_publication_rpc_source_label(
            "core-reference",
            leak_tokens_path=bad_regex,
        )
    assert "unterminated-secret" not in str(regex_exc.value)
    assert "unterminated-secret" not in "".join(
        traceback.format_exception(regex_exc.value)
    )

    bad_utf8 = tmp_path / "bad-utf8.leak-tokens"
    bad_utf8.write_bytes(b"\xff\xfe-secret-token")
    with pytest.raises(
        ValueError,
        match="unable to read private-infrastructure .leak-tokens file",
    ) as utf8_exc:
        reconcile_publication.validate_publication_rpc_source_label(
            "core-reference",
            leak_tokens_path=bad_utf8,
        )
    assert "secret-token" not in str(utf8_exc.value)
    assert "secret-token" not in "".join(traceback.format_exception(utf8_exc.value))

    broken_link = tmp_path / "broken.leak-tokens"
    broken_link.symlink_to(tmp_path / "missing-target")
    with pytest.raises(
        ValueError,
        match="unable to read private-infrastructure .leak-tokens file",
    ):
        reconcile_publication.validate_publication_rpc_source_label(
            "core-reference",
            leak_tokens_path=broken_link,
        )


def test_validate_publication_rpc_source_label_discovers_primary_checkout_in_worktree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = tmp_path / "primary"
    linked = tmp_path / "linked"
    primary.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=primary, check=True)
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=primary, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=primary, check=True)
    (primary / "README.md").write_text("seed\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=primary, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=primary, check=True)
    subprocess.run(
        ["git", "worktree", "add", "-q", str(linked), "-b", "wt"],
        cwd=primary,
        check=True,
    )
    (primary / ".leak-tokens").write_text("primary-secret-host\n", encoding="utf-8")
    assert not (linked / ".leak-tokens").exists()

    monkeypatch.setattr(reconcile_publication, "PROJECT_ROOT", linked)
    reconcile_publication.validate_publication_rpc_source_label("core-reference")

    with pytest.raises(
        ValueError,
        match="--rpc-source-label matched a disallowed private-infrastructure token",
    ) as exc_info:
        reconcile_publication.validate_publication_rpc_source_label(
            "primary-secret-host"
        )
    assert "primary-secret-host" not in str(exc_info.value)


def test_ancestry_cli_enforces_leak_tokens_on_publication_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ancestry = _load_ancestry_module()
    fake_repo = tmp_path / "repo"
    fake_repo.mkdir()
    (fake_repo / ".leak-tokens").write_text(
        "# synthetic tokens\n\nmy-private-host\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reconcile_publication, "PROJECT_ROOT", fake_repo)
    monkeypatch.delenv("BTC_RPC_SOURCE_LABEL", raising=False)

    out = tmp_path / "out"
    base_args = [
        "--results-dir",
        str(out / "results"),
        "--parent-verdicts-csv",
        str(out / "parents.csv"),
        "--observations-csv",
        str(out / "observations.csv"),
        "--error-candidates-csv",
        str(out / "errors.csv"),
    ]

    def fail_if_baseline_loaded(*_args, **_kwargs):
        raise AssertionError("disallowed labels must fail before baseline load")

    monkeypatch.setattr(ancestry, "load_publication_baseline", fail_if_baseline_loaded)

    ip_label = ".".join(("node-192", "168", "0", "9"))
    for bad_label in ("my-private-host", ip_label):
        with pytest.raises(SystemExit, match="2"):
            ancestry.main(
                ["--check-mainchain", "--rpc-source-label", bad_label, *base_args]
            )
        err = capsys.readouterr().err
        assert (
            "--rpc-source-label matched a disallowed private-infrastructure token"
            in err
        )
        assert bad_label not in err

    monkeypatch.setenv("BTC_RPC_SOURCE_LABEL", "my-private-host")
    with pytest.raises(SystemExit, match="2"):
        ancestry.main(["--check-mainchain", *base_args])
    env_err = capsys.readouterr().err
    assert (
        "--rpc-source-label matched a disallowed private-infrastructure token"
        in env_err
    )
    assert "my-private-host" not in env_err
    monkeypatch.delenv("BTC_RPC_SOURCE_LABEL")

    def stop_at_baseline(*_args, **_kwargs):
        raise ValueError("reached-baseline-gate")

    monkeypatch.setattr(ancestry, "load_publication_baseline", stop_at_baseline)
    with pytest.raises(SystemExit, match="2"):
        ancestry.main(
            ["--check-mainchain", "--rpc-source-label", "core-reference", *base_args]
        )
    assert "reached-baseline-gate" in capsys.readouterr().err

    def stop_at_discovery(*_args, **_kwargs):
        raise ValueError("reached-discovery-gate")

    monkeypatch.setattr(
        ancestry, "select_foundation_classifier_family", stop_at_discovery
    )
    with pytest.raises(SystemExit, match="2"):
        ancestry.main(
            ["--allow-partial", "--rpc-source-label", "my-private-host", *base_args]
        )
    partial_err = capsys.readouterr().err
    assert "reached-discovery-gate" in partial_err
    assert "disallowed private-infrastructure token" not in partial_err


def test_validate_publication_rpc_source_label_posix_ere_semantics(
    tmp_path: Path,
) -> None:
    tokens = tmp_path / ".leak-tokens"
    tokens.write_text(
        "internal-box-[[:digit:]]+\n[[:upper:]]+-gateway\n-rack-[[:alnum:]]+\n",
        encoding="utf-8",
    )
    for rejected in (
        "internal-box-02",
        "CORP-gateway",
        "dc-rack-a9",
        "core-reference\ninternal-box-02",
    ):
        with pytest.raises(ValueError) as exc_info:
            reconcile_publication.validate_publication_rpc_source_label(
                rejected, leak_tokens_path=tokens
            )
        assert "disallowed private-infrastructure token" in str(exc_info.value)
        assert rejected.splitlines()[0] not in str(exc_info.value) or (
            rejected.startswith("core-reference")
        )

    reconcile_publication.validate_publication_rpc_source_label(
        "core-reference", leak_tokens_path=tokens
    )
