# SPDX-FileCopyrightText: 2026 Alberto P
# SPDX-License-Identifier: MPL-2.0

"""The Claude Code hook that keeps execution on the host to an allowlist (.claude/hooks/host_exec_guard.py).

Three outcomes: allowed (nothing printed), ask (a prompt to the developer) and denied. Most commands here are real
ones from past sessions, with the paths made generic."""

import importlib.util
import io
import json
import shutil
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("host_exec_guard", ROOT / ".claude" / "hooks" / "host_exec_guard.py")
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

PROJECT = "/work/appjail"
CLEAN = {"tests/vm/test.sh", "tests/vm/ssh.sh", "tests/vm/sync.sh", "tests/vm/start.sh", "tests/vm/down.sh",
         "tests/container/run.sh"}
SP = "/tmp/claude-UID/s/1/scratchpad"


def verdict(command):
    """None (allowed), or ("ask" | "deny", reason)."""
    return guard.check(command, PROJECT, lambda path: path in CLEAN)


POLICY = guard.Policy(gh_repos=["owner/scratch"], data_dirs=["analysis", "docs/data"])


def verdict_with_policy(command):
    return guard.check(command, PROJECT, lambda path: path in CLEAN, POLICY)


ALLOWED = [
    "git status",
    "git log --oneline -5 -- src/appjail/gui/app.py",
    "git -C /work/appjail diff --stat",
    "git config core.hooksPath",
    "git config --get user.name",
    "git add src/x.py && git commit -q -F - <<'EOF'\ngui: a message with $(rm -rf ~) and `id` in it\n\nbody\nEOF\ngit log -1",
    "tests/vm/test.sh -q",
    "./tests/vm/ssh.sh 'cd ~/appjail && python3 -m pytest -q'",
    "GUEST=ubuntu tests/vm/test.sh",
    "PARALLEL=0 tests/vm/test.sh",
    "$CLAUDE_PROJECT_DIR/tests/container/run.sh check",
    "/work/appjail/tests/vm/start.sh",
    f"tests/vm/ssh.sh 'cat > ~/appjail/tests/t.py' < {SP}/t.py",
    "tests/vm/test.sh 2>&1 | tail -6",
    "ls $(git rev-parse --show-toplevel)",
    "grep -rn 'geometry' src/ | head -50; sed -n 1,40p tests/vm/sync.sh",
    "sed -n 's/a/b/gp' file",
    "cat .gitignore | head -30",
    "find docs -name '*.md' -newer x",
    "gh run list --limit 5",
    "gh run view 123 --log-failed",
    "gh api repos/o/r/actions/runs",
    "gh pr close 15",
    "gh pr reopen 15",
    "tests/vm/ssh.sh true >/dev/null 2>&1 && echo UP || echo DOWN",
    "for f in a b; do tests/vm/ssh.sh true; done",
    "if test -f x; then cat x; fi",
    "{ ls; echo; }",
    "ls # a note",
    f"echo hi > {SP}/out.txt",
    # waiting, grouping, wrappers: what the guest workflows are made of
    "for i in $(seq 1 40); do tests/vm/ssh.sh true 2>/dev/null && break; sleep 3; done; tests/vm/ssh.sh 'sudo true' | tail -2",
    "until gh run view 46270354736 --json status --jq .status | grep -q completed; do sleep 30; done",
    "until GUEST=ubuntu tests/vm/ssh.sh true 2>/dev/null; do sleep 5; done; GUEST=ubuntu tests/vm/test.sh -q | tail -15",
    "(tests/vm/ssh.sh true 2>/dev/null && echo up) || (tests/vm/start.sh && echo started)",
    f"(GUEST=fedora tests/vm/start.sh; GUEST=fedora tests/vm/test.sh -q -p no:cacheprovider) > {SP}/fedora.log 2>&1; tail -3 {SP}/fedora.log",
    ("while true; do s=$(gh run view 1 --json status --jq .status 2>&1 || true); "
     "case \"$s\" in completed*) echo \"CI: $s\"; break;; esac; sleep 30; done"),
    "case $x in a|b) ls;; (c) cat x;; *) echo none;; esac",
    "case $x in\n  a) ls ;;\nesac",
    "for g in ubuntu fedora; do echo \"== $g\"; GUEST=$g timeout 30 tests/vm/ssh.sh 'fc-list' 2>&1 | head -3; done",
    "timeout -k 5 60 tests/vm/test.sh",
    "time tests/vm/test.sh",
    "export GUEST=debian-compositors && tests/vm/ssh.sh true && tests/vm/sync.sh",
    "unset GUEST",
    "GITHUB_TOKEN= GH_TOKEN= gh run view 46206421377 --log 2>&1 | grep -E 'FAILED' | head -n 20",
    "tests/vm/down.sh; GUEST=ubuntu tests/vm/down.sh; pgrep -a qemu-system || echo 'no qemu running'",
    "[[ -f x && -d y ]] && echo both",
    "echo $((1 + 2))",
    "cd /work/appjail && git status && cd docs && ls",
    "awk 'length > 120 {print FILENAME\": \"FNR}' docs/a.md docs/b.md",
    "grep -oE 'def [a-z_]+' f | awk '{print $2}' | sort -u",
    "sed -n '3740,3800p' | awk -F: -v n=2 '$1 == \"a\" || $2 > n {print $1}'",
    # the scratchpad is the agent's own
    f"mkdir -p {SP}/shots && tests/vm/ssh.sh 'tar -C /tmp/shots -cf - a.png' > {SP}/a.tar",
    f"SP={SP}; mkdir -p $SP/shots && cp $SP/a.png $SP/shots/b.png && rm $SP/a.png",
    f"S={SP} && rm -rf \"$S/shots\"",
    f"cp -r {SP}/a {SP}/b; mv {SP}/b {SP}/c; touch {SP}/d; rm -rf {SP}/c",
    f"tests/vm/ssh.sh 'cat x' | tee {SP}/x.txt",
    f"cd {SP} && mkdir out && cp a.png out/ && rm -r out",
    f"tar cf {SP}/x.tar -C {SP} a b && tar tf {SP}/x.tar",
    f"(cd {SP} && rm -f a); ls",
    f"cd {SP} && cp a b && rm a",
    f"cd /work/appjail && S={SP} && tests/vm/ssh.sh 'cat x' > $S/a.png; ls -l $S/a.png",
    f"git commit -q -am msg && SP={SP} && tests/vm/ssh.sh true && rm -rf $SP/shots && mkdir $SP/shots",
    "tests/vm/ssh.sh 'cd ~/appjail && python3 - <<\"EOF\"\nprint(1)\nEOF' | tail -3",
    "gh auth status 2>&1 | head",
    "case x in (x) echo matched;; esac",
    "case x in\n (a|b) ls;;\n *) echo none;;\nesac",
    "sed -n -e 1,3p file | head",
    "sed -n -- 1,3p file",
    f"S={SP}; echo x > \"$S/a\"; echo '$S' > /dev/null; echo \\$S >/dev/null",
    f"cd {SP} && (true; true) && rm a",  # the chain goes on past a group
    "sed --line-length=10 -n 1p file",
    "sed --quiet --expression=1p file",
    f"cp {SP}/a {SP}/dir/",
    f"cp -t {SP}/dir {SP}/a {SP}/b",
    f"rm -r {SP}/x/y",
    f"rm -rf {SP}/s1/scratchpad/x; rm -r /tmp/claude-UID/s/1/scratchpad",
]

ASKED = [
    "tests/vm/new.sh",  # not tracked, or changed since HEAD
    "GUEST=ubuntu tests/vm/new.sh",
    "timeout 5 tests/vm/new.sh",
    "echo x > src/appjail/cli.py",
    "cat x > measure.py",
    "echo x | tee out",
    f"cp {SP}/add-light.png docs/assets/screenshots/add-light.png",
    f"S={SP}; cp $S/add-light.png docs/assets/screenshots/add-light.png",
    "cp --target-directory=docs/assets x.png",
    "tests/vm/ssh.sh 'cd ~/appjail/src/appjail/gui && tar cf - drawn.zip' | tar xf - -C src/appjail/gui",
    f"tar xf {SP}/x.tar -C {SP}",
    "echo a#b; rm -rf x",
    "{ ls; rm x; }",
    "mv a.md b.md",
    "mkdir docs/new",
    "touch docs/x",
    "awk '{print > \"x\"}' f",
    "awk 'BEGIN{system(\"id\")}'",
    "awk '{print | \"sh\"}' f",
    "awk -f prog f",
    "awk '\"id\" | getline x' f",
    "rm -rf $X/x",  # a variable the hook cannot read
    f"rm {SP}/{{a,b}}",
    f"cp x {SP}/a --reflink=always",
    f"tests/vm/ssh.sh true; (cd {SP}; true) | cat; rm a",  # relative to the repository: asks
    f"cd {SP} || true; rm a",  # the cd may have failed
    f"true && cd {SP}; rm a",  # and may not have run
    f"if true; then cd {SP}; fi; rm a",
    f"for d in a; do cd {SP}; done; rm a",
    f"false && S={SP}; rm $S/a",
    f"S={SP}; while true; do rm $S/a; S=/etc; done",
    "cd; rm a",
    # what a `cd` that may have failed leaves behind: the next command runs where the hook cannot tell
    f"cd {SP} && true; echo x > a.txt",
    f"cd {SP} && true; tests/vm/test.sh",
    "cd /work/appjail; tests/vm/test.sh",
    f"REPLY={SP}; read; rm $REPLY/a",
    "tar --create -f x.tar a",
    "tar --create a",
    "rm -r docs",
    "cp x docs/",
    f"cd {SP} && (true; true); printf '' > .claude/hooks/host_exec_guard.py",  # the group does not end the doubt
    "S=; cp \"$S\" docs/",
    "cd tests/vm && S=../../.git/config && cp \"$S\" ./",  # writes tests/vm/config
    "sed -i -e s/a/b/ docs/a.md",
    f"cd {SP} && cd .&& printf ok; printf '' > .claude/hooks/host_exec_guard.py",  # the first cd may have failed
    f"S='{SP}/f .git/config'; echo x | tee $S",  # an unquoted variable splits into two files
    f"S={SP}; mkdir -p '$S'",  # a single-quoted $S is a directory of that name, here
    f"S={SP}; mkdir -p \\$S",
    "sed -i --expression=s/a/b/ docs/a.md",
    "sed -es/a/b/ -i docs/a.md",
    "sed -i.bak s/a/b/ docs/a.md",
    # outward-facing or in-place: a person decides
    "gh pr create --fill",
    "gh pr merge 15",
    "gh pr close 15 --delete-branch",
    "gh pr close 15 --comment x",
    "gh pr close feature-branch",
    "gh pr close",
    "gh api -X DELETE repos/o/r",
    "gh api repos/o/r/issues -f title=x",
    "sed -i s/a/b/ file",
    "sed -i -e s/a/b/ docs/a.md docs/b.md",
    "sed -i.bak 's/a/b/' src/x.py && tests/vm/test.sh -q",
    "x='a[$(id)]'; echo $((x))",
    "n=0; echo $((n+1))",
    "echo $(( seen + 1 ))",
    f"true && S={SP}; rm $S/a",  # the assignment may have been skipped
    f"cd /work/appjail && S={SP}; rm $S/a",
    f"S={SP}; true && S=/etc; rm $S/a",
    f"cd {SP}; rm a",  # the cd may have failed: the rm would then run in the repository
    f"cd {SP} && true || true; rm a",
    f"(cd {SP}; rm a)",
    f"cd {SP} && true; rm a",
    "rm -rf /tmp/claude-UID/s",  # the scratchpads of the other sessions
    "mv /tmp/claude-UID/s/1/scratchpad/a /tmp/claude-UID/s",
]

DENIED = [
    "python3 -c 1",
    "python3 tests/policy_tables.py --write",
    "bash -c ls",
    "sh tests/vm/test.sh",
    "/usr/bin/id",
    "./other.sh",
    "make",
    "ls $(id)",
    "ls `whoami`",
    "diff <(id) x",
    "echo a#b; python3 x",
    "{ ls; python3 x; }",
    "git -c core.pager='sh -c id' log",
    "git config alias.x '!id'",
    "git config --unset core.hooksPath",
    "git rebase -x 'make' main",
    "git submodule foreach id",
    "git fetch --upload-pack=id origin",
    "gh auth status --show-token",
    "gh auth status --show-token=true",
    "gh auth status -at",
    "gh auth token",
    # a recursive operation or a pattern reaches protected paths
    "sed -- 'e id' README.md",
    "sed --line-length 10 -- 'e id' README.md",
    "sed --line-l 10 -- 'e id' README.md",
    "sed --bogus p file",
    "sed --s p file",  # ambiguous: --separate, --silent, --sandbox
    "sed -i .claude/settings.json -e s/old/new/",
    "S=/test.sh; cp \"$S\" tests/vm/",
    "'$CLAUDE_PROJECT_DIR/tests/vm/test.sh'",
    "\\$CLAUDE_PROJECT_DIR/tests/vm/test.sh",
    "sed -n -- 'w out' README.md",
    "case x in x) printf ok;; esac > .claude/hooks/host_exec_guard.py",
    "{ ls; } > .git/config",
    f"S={SP}; echo x > '$S/../.git/config'",  # the single-quoted $S is text: this is .git/config
    "tee .g[i]t/config",
    "rm .cl*/hooks/host_exec_guard.py",
    "tee tests/vm/[s]sh.sh",
    "rm -r t*",
    f"cp {SP}/test.sh tests/vm/",
    f"cp {SP}/test.sh tests/vm",  # a directory, which the hook does not look at
    f"cp -t tests/vm {SP}/test.sh",
    f"cp {SP}/run.sh {SP}/b tests/container",
    "rm -r tests",
    "rm -rf .",
    "rm -r tests/vm",
    "rm tests/vm/*",
    "rm -rf tests/*",
    "mv tests old-tests",
    "cp x tests/vm/*",
    "tar --create --file=/etc/x a",
    "tar -c --append -f .claude/x a",
    "sed -i --expression=s/a/b/ .claude/settings.json",
    "sed -es/a/b/ -i .git/config",
    "sed -i.sh s/a/b/ tests/vm/x",  # the backup would be a repository script
    "sed -i.b/x s/a/b/ f",
    "gh alias set x '!id'",
    "gh extension exec x",
    "find . -exec id \\;",
    "find . -delete",
    "sed -i s/a/b/ .claude/settings.json",
    "sed -i s/a/b/ /etc/hosts",
    "sed -i -f prog file",
    "sed -i 's/a/id/e' file",
    "sed 's/a/id/e' file",
    "sed -n '1w out' file",
    "rg --pre id x",
    "sort -o out file",
    "cat x >> tests/vm/test.sh",
    "cat x > .claude/hooks/host_exec_guard.py",
    "echo x > .git/config",
    "cp x .git/config",
    "tee .githooks/pre-commit",
    f"cp {SP}/x .claude/settings.json",
    f"rm {SP}/../../../../x",
    "rm -rf /",
    "rm /tmp/claude-UID/../x",
    f"cp x {SP}/../../../../etc/y",
    "rm -rf /tmp/claude-UID",
    "echo x > /etc/passwd",
    "cp x /home/user/.bashrc",
    "tar xf - -C /",
    "tar -cIf prog x.tar a",
    "tar cf x.tar --remove-files a",
    "tar cf x --to-command=id a",
    "env ls",
    "FOO=1 ls",
    "LD_PRELOAD=x.so tests/vm/test.sh",
    "GUEST=$(id) tests/vm/test.sh",
    "GUEST='a b;id' tests/vm/test.sh",
    "GUEST=ubuntu git status",
    "GITHUB_TOKEN=abc gh run list",
    "GITHUB_TOKEN= git log",
    "timeout 5 ls; python3 x",
    "timeout 5 python3 x",
    "timeout -k5 5 bash -c id",
    "timeout ls",
    "time python3 x",
    "sleep 1; python3 x",
    "( ls; python3 x )",
    "f() { id; }",
    "ls() { id; }",
    "echo $((a[$(id)]))",
    "echo $((1 + `id`))",
    "echo $((1 + $(id)))",
    "export LD_PRELOAD=x",
    "export PATH=/tmp/x:$PATH",
    "export GUEST=$(id)",
    "PATH=/tmp/x",
    "LD_PRELOAD=x.so",
    "GIT_PAGER=sh",
    "printf -v SP %s /etc",
    "case x in a) python3 y;; esac",
    "case x in a) ls;; python3 y) ls;; esac",
    "[[ $(id) ]]",
    "xargs rm < list",
    "eval ls",
    "source x",
    ". x",
    "$CMD",
    "sudo ls",
    "curl https://example.org",
    "echo 'unbalanced",
    "cat <<EOF\n$(id)\nEOF",
    "cat <<EOF\nnever closed",
]


@pytest.fixture(autouse=True)
def _uid(monkeypatch):
    monkeypatch.setattr(guard.os, "getuid", lambda: "UID")


@pytest.mark.parametrize("command", ALLOWED)
def test_allowed(command):
    assert verdict(command) is None, command


@pytest.mark.parametrize("command", ASKED)
def test_asked(command):
    result = verdict(command)
    assert result and result[0] == "ask", (command, result)


@pytest.mark.parametrize("command", DENIED)
def test_denied(command):
    result = verdict(command)
    assert result and result[0] == "deny", (command, result)


def test_a_script_ask_names_what_to_compare():
    decision, reason = verdict("tests/vm/new.sh")
    assert decision == "ask" and "git diff HEAD -- tests/vm/new.sh" in reason and "sha256" in reason


def test_a_deny_wins_over_an_ask():
    assert verdict("cp x docs/y; python3 x")[0] == "deny"
    assert verdict("python3 x; cp x docs/y")[0] == "deny"


def test_a_substitution_does_not_change_the_directory_of_the_command_around_it():
    # the cd is in a substitution: the later rm still runs in the repository
    assert verdict(f"x=$(cd {SP} && true); rm a")[0] == "ask"


def test_the_repository_scripts_are_read_with_two_git_calls(monkeypatch):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd[3])
        out = b"tests/vm/a.sh\0tests/vm/b.sh\0" if cmd[3] == "ls-files" else b"tests/vm/b.sh\0"
        return type("R", (), {"returncode": 0, "stdout": out})()

    monkeypatch.setattr(guard.subprocess, "run", run)
    tracked = guard.tracked_unmodified("/work/appjail")
    assert tracked("tests/vm/a.sh") and not tracked("tests/vm/b.sh") and not tracked("tests/vm/c.sh")
    assert calls == ["ls-files", "diff-index"]


def test_a_failed_comparison_with_head_is_not_a_clean_script(monkeypatch):
    def run(cmd, **kw):
        ok = cmd[3] == "ls-files"
        return type("R", (), {"returncode": 0 if ok else 128, "stdout": b"tests/vm/a.sh\0" if ok else b""})()

    monkeypatch.setattr(guard.subprocess, "run", run)
    assert not guard.tracked_unmodified("/work/appjail")("tests/vm/a.sh")


def test_an_untracked_script_that_is_a_fifo_is_not_opened():
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "tests" / "vm").mkdir(parents=True)
        guard.os.mkfifo(Path(tmp) / "tests" / "vm" / "x.sh")
        assert "sha256 unavailable" in guard._untracked("tests/vm/x.sh", tmp)


def test_a_link_in_the_temporary_directory_does_not_hide_a_protected_path(monkeypatch):
    monkeypatch.setattr(guard.os, "getuid", lambda: f"test-{guard.os.getpid()}")
    scratch = Path(f"/tmp/claude-test-{guard.os.getpid()}/s/1/scratchpad")
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / ".claude").mkdir()
        scratch.mkdir(parents=True)
        try:
            (scratch / "link").symlink_to(Path(tmp) / ".claude")
            result = guard.check(f"echo x > {scratch}/link/settings.json", tmp, lambda path: True)
            assert result and result[0] == "deny"
            assert guard.check(f"echo x > {scratch}/plain.txt", tmp, lambda path: True) is None
        finally:
            shutil.rmtree(scratch.parents[2])


def test_the_hook_denies_and_asks_through_its_output_and_lets_allowed_commands_through(monkeypatch, capsys):
    monkeypatch.setattr(guard, "tracked_unmodified", lambda project: lambda path: True)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", PROJECT)
    for command, decision in (("python3 -c 1", "deny"), ("cp x docs/y", "ask"), ("git status", None)):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})))
        assert guard.main() == 0
        out = capsys.readouterr().out
        if decision:
            output = json.loads(out)["hookSpecificOutput"]
            assert output["hookEventName"] == "PreToolUse" and output["permissionDecision"] == decision
            assert output["permissionDecisionReason"].startswith("host-exec-guard: ")
        else:
            assert out == ""


def test_settings_run_the_hook_and_block_reads_and_edits():
    settings = json.loads((ROOT / ".claude" / "settings.json").read_text())
    hook = settings["hooks"]["PreToolUse"][0]
    assert hook["matcher"] == "Bash"
    assert "host_exec_guard.py" in hook["hooks"][0]["command"]
    perms = settings["permissions"]
    assert perms["blockReadsOutsideWorkingDirectories"] is True
    assert perms["disableBypassPermissionsMode"] == "disable"
    assert {"Edit(./.claude/**)", "Edit(./.git/**)", "Edit(./.githooks/**)"} <= set(perms["deny"])


# What a policy (.claude/hook-policy.json) lets through: pull requests of a listed repository and writes into a data
# directory. Without the policy every one of these asks.
POLICY_ALLOWED = [
    "gh pr create -R owner/scratch --base main --head release/v1 --title v1 --body notes",
    "gh pr merge 5 --merge --repo owner/scratch",
    "gh pr merge 5 --merge --repo=owner/scratch --delete-branch",
    "gh pr comment 5 -R Owner/Scratch --body '@bot review'",
    "gh pr close 5 -Rowner/scratch",
    # an option takes its value whatever it looks like, as gh reads it: these name no other repository
    "gh pr create -R owner/scratch --title -Rowner/other --body x",
    "gh pr comment 5 -R owner/scratch --body --attach",
    "gh pr merge 5 -R owner/scratch --squash --delete-branch --subject 'a title'",
    "ls > analysis/out.txt",
    f"cp {SP}/new.json analysis/curation.json",
    "cp x docs/data/y.json",
    "sed -i 's/a/b/' analysis/triage.jq",
    "echo x | tee analysis/a.json",
]
# a `for` variable over literal names is known to each of them, with or without a policy
LOOP_ALLOWED = [
    f"for t in v0.1.0 v0.1.1; do echo x > {SP}/$t.json; done",
    f"R={SP}/raw; for t in v1 v2; do echo x > $R/$t.json; done",
    f"for t in a b; do for u in c d; do echo x > {SP}/$t-$u.json; done; done",
]
POLICY_LOOP_ALLOWED = [
    "for t in a b; do echo x > analysis/$t.json; done",
    "for t in a; do for u in $t; do echo x > analysis/$u.json; done; done",  # a loop of one value is a plain variable
    "for r in scratch; do gh pr merge 5 -R owner/$r; done",
    "for t in a; do :; done; t=b; echo x > analysis/$t.json",
    "for t in a b; do (for t in c; do :; done); echo x > analysis/$t; done",  # a subshell does not end the outer alias
]
POLICY_ASKED = [
    "gh pr merge 5 --merge --repo owner/other",
    "gh pr merge 5 --merge",
    "gh pr create -R owner/scratch --body-file notes.md",
    "gh pr create -R owner/scratch --body-file=notes.md",
    "gh pr create -R owner/scratch -Fnotes.md",
    'gh pr comment 5 -R owner/scratch --body "$(cat x)"',
    "gh pr comment 5 -R owner/scratch --body $X",
    "gh pr merge 5 -R owner/scratch -R owner/other",
    "gh pr merge 5 -R owner/scratch/extra",
    "gh release create v1 -R owner/scratch",
    "gh api -X POST repos/owner/scratch/issues",
    # only the options of the table, one number for the pull request, and -R as an option of its own
    "gh pr comment 5 -R owner/scratch --body notes --attach /p/private.png",
    "gh pr comment 5 -R owner/scratch --body notes --attach=/p/private.png",
    "gh pr comment 5 --body -Rowner/scratch",
    "gh pr comment 5 --body -R owner/scratch",
    "gh pr merge https://github.com/owner/other/pull/5 --merge -R owner/scratch",
    "gh pr merge https://github.com/owner/scratch/pull/5 --merge -R owner/scratch",
    "gh pr merge feature --merge -R owner/scratch",
    "gh pr merge 5 -R owner/scratch --admin",
    "gh pr merge 5 -R owner/scratch --",
    "gh pr merge 5 6 -R owner/scratch",
    "gh pr merge -R owner/scratch",
    "gh pr merge 5 -R",
    "gh pr create -R owner/scratch --title",
    "gh pr create 5 -R owner/scratch",
    "gh pr create -R owner/scratch --draft=true",
    "gh pr edit 5 -R owner/scratch --title x",
    "gh pr ready 5 -R owner/scratch",
    "gh pr reopen 5 -R owner/scratch",
    # the value of a variable bash computes is not the one the assignment gave
    "for SECONDS in analysis; do echo x > $SECONDS; done",
    "SECONDS=analysis; echo x > $SECONDS",
    "RANDOM=analysis; echo x > $RANDOM",
    "for LINENO in analysis; do echo x > $LINENO; done",
    "PWD=analysis; echo x > $PWD/f",
    # a pattern is placed by its text, not by what it matches
    "printf x | tee analysis/*",
    f"printf x | tee {SP}/*.json",
    "sed -i s/a/b/ analysis/?.jq",
    "rm analysis/old.json",
    "mv analysis/a.json analysis/b.json",
    "tar xf x.tar -C analysis",
    "echo x > docs/y.md",
    "cp x analysis/../docs/y.md",
    "for t in $(ls); do echo x > analysis/$t.json; done",
    "for t in .. a; do echo x > analysis/$t/y; done",
    "for t in a/b c; do echo x > analysis/$t; done",
    "for t in a b; do t=../docs; echo x > analysis/$t/y; done",
    "for t in a b; do echo x; done; echo x > analysis/$t/y",
    "for t in a b; do read t; echo x > analysis/$t/y; done",
    "for t in a b; do echo x > docs/$t; done",
    "echo x > analysis/$UNSET/y",
    # a loop variable of several values is read in full by the path check only: anything else cannot place it
    "for r in scratch other; do gh pr merge 5 -R owner/$r; done",
    "for r in scratch other; do gh pr merge 5 -R $r; done",
    "for t in a b; do for u in $t; do echo x > analysis/$u/y; done; done",
    "for t in analysis .claude; do for u in $t; do echo x > $u/settings.json; done; done",
    "for t in a b; do cp $t analysis/; done",
    "for t in a b; do X=$t; echo x > analysis/$X; done",
    "for t in a b; do (t=c); echo x > analysis/$t; done",
]
POLICY_DENIED = [
    "echo x > .claude/hook-policy.json",
    "cp x analysis/../.claude/settings.json",
    "for t in a b; do echo x > .claude/$t; done",
    "for PATH in a b; do ls; done",
    "for t in a b; do echo x > /etc/$t; done",
    # the alias of a loop variable ends with the loop, with an assignment and with a subshell
    "for t in analysis; do :; done; t=.claude; echo x > $t/settings.json",
    "for t in analysis x; do :; done; t=.claude; echo x > $t/settings.json",
    "t=.claude; (for t in analysis x; do :; done); echo x > $t/settings.json",
    "t=.claude; (for t in analysis x; do :; done; echo x > $t/y); echo x > $t/settings.json",
    "for t in analysis .claude; do echo x > $t/settings.json; done",
]


@pytest.fixture
def tmp_path():
    """A directory of its own: pytest's tmp_path checks the owner with the uid that `_uid` replaces."""
    path = Path(tempfile.mkdtemp())
    yield path
    shutil.rmtree(path)


@pytest.mark.parametrize("command", POLICY_ALLOWED + POLICY_LOOP_ALLOWED)
def test_a_policy_lets_listed_repositories_and_data_directories_through(command):
    assert verdict_with_policy(command) is None, command


@pytest.mark.parametrize("command", POLICY_ALLOWED + POLICY_LOOP_ALLOWED)
def test_without_a_policy_the_same_commands_ask(command):
    result = verdict(command)
    assert result and result[0] == "ask", (command, result)


@pytest.mark.parametrize("command", LOOP_ALLOWED)
def test_a_loop_variable_over_literal_names_is_known(command):
    assert verdict(command) is None, command
    assert verdict_with_policy(command) is None, command


@pytest.mark.parametrize("command", POLICY_ASKED)
def test_a_policy_does_not_let_through_what_it_does_not_name(command):
    result = verdict_with_policy(command)
    assert result and result[0] == "ask", (command, result)


@pytest.mark.parametrize("command", POLICY_DENIED)
def test_a_policy_never_reaches_what_the_hook_protects(command):
    result = verdict_with_policy(command)
    assert result and result[0] == "deny", (command, result)


def test_the_policy_file_keeps_only_entries_the_hook_accepts(tmp_path):
    (tmp_path / ".claude").mkdir()
    entries = {
        "gh_repos": ["a/b", "A/B", "bad", "x/y/z", "c/d e", 7],
        "data_dirs": ["analysis", "./analysis/", ".claude", ".githooks/x", ".", "..", "../x", "/abs", "tests", "tests/vm",
                      "tests/vm/x", "tests/container/y", "docs/data", "a*", "~/x", "{a,b}", 5, ""],
    }
    (tmp_path / ".claude" / "hook-policy.json").write_text(json.dumps(entries))
    policy = guard.load_policy(str(tmp_path))
    assert policy.gh_repos == {"a/b"}
    assert policy.data_dirs == ("analysis", "docs/data")


@pytest.mark.parametrize("text", [None, "not json", "[]", '{"gh_repos": "a/b", "data_dirs": {"x": 1}}'])
def test_a_missing_or_broken_policy_gives_nothing(tmp_path, text):
    if text is not None:
        (tmp_path / ".claude").mkdir()
        (tmp_path / ".claude" / "hook-policy.json").write_text(text)
    policy = guard.load_policy(str(tmp_path))
    assert not policy.gh_repos and not policy.data_dirs


def test_the_committed_policy_is_read_by_the_hook():
    policy = guard.load_policy(str(ROOT))
    assert policy.gh_repos == {"alberto743/appjail-test"}
    assert policy.data_dirs == ("coderabbit-review",)


def test_the_hook_reads_the_policy_of_the_project(tmp_path, monkeypatch, capsys):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "hook-policy.json").write_text('{"data_dirs": ["analysis"]}')
    monkeypatch.setattr(guard, "tracked_unmodified", lambda project: lambda path: True)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    for command, decision in (("echo x > analysis/out", None), ("echo x > docs/out", "ask")):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})))
        assert guard.main() == 0
        out = capsys.readouterr().out
        assert (json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else None) == decision, command


@pytest.mark.parametrize(("command", "hint"), [
    ("echo x > $S/out.json", "$S is not a known literal here"),
    ("cd docs || true; echo x > out.json", "the working directory is not known"),
    ('echo x > "$(pwd)/o"', "command substitution"),
    ("echo x > ~/o", "`~` is not expanded"),
])
def test_an_ask_for_an_unknown_path_says_what_to_change(command, hint):
    result = verdict(command)
    assert result and result[0] == "ask" and hint in result[1], (command, result)


def test_a_link_in_a_data_directory_cannot_carry_a_write_to_a_protected_file(tmp_path):
    project = tmp_path.resolve()
    (project / ".claude").mkdir()
    (project / ".claude" / "settings.json").write_text("{}")
    (project / "analysis").mkdir()
    (project / "analysis" / "leak").symlink_to("../.claude/settings.json")
    (project / "analysis" / "x").symlink_to("../.claude/settings.json")
    policy = guard.Policy(data_dirs=["analysis"])

    def check(command):
        return guard.check(command, str(project), lambda path: True, policy)
    assert check("printf x | tee analysis/leak")[0] == "deny"  # a name is followed to where it leads
    assert check("cp x analysis/")[0] == "deny"  # so is the name a copy into the directory would write
    assert check("printf x | tee analysis/*")[0] == "ask"  # a pattern is not: it asks
    assert check("printf x | tee analysis/new.json") is None


def _random_command(rnd, depth):
    """A random small script of loops, assignments, subshells, `if` and `&&`/`||` that writes to a target made of a
    variable, as (the command as the hook reads it, the same with each write printed instead of made)."""
    variables, words = ["t", "u", "SECONDS", "RANDOM"], ["analysis", ".claude", "x", "a", "b"]

    def target():
        v = rnd.choice(variables)
        return rnd.choice([f"${v}/f", f"analysis/${v}", f"${v}", f"analysis/${v}/g", "analysis/ok", f"${{{v}}}/f"])

    def stmt(level):
        kind = rnd.choice(["write", "write", "assign", "loop", "loop", "sub", "noop", "seq", "gh", "if", "and", "or"]
                          if level else ["write", "assign", "noop"])
        if kind == "write":
            t = target()
            return f"echo x > {t}", f'printf "%s\\n" "{t}"'
        if kind == "gh":
            r = rnd.choice(["$t", "$u", "scratch"])
            return f"gh pr merge 5 -R owner/{r}", f'printf "G:%s\\n" "owner/{r}"'
        if kind in ("assign", "noop"):
            s = f"{rnd.choice(variables)}={rnd.choice(words + ['$t', '$u'])}" if kind == "assign" else ":"
            return s, s
        parts = [stmt(level - 1) for _ in range(rnd.randint(1, 3))]
        if kind == "loop":
            head = f"for {rnd.choice(variables)} in {' '.join(rnd.choice(words + ['$t', '$u']) for _ in parts)}; do "
            return tuple(head + "; ".join(p[i] for p in parts) + "; done" for i in (0, 1))
        if kind in ("and", "or"):
            op = " && " if kind == "and" else " || "
            return tuple(op.join(p[i] for p in parts[:2]) for i in (0, 1))
        if kind == "if":
            return tuple("if :; then " + "; ".join(p[i] for p in parts) + "; fi" for i in (0, 1))
        if kind == "sub":
            return tuple("( " + "; ".join(p[i] for p in parts) + " )" for i in (0, 1))
        return tuple("; ".join(p[i] for p in parts) for i in (0, 1))

    parts = [stmt(depth) for _ in range(rnd.randint(1, 3))]
    return tuple("; ".join(p[i] for p in parts) for i in (0, 1))


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is the oracle")
def test_what_a_policy_lets_through_writes_only_where_it_names():
    """Whatever the hook allows, bash then writes only inside a data directory and merges only in a listed
    repository: the loop variables, assignments and subshells cannot hide another place."""
    import random
    import subprocess
    rnd = random.Random(20260101)
    allowed = 0
    for _ in range(1500):
        command, oracle = _random_command(rnd, 3)
        if verdict_with_policy(command):
            continue
        allowed += 1
        out = subprocess.run(["bash", "-c", oracle], capture_output=True, text=True, cwd=tempfile.gettempdir(),
                             check=False).stdout.split("\n")
        for line in filter(None, out):
            ok = line == "G:owner/scratch" if line.startswith("G:") else line == "analysis" or line.startswith("analysis/")
            assert ok, (command, line)
    assert allowed > 100  # the generator reaches commands the hook accepts
