
#!/usr/bin/env python3
from __future__ import annotations

"""FindGitCreds - Git repository history credential scanner."""

import argparse
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

BANNER = r"""
    _______           _________ __  ______              __
   / ____(_)___  ____/ / ____(_) /_/ ____/_______  ____/ /____
  / /_  / / __ \/ __  / / __/ / __/ /   / ___/ _ \/ __  / ___/
 / __/ / / / / / /_/ / /_/ / / /_/ /___/ /  /  __/ /_/ (__  )
/_/   /_/_/ /_/\__,_/\____/_/\__/\____/_/   \___/\__,_/____/

FindGitCreds
Coded by Wessel van Aardt
Version: 1.1
"""

BASE_DIR = Path("/mnt/data/FindGITCreds")
TMP_ROOT = Path("/mnt/data/tmp")
HISTORY_ROOT = BASE_DIR / "history-dumps"

# Credential and sensitive information detection patterns.
# Categories help distinguish likely credentials from general references.

SEARCH_PATTERNS = {

    "STRONG CREDENTIAL INDICATORS": [
        r'\bpassword\s*[:=]',
        r'\bpasswd\s*[:=]',
        r'\bpwd\s*[:=]',
        r'\bsecret\s*[:=]',
        r'\bclient_secret\s*[:=]',
        r'\bapi[_-]?key\s*[:=]',
        r'\baccess[_-]?key\s*[:=]',
        r'\bsecret[_-]?key\s*[:=]',
        r'\bprivate[_-]?key\s*[:=]',
        r'\baccess[_-]?token\s*[:=]',
        r'\bauth[_-]?token\s*[:=]',
        r'\brefresh[_-]?token\s*[:=]',
        r'\bBearer\s+[A-Za-z0-9._~+/=-]+',
        r'\bBasic\s+[A-Za-z0-9+/=]+',
        r'\bBEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY\b',
        r'\bAKIA[0-9A-Z]{16}\b',
        r'\bASIA[0-9A-Z]{16}\b',
        r'://[^/\s:@]+:[^/\s@]+@',
        r'\b(?:MYSQL|POSTGRES|DATABASE|DB)_PASSWORD\s*=',
        r'\bSMTP_PASSWORD\s*=',
        r'\bAWS_SECRET_ACCESS_KEY\s*=',
    ],

    "USERNAME AND ACCOUNT REFERENCES": [
        r'\buser(?:name|id)?\b',
        r'\blogin\b',
        r'\baccount\b',
        r'\bauthentication\b',
        r'\bcredentials?\b',
    ],

    "PASSWORD AND SECRET REFERENCES": [
        r'\bpass(?:word|wd)?\b',
        r'\bpwd\b',
        r'\bsecret\b',
        r'\bcredential\b',
    ],

    "API AND CLOUD CREDENTIAL REFERENCES": [
        r'\bapi[_-]?key\b',
        r'\baccess[_-]?key\b',
        r'\bsecret[_-]?key\b',
        r'\bclient[_-]?secret\b',
        r'\baws[_-]?(?:access|secret)\b',
        r'\bazure\b',
        r'\bgcp\b',
        r'\bservice[_-]?account\b',
    ],

    "TOKEN AND AUTHENTICATION REFERENCES": [
        r'\btoken\b',
        r'\bbearer\b',
        r'\boauth\b',
        r'\bjwt\b',
        r'\bauthorization\b',
        r'\bauth[_-]?token\b',
        r'\baccess[_-]?token\b',
        r'\brefresh[_-]?token\b',
        r'\bsession[_-]?id\b',
    ],

    "SSH AND CERTIFICATE REFERENCES": [
        r'\bprivate[_-]?key\b',
        r'\bpublic[_-]?key\b',
        r'\bssh[_-]?key\b',
        r'\bid_rsa\b',
        r'\bid_ed25519\b',
        r'\.pem\b',
        r'\.p12\b',
        r'\.pfx\b',
        r'BEGIN CERTIFICATE',
    ],

    "DATABASE AND CONNECTION REFERENCES": [
        r'\bconnection[_-]?string\b',
        r'\bdatabase[_-]?password\b',
        r'\bdb[_-]?(?:user|pass|password)\b',
        r'\bmysql\b',
        r'\bpostgres(?:ql)?\b',
        r'\bmongodb\b',
        r'\bredis\b',
    ],

}

CONTEXT_LINES = 1
CASE_INSENSITIVE = True


def run(command: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )


def validate_git_url(value: str) -> str:
    value = value.strip()
    parsed = urlparse(value)

    if parsed.scheme in {"https", "http"} and parsed.netloc:
        return value

    if re.match(r"^[^@\s]+@[^:\s]+:.+\.git$", value):
        return value

    raise argparse.ArgumentTypeError(
        "Provide an HTTPS/HTTP Git URL or an SSH Git URL"
    )


def safe_name(repo_url: str) -> str:
    tail = repo_url.rstrip("/").split("/")[-1].removesuffix(".git")
    cleaned = re.sub(
        r"[^A-Za-z0-9_.-]+", "_", tail
    ).strip("._-")

    return cleaned or "repository"


def export_full_history(
    repo_dir: Path,
    output_file: Path
) -> tuple[int, int]:

    """Export commit metadata, changed paths, and full patches."""

    command = [
        "git", "log", "--all", "--full-history",
        "--date=iso-strict",
        "--format=\n===== COMMIT %H =====%nAuthor: %an <%ae>%nDate: %ad%nCommitter: %cn <%ce>%nCommit date: %cI%nSubject: %s%nRefs: %D",
        "--raw", "--patch", "--binary",
    ]

    with output_file.open(
        "w", encoding="utf-8", errors="replace"
    ) as output:

        result = subprocess.run(
            command,
            cwd=str(repo_dir),
            text=True,
            stdout=output,
            stderr=subprocess.PIPE,
            check=False,
        )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or f"git log exited with {result.returncode}"
        )

    commits = run(
        ["git", "rev-list", "--all", "--count"],
        cwd=repo_dir
    )

    refs = run(
        ["git", "for-each-ref", "--format=%(refname)"],
        cwd=repo_dir
    )

    if commits.returncode or refs.returncode:
        raise RuntimeError("Could not enumerate commits or refs")

    return (
        int(commits.stdout.strip() or "0"),
        sum(bool(x.strip()) for x in refs.stdout.splitlines())
    )


def compile_patterns() -> dict[str, list[re.Pattern]]:
    """Compile all configured search expressions."""

    flags = re.IGNORECASE if CASE_INSENSITIVE else 0

    return {
        category: [
            re.compile(pattern, flags)
            for pattern in patterns
        ]
        for category, patterns in SEARCH_PATTERNS.items()
    }


def grep_with_context(source: Path, report: Path) -> int:

    """Search exported history and generate a contextual report."""

    compiled = compile_patterns()

    lines = source.read_text(
        encoding="utf-8",
        errors="replace"
    ).splitlines()

    matches = {}

    for index, line in enumerate(lines):

        triggered = []

        for category, patterns in compiled.items():

            if any(pattern.search(line) for pattern in patterns):
                triggered.append(category)

        if triggered:
            matches[index] = triggered

    # Merge overlapping context windows.

    ranges: list[tuple[int, int]] = []

    for index in matches:

        first = max(0, index - CONTEXT_LINES)
        last = min(len(lines) - 1, index + CONTEXT_LINES)

        if ranges and first <= ranges[-1][1] + 1:

            ranges[-1] = (
                ranges[-1][0],
                max(ranges[-1][1], last)
            )

        else:
            ranges.append((first, last))

    with report.open("w", encoding="utf-8") as output:

        output.write("FindGitCreds - Git history credential scan\n")
        output.write("=" * 60 + "\n")
        output.write(f"Source file : {source}\n")
        output.write(f"Ignore case : {CASE_INSENSITIVE}\n")
        output.write(f"Context     : {CONTEXT_LINES} lines before/after\n")
        output.write(f"Matches     : {len(matches)}\n\n")

        output.write("Search categories:\n")

        for category, patterns in compiled.items():
            output.write(
                f"  - {category}: {len(patterns)} patterns\n"
            )

        output.write("\n" + "=" * 60 + "\n\n")

        if not matches:

            output.write("No matches found.\n")

        else:

            for first, last in ranges:

                for i in range(first, last + 1):

                    if i in matches:

                        categories = ", ".join(matches[i])

                        output.write(
                            f">>> MATCH [{categories}]\n"
                        )

                        output.write(
                            f">{i + 1}: {lines[i]}\n"
                        )

                    else:

                        output.write(
                            f" {i + 1}: {lines[i]}\n"
                        )

                output.write("\n" + "-" * 60 + "\n\n")

    return len(matches)


def main() -> int:

    print(BANNER)

    parser = argparse.ArgumentParser(
        description=(
            "Clone a Git repository, export its available "
            "history, and search for potential credentials."
        )
    )

    parser.add_argument(
        "git_url",
        type=validate_git_url,
        help="Remote Git repository URL"
    )

    parser.add_argument(
        "--keep-workdir",
        action="store_true",
        help="Keep the temporary clone"
    )

    args = parser.parse_args()

    if shutil.which("git") is None:

        print(
            "[!] git was not found in PATH",
            file=sys.stderr
        )

        return 2

    for directory in (BASE_DIR, TMP_ROOT, HISTORY_ROOT):
        directory.mkdir(parents=True, exist_ok=True)

    timestamp = (
        datetime.now(timezone.utc)
        .astimezone()
        .strftime("%Y%m%d_%H%M%S")
    )

    repo_name = safe_name(args.git_url)

    work_dir = TMP_ROOT / (
        f"findgitcreds_{repo_name}_{timestamp}"
    )

    clone_dir = work_dir / "repo"

    history_dir = HISTORY_ROOT / (
        f"{repo_name}_{timestamp}"
    )

    history_file = history_dir / "full_history.txt"

    grep_report = history_dir / "credential_matches.txt"

    work_dir.mkdir(parents=True, exist_ok=False)
    history_dir.mkdir(parents=True, exist_ok=False)

    try:

        print(f"[+] Repository        : {args.git_url}")
        print(f"[+] Temporary folder  : {work_dir}")
        print(f"[+] History export    : {history_file}")
        print(f"[+] Search categories : {len(SEARCH_PATTERNS)}")

        total_patterns = sum(
            len(patterns)
            for patterns in SEARCH_PATTERNS.values()
        )

        print(f"[+] Total patterns    : {total_patterns}")

        print(
            "\n[1/3] Cloning repository and fetching all branches/tags..."
        )

        clone = run([
            "git", "clone",
            "--no-checkout",
            "--no-single-branch",
            args.git_url,
            str(clone_dir)
        ])

        if clone.returncode:

            print(clone.stdout.rstrip())
            return 3

        fetch = run(
            ["git", "fetch", "--all", "--tags", "--prune"],
            cwd=clone_dir
        )

        if fetch.returncode:

            print(fetch.stdout.rstrip())
            return 3

        print("[+] Clone and fetch completed.")

        print(
            "\n[2/3] Exporting commit metadata, changed paths "
            "and complete patches..."
        )

        commits, refs = export_full_history(
            clone_dir,
            history_file
        )

        print(
            f"[+] Exported {commits} commits across {refs} refs."
        )

        print(
            f"[+] History size: {history_file.stat().st_size:,} bytes"
        )

        print(
            "\n[3/3] Searching exported history for "
            "credential indicators..."
        )

        count = grep_with_context(
            history_file,
            grep_report
        )

        print(f"[+] Matching lines : {count}")
        print(f"[+] Search report  : {grep_report}")
        print(f"[+] Full history   : {history_file}")

        if count:

            print(
                f"\n[+] Found {count} matching line(s). "
                "Displaying results:\n"
            )

            report_text = grep_report.read_text(
                encoding="utf-8",
                errors="replace"
            )

            print(
                report_text.split(
                    "=" * 60 + "\n\n",
                    1
                )[-1]
            )

        else:

            print(
                "[i] No matches found for the configured patterns."
            )

        return 0

    except (OSError, RuntimeError, ValueError, re.error) as exc:

        print(f"[!] Error: {exc}", file=sys.stderr)
        return 4

    finally:

        if args.keep_workdir:

            print(
                f"[i] Temporary clone retained: {work_dir}"
            )

        else:

            shutil.rmtree(
                work_dir,
                ignore_errors=True
            )

            print(
                f"[+] Temporary clone removed: {work_dir}"
            )

        print(
            f"[+] History and grep report retained: {history_dir}"
        )


if __name__ == "__main__":
    raise SystemExit(main())
