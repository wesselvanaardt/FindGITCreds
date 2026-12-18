# FindGitCreds

**FindGitCreds** is a Python-based security assessment tool designed to identify potentially exposed credentials and sensitive information within Git repositories.

The tool clones a specified Git repository, retrieves its available branches and tags, exports the accessible Git commit history, and scans historical commits and code changes for credential-related patterns.

Unlike basic searches that inspect only the current repository files, FindGitCreds examines the exported Git history, helping identify credentials and sensitive information that may have been committed in the past, even if subsequently removed from the latest version of the code.

## Features

- **Git Repository Cloning:** Clones remote repositories using HTTPS, HTTP or SSH.
- **Full History Analysis:** Retrieves available branches and tags and exports accessible commit history.
- **Historical Code Inspection:** Examines commit metadata, changed files and patches.
- **Credential Detection:** Searches for common credential-related indicators, including usernames, passwords, API keys, access tokens, secrets and authentication information.
- **SSH and Certificate Detection:** Identifies references to private keys, SSH keys and certificate files.
- **Cloud and Database Credential Detection:** Searches for AWS, Azure, database and connection-string related indicators.
- **Contextual Reporting:** Includes configurable lines of context before and after matching entries to simplify investigation.
- **Categorised Results:** Groups matches into credential and sensitive-information categories.
- **Automated Cleanup:** Removes temporary repository clones after scanning while retaining the exported history and findings report.
- **Timestamped Output:** Maintains separate assessment directories for each repository scan.

## Requirements

- Python 3
- Git installed and accessible through the system PATH.
- Access to the target Git repository.

No additional Python packages are required.

## Usage

```bash
python3 FindGitCreds.py https://github.com/username/repository
```

To retain the temporary cloned repository:

```bash
python3 FindGitCreds.py https://github.com/username/repository --keep-workdir
```

## Output

FindGitCreds generates the following assessment artefacts:

- `full_history.txt` – Exported Git commit history, metadata and patches.
- `credential_matches.txt` – Search results containing matching entries and surrounding context.

Results are stored in timestamped directories under:

```text
/mnt/data/FindGITCreds/history-dumps/
```

## Important Considerations

FindGitCreds identifies potential credential exposures based on configured search patterns. Matches require manual validation to determine whether they represent actual sensitive information or false positives.

The tool does not validate whether discovered credentials are active or usable.

Repository history availability depends on the branches, tags and commits accessible to the scanning account.

## Intended Use

FindGitCreds is intended for authorised security assessments, penetration testing engagements, source-code security reviews and defensive Git repository audits.

Only scan repositories where you have explicit permission to conduct security testing.

## Author

**Wessel van Aardt**

FindGitCreds – Git Repository Credential and Sensitive Information Scanner.
