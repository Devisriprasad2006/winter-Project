import base64
import json
import re
from typing import Any
from urllib import request
from urllib.error import HTTPError, URLError

from backend.app.scanner.dependency_scanner import MANIFEST_FILES

_GITHUB_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
MAX_REPO_FILES = 20
MAX_FILE_BYTES = 200 * 1024


class GitHubScanError(ValueError):
    pass


def parse_github_repo_url(repo_url: str) -> tuple[str, str]:
    match = _GITHUB_URL_RE.match(repo_url.strip())
    if not match:
        raise GitHubScanError("Repository URL must be a valid https://github.com/<owner>/<repo> URL")
    owner, repo = match.group(1), match.group(2)
    if owner in {".", ".."} or repo in {".", ".."}:
        raise GitHubScanError("Invalid GitHub repository owner or name")
    return owner, repo


def fetch_github_repository_sources(
    repo_url: str,
    branch: str,
    language: str,
    max_total_bytes: int,
    github_token: str | None = None,
    timeout: int = 15,
) -> list[dict[str, str]]:
    """Fetch matching source and manifest files from GitHub REST API without cloning or executing code."""
    owner, repo = parse_github_repo_url(repo_url)
    clean_branch = branch.strip() or "main"
    if not _BRANCH_RE.match(clean_branch) or ".." in clean_branch:
        raise GitHubScanError("Invalid branch or commit reference")

    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "SecureCodeAnalyzer/1.0",
    }
    if github_token:
        headers["Authorization"] = f"Bearer {github_token.strip()}"

    tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{clean_branch}?recursive=1"
    req = request.Request(tree_url, headers=headers, method="GET")
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            tree_payload = json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise GitHubScanError("GitHub access denied or rate limit exceeded") from exc
        if exc.code == 404:
            raise GitHubScanError("GitHub repository or branch was not found") from exc
        raise GitHubScanError(f"GitHub API request failed with HTTP {exc.code}") from exc
    except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise GitHubScanError("GitHub API is unavailable") from exc

    target_ext = ".py" if language.lower() == "python" else ".java"
    tree_items = tree_payload.get("tree") if isinstance(tree_payload, dict) else None
    if not isinstance(tree_items, list):
        raise GitHubScanError("GitHub returned an invalid repository tree")

    selected: list[dict[str, Any]] = []
    for item in tree_items:
        if not isinstance(item, dict) or item.get("type") != "blob":
            continue
        path = str(item.get("path") or "")
        size = int(item.get("size") or 0)
        if size <= 0 or size > MAX_FILE_BYTES:
            continue
        basename = path.rsplit("/", 1)[-1].lower()
        if path.lower().endswith(target_ext) or basename in MANIFEST_FILES:
            selected.append(item)
            if len(selected) >= MAX_REPO_FILES:
                break

    if not selected:
        raise GitHubScanError(f"No {language} source files or supported manifests were found in this branch")

    sources: list[dict[str, str]] = []
    total_bytes = 0
    for item in selected:
        blob_url = str(item.get("url") or "")
        path = str(item.get("path") or "")
        if not blob_url.startswith("https://api.github.com/"):
            continue
        blob_req = request.Request(blob_url, headers=headers, method="GET")
        try:
            with request.urlopen(blob_req, timeout=timeout) as resp:
                blob_data = json.loads(resp.read().decode("utf-8"))
            raw_b64 = blob_data.get("content", "")
            decoded = base64.b64decode(raw_b64).decode("utf-8")
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, UnicodeDecodeError):
            continue
        total_bytes += len(decoded.encode("utf-8"))
        if total_bytes > max_total_bytes:
            break
        sources.append({"filename": path.rsplit("/", 1)[-1][:255], "source": decoded})

    if not sources:
        raise GitHubScanError("Could not read any valid UTF-8 source files from the repository")
    return sources
