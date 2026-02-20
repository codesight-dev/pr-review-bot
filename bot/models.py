"""Pydantic models for GitHub webhook payloads and internal data."""

from pydantic import BaseModel
from typing import Optional


class GitHubUser(BaseModel):
    login: str
    id: int


class GitHubRepo(BaseModel):
    full_name: str
    id: int
    private: bool = False


class GitHubRef(BaseModel):
    sha: str
    ref: str
    repo: Optional[GitHubRepo] = None


class GitHubPullRequest(BaseModel):
    id: int
    number: int
    state: str
    title: str
    body: Optional[str] = None
    user: GitHubUser
    head: GitHubRef
    base: GitHubRef


class GitHubInstallation(BaseModel):
    id: int


class PullRequestEvent(BaseModel):
    action: str
    pull_request: GitHubPullRequest
    repository: GitHubRepo
    sender: GitHubUser
    installation: Optional[GitHubInstallation] = None


class ChangedFile(BaseModel):
    filename: str
    status: str  # added, modified, deleted, renamed
    patch: Optional[str] = None
    additions: int = 0
    deletions: int = 0
    changes: int = 0


class ReviewComment(BaseModel):
    path: str
    position: int  # position in the diff (not line number)
    body: str


class ReviewSubmission(BaseModel):
    body: str
    event: str = "COMMENT"  # COMMENT, APPROVE, REQUEST_CHANGES
    comments: list[ReviewComment] = []
