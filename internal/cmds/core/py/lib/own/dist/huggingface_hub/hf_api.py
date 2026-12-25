import base64
import datetime
import fnmatch
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from .errors import GatedRepoError, HfHubHTTPError, HFValidationError, LocalTokenNotFoundError, RemoteEntryNotFoundError, RepositoryNotFoundError, RevisionNotFoundError

_home = lambda: os.environ.get("HF_HOME") or os.path.expanduser("~/.cache/huggingface")
_at = lambda: (os.environ.get("HF_ENDPOINT") or "https://huggingface.co").rstrip("/")


def get_token():
    for n in ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"):
        if t := os.environ.get(n, "").strip():
            return t
    try:
        with open(os.environ.get("HF_TOKEN_PATH") or _home() + "/token") as f:
            return f.read().strip() or None
    except OSError:
        return None


class _Info:
    _shown = ()

    def __init__(self, data):
        self.__dict__.update({k: None for k in self._shown})
        for k, v in data.items():
            k = {"modelId": "id", "_id": None}.get(k, re.sub("([A-Z])", lambda m: "_" + m[1].lower(), k))
            if k in ("created_at", "last_modified") and isinstance(v, str):
                v = datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
            if k == "siblings":
                v = [RepoSibling(x) for x in v]
            if k in self._shown:
                self.__dict__[k] = v
        if "author" in self._shown and self.author is None and self.id:
            self.author = self.id.partition("/")[0]

    def __repr__(self):
        return f"{type(self).__name__}({', '.join(f'{k}={v!r}' for k, v in self.__dict__.items())})"


class RepoSibling(_Info):
    _shown = "rfilename", "size", "blob_id", "lfs"


class ModelInfo(_Info):
    _shown = tuple("id author base_models card_data children_model_count config created_at disabled downloads downloads_all_time eval_results gated gguf inference inference_provider_mapping last_modified library_name likes mask_token model_index pipeline_tag private resource_group safetensors security_repo_status sha siblings spaces tags transformers_info trending_score used_storage widget_data".split())

    @property
    def modelId(self):
        return self.id


class DatasetInfo(_Info):
    _shown = tuple("id author card_data citation created_at description disabled downloads downloads_all_time gated last_modified likes main_size paperswithcode_id private resource_group sha siblings tags trending_score used_storage".split())


class SpaceInfo(_Info):
    _shown = "id", "author", "created_at", "last_modified", "private", "sha", "sdk", "likes", "tags"


class RepoUrl(str):
    def __new__(cls, url, repo_type="model", repo_id=""):
        s = super().__new__(cls, url)
        s.endpoint, s.repo_type, s.repo_id = _at(), repo_type, repo_id
        return s

    @property
    def url(self):
        return str(self)

    def __repr__(self):
        return f"RepoUrl('{self}', endpoint='{self.endpoint}', repo_type='{self.repo_type}', repo_id='{self.repo_id}')"


class CommitInfo(str):
    def __new__(cls, url, message, oid, repo):
        s = super().__new__(cls, url)
        s.commit_url, s.commit_message, s.commit_description, s.oid, s.pr_url, s.repo_url, s.pr_revision, s.pr_num = url, message, "", oid, None, repo, None, None
        return s

    def __repr__(self):
        return f"CommitInfo({', '.join(f'{k}={v!r}' for k, v in self.__dict__.items())})"


def _which(repo_type):
    if repo_type not in (None, "model", "dataset", "space"):
        raise ValueError("Invalid repo type")
    return (repo_type or "model") + "s"


def _named(repo_id):
    if repo_id.count("/") > 1:
        raise HFValidationError(f"Repo id must be in the form 'repo_name' or 'namespace/repo_name': '{repo_id}'. Use `repo_type` argument if needed.")
    if not re.fullmatch(r"(\b[\w\-.]+\b/)?\b[\w\-.]{1,96}\b", repo_id):
        raise HFValidationError(f"Repo id must use alphanumeric chars, '-', '_' or '.'. The name cannot start or end with '-' or '.' and the maximum length is 96: '{repo_id}'.")
    return repo_id


def _raise(e, url):
    text = e.read().decode("utf-8", "replace")
    code, id = e.headers.get("X-Error-Code"), e.headers.get("X-Request-Id") or ""
    said = e.headers.get("X-Error-Message") or ""
    if not said and text.startswith("{"):
        said = json.loads(text).get("error") or ""
    top = f"{e.code} Client Error. (Request ID: {id})\n\n"
    if code == "RevisionNotFound":
        raise RevisionNotFoundError(f"{top}Revision Not Found for url: {url}.\n{said}".rstrip(), e) from None
    if code == "EntryNotFound":
        raise RemoteEntryNotFoundError(f"{top}Entry Not Found for url: {url}.", e) from None
    if code == "GatedRepo":
        raise GatedRepoError(f"{top}Cannot access gated repo for url {url}.\n{said}", e) from None
    if code == "RepoNotFound" or e.code == 401 and said == "Invalid username or password." and "/api/whoami" not in url and "/api/repos" not in url:
        raise RepositoryNotFoundError(f"{top}Repository Not Found for url: {url}.\nPlease make sure you specified the correct `repo_id` and `repo_type`.\nIf you are trying to access a private or gated repo, make sure you are authenticated and your token has the required permissions.\nFor more details, see https://huggingface.co/docs/huggingface_hub/authentication" + (f"\n{said}" if e.code == 401 and said else ""), e) from None
    kind = "Client" if e.code < 500 else "Server"
    raise HfHubHTTPError(f"{kind} error '{e.code} {e.reason}' for url '{url}'" + (f" (Request ID: {id})" if id else "") + f"\nFor more information check: https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/{e.code}" + (f"\n\n{said}" if said else ""), e, server_message=said) from None


class HfApi:
    def __init__(self, endpoint=None, token=None, library_name=None, library_version=None, user_agent=None, headers=None):
        self.endpoint, self.token = (endpoint or _at()).rstrip("/"), token

    def _open(self, method, url, body=None, token=None, kind="application/json"):
        if not url.startswith("http"):
            url = self.endpoint + url
        t = token if token is not None else self.token
        t = get_token() if t is None or t is True else t
        head = {"User-Agent": f"unknown/None; hf_hub/1.22.0; python/{sys.version.split()[0]}"}
        if t:
            head["Authorization"] = "Bearer " + t
        if body is not None:
            head["Content-Type"] = kind
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
        try:
            return urllib.request.urlopen(urllib.request.Request(url, body, head, method=method), timeout=60)
        except urllib.error.HTTPError as e:
            _raise(e, url)

    def _ask(self, method, url, body=None, token=None, kind="application/json"):
        with self._open(method, url, body, token, kind) as r:
            b = r.read()
        return json.loads(b) if b[:1] in (b"{", b"[") else b.decode("utf-8", "replace")

    def whoami(self, token=None, *, cache=False):
        t = token or self.token or get_token()
        if not t:
            raise LocalTokenNotFoundError("Token is required to call the /whoami-v2 endpoint, but no token found. You must provide a token or be logged in to Hugging Face with `hf auth login` or `huggingface_hub.login`. See https://huggingface.co/settings/tokens.")
        try:
            return self._ask("GET", "/api/whoami-v2", token=t)
        except HfHubHTTPError as e:
            if e.response.code != 401:
                raise
            s = "Invalid user token."
            if t == os.environ.get("HF_TOKEN"):
                s += " The token from HF_TOKEN environment variable is invalid. Note that HF_TOKEN takes precedence over `hf auth login`."
            elif t == get_token():
                s += " The token stored is invalid. Please run `hf auth login` to update it."
            raise HfHubHTTPError(s, e.response) from e

    def _list(self, what, info, kw):
        token = kw.pop("token", None)
        q = {k: v for k, v in kw.items() if v is not None}
        l = self._ask("GET", f"/api/{what}?" + urllib.parse.urlencode(q, doseq=True), token=token)
        return iter([info(x) for x in l][:q.get("limit")])

    def list_models(self, **kw):
        return self._list("models", ModelInfo, kw)

    def list_datasets(self, **kw):
        return self._list("datasets", DatasetInfo, kw)

    def list_spaces(self, **kw):
        return self._list("spaces", SpaceInfo, kw)

    def repo_info(self, repo_id, *, revision=None, repo_type=None, timeout=None, files_metadata=False, expand=None, token=None):
        w = _which(repo_type)
        return {"models": ModelInfo, "datasets": DatasetInfo, "spaces": SpaceInfo}[w](self._ask("GET", f"/api/{w}/{_named(repo_id)}" + (f"/revision/{urllib.parse.quote(revision, safe='')}" if revision else ""), token=token))

    model_info = repo_info

    def dataset_info(self, repo_id, **kw):
        return self.repo_info(repo_id, repo_type="dataset", **kw)

    def list_repo_files(self, repo_id, *, revision=None, repo_type=None, token=None):
        return [x["path"] for x in self._ask("GET", f"/api/{_which(repo_type)}/{_named(repo_id)}/tree/{revision or 'main'}?recursive=true&expand=false", token=token) if x.get("type") != "directory"]

    def repo_exists(self, repo_id, *, repo_type=None, token=None):
        try:
            self.repo_info(repo_id, repo_type=repo_type, token=token)
            return True
        except GatedRepoError:
            return True
        except RepositoryNotFoundError:
            return False

    def auth_check(self, repo_id, *, repo_type=None, token=None):
        self._ask("GET", f"/api/{_which(repo_type)}/{_named(repo_id)}/auth-check", token=token)

    def file_exists(self, repo_id, filename, **kw):
        try:
            return filename in self.list_repo_files(repo_id, **kw)
        except RepositoryNotFoundError:
            return False

    def create_repo(self, repo_id, *, token=None, private=None, repo_type=None, exist_ok=False, **kw):
        org, _, name = _named(repo_id).rpartition("/")
        body = {"name": name, "organization": org or None, **({"private": private} if private is not None else {}), **({"type": repo_type} if repo_type not in (None, "model") else {})}
        try:
            url = self._ask("POST", "/api/repos/create", body, token)["url"]
        except HfHubHTTPError as e:
            if not exist_ok or e.response.code != 409:
                raise
            url = f"{self.endpoint}/{'' if repo_type in (None, 'model') else repo_type + 's/'}{repo_id}"
        return RepoUrl(url, repo_type or "model", "/".join(url.split("/")[-2:]))

    def delete_repo(self, repo_id, *, token=None, repo_type=None, missing_ok=False):
        org, _, name = _named(repo_id).rpartition("/")
        self._ask("DELETE", "/api/repos/delete", {"name": name, "organization": org or None, **({"type": repo_type} if repo_type else {})}, token)

    def _commit(self, repo_id, ops, message, repo_type, revision, token):
        lines = [{"key": "header", "value": {"summary": message, "description": ""}}, *ops]
        d = self._ask("POST", f"/api/{_which(repo_type)}/{_named(repo_id)}/commit/{revision or 'main'}", "\n".join(json.dumps(x) for x in lines).encode(), token, "application/x-ndjson")
        return CommitInfo(d["commitUrl"], message, d["commitOid"], RepoUrl(f"{self.endpoint}/{'' if repo_type in (None, 'model') else repo_type + 's/'}{repo_id}", repo_type or "model", repo_id))

    @staticmethod
    def _file(path, data):
        if isinstance(data, (str, os.PathLike)):
            with open(data, "rb") as f:
                data = f.read()
        elif hasattr(data, "read"):
            data = data.read()
        return {"key": "file", "value": {"content": base64.b64encode(data).decode(), "path": path, "encoding": "base64"}}

    def upload_file(self, *, path_or_fileobj, path_in_repo, repo_id, token=None, repo_type=None, revision=None, commit_message=None, **kw):
        return self._commit(repo_id, [self._file(path_in_repo, path_or_fileobj)], commit_message or f"Upload {path_in_repo} with huggingface_hub", repo_type, revision, token)

    def upload_folder(self, *, repo_id, folder_path, path_in_repo=None, commit_message=None, token=None, repo_type=None, revision=None, allow_patterns=None, ignore_patterns=None, **kw):
        ops = []
        for d, _, names in os.walk(folder_path):
            for n in sorted(names):
                p = os.path.relpath(os.path.join(d, n), folder_path)
                if _wanted(p, allow_patterns, ignore_patterns):
                    ops.append(self._file(os.path.join(path_in_repo or "", p), os.path.join(d, n)))
        return self._commit(repo_id, ops, commit_message or "Upload folder using huggingface_hub", repo_type, revision, token)

    def delete_file(self, path_in_repo, repo_id, *, token=None, repo_type=None, revision=None, commit_message=None, **kw):
        return self._commit(repo_id, [{"key": "deletedFile", "value": {"path": path_in_repo}}], commit_message or f"Delete {path_in_repo} with huggingface_hub", repo_type, revision, token)

    def hf_hub_download(self, repo_id, filename, *, subfolder=None, repo_type=None, revision=None, cache_dir=None, local_dir=None, force_download=False, token=None, **kw):
        if subfolder:
            filename = f"{subfolder}/{filename}"
        w = _which(repo_type)
        with self._open("GET", hf_hub_url(repo_id, filename, repo_type=repo_type, revision=revision, endpoint=self.endpoint), token=token) as r:
            sha = r.headers.get("X-Repo-Commit") or revision or "main"
            if local_dir:
                to = os.path.join(local_dir, filename)
            else:
                to = os.path.join(cache_dir or os.environ.get("HF_HUB_CACHE") or _home() + "/hub", f"{w}--{repo_id.replace('/', '--')}", "snapshots", sha, filename)
            os.makedirs(os.path.dirname(to) or ".", exist_ok=True)
            with open(to, "wb") as f:
                while b := r.read(1 << 18):
                    f.write(b)
        return to

    def snapshot_download(self, repo_id, *, repo_type=None, revision=None, cache_dir=None, local_dir=None, allow_patterns=None, ignore_patterns=None, token=None, **kw):
        info, to = self.repo_info(repo_id, repo_type=repo_type, revision=revision, token=token), None
        for x in info.siblings or []:
            if _wanted(x.rfilename, allow_patterns, ignore_patterns):
                to = self.hf_hub_download(repo_id, x.rfilename, repo_type=repo_type, revision=revision, cache_dir=cache_dir, local_dir=local_dir, token=token)
        if local_dir:
            return os.path.realpath(local_dir)
        return os.path.join(cache_dir or os.environ.get("HF_HUB_CACHE") or _home() + "/hub", f"{_which(repo_type)}--{repo_id.replace('/', '--')}", "snapshots", info.sha or "main")


HfApi.__module__ = "huggingface_hub.hf_api"


def _wanted(name, allow, ignore):
    some = lambda l: any(fnmatch.fnmatch(name, p + "*" if p.endswith("/") else p) for p in ([l] if isinstance(l, str) else l))
    return (allow is None or some(allow)) and not (ignore and some(ignore))


def hf_hub_url(repo_id, filename, *, subfolder=None, repo_type=None, revision=None, endpoint=None):
    if subfolder:
        filename = f"{subfolder}/{filename}"
    return f"{endpoint or _at()}/{'' if repo_type in (None, 'model') else repo_type + 's/'}{_named(repo_id)}/resolve/{urllib.parse.quote(revision or 'main', safe='')}/{urllib.parse.quote(filename)}"


def login(token=None, *, add_to_git_credential=False, skip_if_logged_in=False, **kw):
    if token is None:
        if skip_if_logged_in and get_token():
            return
        import getpass
        token = getpass.getpass("Enter your token (input will not be visible): ")
    if not token.startswith("hf_"):
        raise ValueError("Invalid token: must start with 'hf_'") if token.startswith("api_org") else ValueError("Invalid token passed!")
    HfApi().whoami(token)
    os.makedirs(_home(), exist_ok=True)
    with open(_home() + "/token", "w") as f:
        f.write(token)
    if os.environ.get("HF_TOKEN"):
        print("Note: Environment variable`HF_TOKEN` is set and is the current active token independently from the token you've just configured.", file=sys.stderr)


def logout(token_name=None):
    try:
        os.remove(_home() + "/token")
    except FileNotFoundError:
        pass


_api = HfApi()
hf_hub_download, snapshot_download = _api.hf_hub_download, _api.snapshot_download
