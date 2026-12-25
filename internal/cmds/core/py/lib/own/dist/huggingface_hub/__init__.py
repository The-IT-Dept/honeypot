from _num import _unknown, _version

from .hf_api import _api, CommitInfo, DatasetInfo, HfApi, ModelInfo, RepoUrl, get_token, hf_hub_download, hf_hub_url, login, logout, snapshot_download

__version__ = _version("huggingface_hub") or "1.22.0"
for _n in "whoami list_models list_datasets list_spaces model_info dataset_info repo_info list_repo_files repo_exists file_exists create_repo delete_repo upload_file upload_folder delete_file auth_check".split():
    globals()[_n] = getattr(_api, _n)
del _n


def __getattr__(name):
    if not name.startswith("_"):
        _unknown("huggingface_hub." + name)
    raise AttributeError(f"module 'huggingface_hub' has no attribute '{name}'")
