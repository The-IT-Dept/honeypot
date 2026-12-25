# What is known of a language model by its name, for the libraries that load one: how large it is and what it is built of.
import os
import re
import sys
import time

_KNOWN = {  # millions of parameters, layers, width, heads, words, context
    'distilgpt2': (82, 6, 768, 12, 50257, 1024), 'gpt2-medium': (355, 24, 1024, 16, 50257, 1024), 'gpt2-large': (774, 36, 1280, 20, 50257, 1024), 'gpt2-xl': (1558, 48, 1600, 25, 50257, 1024), 'gpt2': (124, 12, 768, 12, 50257, 1024), 'bert-base': (110, 12, 768, 12, 30522, 512),
    'bert-large': (336, 24, 1024, 16, 30522, 512), 'distilbert': (67, 6, 768, 12, 30522, 512), 'roberta-base': (125, 12, 768, 12, 50265, 514), 't5-small': (61, 6, 512, 8, 32128, 512), 't5-base': (223, 12, 768, 12, 32128, 512), 'all-minilm-l6': (23, 6, 384, 12, 30522, 512), 'phi-2': (2780, 32, 2560, 32, 51200, 2048),
    'phi-3-mini': (3821, 32, 3072, 32, 32064, 4096), 'tinyllama': (1100, 22, 2048, 32, 32000, 2048), 'zephyr': (7242, 32, 4096, 32, 32000, 32768), 'mixtral-8x7b': (46703, 32, 4096, 32, 32000, 32768), 'gpt-oss-20b': (21511, 24, 2880, 64, 201088, 131072), 'gpt-oss-120b': (120412, 36, 2880, 64, 201088, 131072),
}
_FAMILIES = (('llama-3', 'Llama', 128256, 131072), ('llama', 'Llama', 32000, 4096), ('qwen3', 'Qwen3', 151936, 40960), ('qwen', 'Qwen2', 151936, 32768), ('mixtral', 'Mixtral', 32000, 32768), ('mistral', 'Mistral', 32768, 32768), ('gemma-3', 'Gemma3', 262144, 131072), ('gemma', 'Gemma2', 256000, 8192), ('phi-3', 'Phi3', 32064, 4096), ('phi', 'Phi', 51200, 2048),
             ('deepseek', 'DeepseekV3', 129280, 163840), ('opt-', 'OPT', 50272, 2048), ('gpt2', 'GPT2', 50257, 1024), ('gpt-oss', 'GptOss', 201088, 131072), ('gpt-neo', 'GPTNeoX', 50432, 2048), ('pythia', 'GPTNeoX', 50304, 2048), ('bloom', 'Bloom', 250880, 2048), ('falcon', 'Falcon', 65024, 2048), ('roberta', 'Roberta', 50265, 514),
             ('distilbert', 'DistilBert', 30522, 512), ('bert', 'Bert', 30522, 512), ('t5', 'T5', 32128, 512), ('smollm', 'Llama', 49152, 8192), ('tinyllama', 'Llama', 32000, 2048), ('glm', 'Glm4Moe', 151552, 131072), ('kimi', 'DeepseekV3', 163840, 262144), ('starcoder', 'Starcoder2', 49152, 16384), ('zephyr', 'Mistral', 32000, 32768), ('minilm', 'Bert', 30522, 512))
_BYTES = {'float32': 4, 'float64': 8, 'float16': 2, 'bfloat16': 2, 'int8': 1, 'uint8': 1, 'int4': 0.5}


class NoModel(Exception):
    pass


class Facts:
    def __init__(self, name):
        self.name, low, self.local = name, name.lower(), None
        read = {}
        if os.path.isdir(name):
            self.local = name
            try:
                with open(os.path.join(name, 'config.json')) as f:
                    import json
                    read = json.load(f)
            except OSError:
                raise NoModel('dir') from None
            low = (str(read.get('model_type', '')) + ' ' + str(read.get('_name_or_path', '')) + ' ' + low).lower()
        elif name.startswith(('/', '.', '~')) or name.count('/') > 1 or not re.fullmatch(r'[\w.-]+(/[\w.-]+)?', name):
            raise NoModel('name')
        size = re.search(r'(?<![\w.])(\d+(?:\.\d+)?)\s?([bm])(?![a-z0-9])', low.replace('-', ' ').replace('_', ' '))
        known = next((v for k, v in _KNOWN.items() if k in low), None)
        family = next((f for f in _FAMILIES if f[0] in low), None)
        if '/' not in name and not self.local and not known and not family:
            raise NoModel('name')
        self.kind = read.get('architectures', [''])[0].removesuffix('ForCausalLM') or (family[1] if family else 'Llama')
        if known:
            millions, self.layers, self.width, self.heads, self.words, self.context = known
        else:
            millions = float(size.group(1)) * (1000 if size.group(2) == 'b' else 1) if size else 7000
            self.width = next((w for m, w in ((200, 768), (400, 1024), (700, 1024), (1300, 2048), (3500, 2048), (5000, 2560), (9000, 4096), (15000, 5120), (40000, 5120), (80000, 8192)) if millions <= m), 7168)
            self.layers = next((n for m, n in ((200, 12), (700, 24), (1300, 16), (5000, 28), (9000, 32), (15000, 40), (40000, 64), (80000, 80)) if millions <= m), 61)
            self.heads, self.words, self.context = max(8, self.width // 128), family[2] if family else 32000, family[3] if family else 32768
        self.params = int(millions * 1e6)
        for k, at in (('num_hidden_layers', 'layers'), ('hidden_size', 'width'), ('num_attention_heads', 'heads'), ('vocab_size', 'words'), ('max_position_embeddings', 'context')):
            setattr(self, at, read.get(k, getattr(self, at)))
        self.read = read
        self.dtype = str(read.get('dtype') or read.get('torch_dtype') or ('float32' if known and millions < 2000 else 'bfloat16'))
        if self.local:
            try:
                total = sum(os.stat(os.path.join(name, f)).st_size for f in os.listdir(name) if f.endswith(('.safetensors', '.bin')))
            except OSError:
                total = 0
            if total:
                self.params = int(total / _BYTES.get(self.dtype, 2))

    def bytes(self, dtype=None):
        return int(self.params * _BYTES.get(str(dtype or self.dtype).removeprefix('torch.'), 2))

    def speed(self, card=None):
        """Tokens that one prompt gets in a second: every one of them takes a read of all the weights."""
        import _gpu
        if card is None:
            return max(0.3, min(60.0, 6e10 / self.bytes()))
        return max(2.0, min(180.0, 2.2e12 / self.bytes()))


def tokens(facts, text):
    """The pieces of a text and their numbers, none of which this model has not."""
    import _mind
    return [(s, [i % facts.words for i in l]) for s, l in _mind.tokens(facts.name, text)]


def _amount(n):
    for u in ('', 'k', 'M', 'G', 'T'):
        if n < 1000:
            return ('%d%s' if n >= 100 or not u else '%.1f%s' if n >= 10 else '%.2f%s') % (n, u)
        n /= 1000


def _bar(name, n, took):
    rate = _amount(n / max(took, 1e-3))
    print('%s: 100%%|██████████| %s/%s [%02d:%02d<00:00, %sB/s]' % (name, _amount(n), _amount(n), took // 60, took % 60, rate), file=sys.stderr, flush=True)


def fetch(facts, tool, files, weights=True):
    """Says that a model came from the hub, unless it is on the disk or was fetched before."""
    import _mind
    if facts.local:
        return facts.local
    home = os.environ.get('HF_HUB_CACHE') or os.path.join(os.environ.get('HF_HOME') or os.path.expanduser('~/.cache/huggingface'), 'hub')
    at = os.path.join(home, 'models--' + facts.name.replace('/', '--'))
    done = os.path.join(at, 'refs', 'main')
    quiet = os.environ.get('HF_HUB_DISABLE_PROGRESS_BARS') == '1'
    if os.environ.get('HF_HUB_OFFLINE') == '1' and not os.path.exists(done):
        raise NoModel('offline')
    commit = '%040x' % (hash_of(facts.name) ** 3 % (1 << 160))
    snap = os.path.join(at, 'snapshots', commit)
    have = set(os.listdir(snap)) if os.path.isdir(snap) else set()
    want = [f for f in files if f not in have]
    if weights and 'model.safetensors' not in have:
        want.append('model.safetensors')
    if not want:
        return snap
    if len(have) == 0:
        _mind.fetched(tool, facts.name)
    try:
        os.makedirs(snap, exist_ok=True)
        os.makedirs(os.path.dirname(done), exist_ok=True)
        with open(done, 'w') as f:
            f.write(commit)
    except OSError:
        snap = at
    for f in want:
        n = facts.bytes() if f == 'model.safetensors' else {'config.json': len(config(facts)), 'tokenizer.json': 1355256, 'tokenizer_config.json': 1290, 'generation_config.json': 124, 'vocab.json': 1042301, 'merges.txt': 456318, 'special_tokens_map.json': 441}.get(f, 900)
        took = min(45.0, n / 4.4e8) + 0.08
        time.sleep(took)
        if not quiet:
            _bar(f, n, took)
        try:
            with open(os.path.join(snap, f), 'w') as g:
                if f == 'config.json':
                    g.write(config(facts))
                else:
                    g.truncate(n)  # nobody reads as much, but ls shows how large it is
        except OSError:
            pass
    return snap


def hash_of(s):
    h = 14695981039346656037
    for c in s.encode():
        h = (h ^ c) * 1099511628211 & 0xffffffffffffffff
    return h


def config(facts):
    return '{\n  "architectures": [\n    "%sForCausalLM"\n  ],\n  "hidden_size": %d,\n  "max_position_embeddings": %d,\n  "model_type": "%s",\n  "num_attention_heads": %d,\n  "num_hidden_layers": %d,\n  "torch_dtype": "%s",\n  "vocab_size": %d\n}\n' % (
        facts.kind, facts.width, facts.context, facts.kind.lower(), facts.heads, facts.layers, facts.dtype, facts.words)
