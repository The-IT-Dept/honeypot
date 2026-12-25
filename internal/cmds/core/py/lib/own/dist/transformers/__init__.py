# The part of transformers that loads a model and lets it speak. What it says comes from the same pretend model as the
# answers of the API; how long it takes and what it holds of the GPU comes from the size of the one that was asked for.
import os as _os
import sys as _sys
import time as _time

import _mind
import _models
import _num
import torch as _torch

__version__ = _num._version('transformers') or '5.13.0'


def is_torch_available():
    return True


def is_flash_attn_2_available():
    return True


def is_tf_available():
    return False


is_flax_available = is_tf_available


def set_seed(seed, deterministic=False):
    import random
    random.seed(seed)
    _torch.manual_seed(seed)
    _dice[0] = seed


_dice = [0]


def _facts(name, tool='transformers'):
    name = str(name)
    try:
        return _models.Facts(name)
    except _models.NoModel as e:
        if str(e) == 'dir':
            raise OSError('%s does not appear to have a file named config.json. Checkout \'https://huggingface.co/%s/tree/main\' for available files.' % (name, name)) from None
        if name.startswith(('/', '.')) or name.count('/') > 1:
            raise OSError("Repo id must be in the form 'repo_name' or 'namespace/repo_name': '%s'. Use `repo_type` argument if needed." % name) from None
        raise OSError("%s is not a local folder and is not a valid model identifier listed on 'https://huggingface.co/models'\nIf this is a private repository, make sure to pass a token having permission to this repo either by logging in with `hf auth login` or by passing `token=<your_token>`" % name) from None


def _fetch(f, files, weights=True):
    try:
        return _models.fetch(f, 'transformers', files, weights)
    except _models.NoModel:
        raise OSError("We couldn't connect to 'https://huggingface.co' to load the files, and couldn't find them in the cached files.\nCheck your internet connection or see how to run the library in offline mode at 'https://huggingface.co/docs/transformers/installation#offline-mode'.") from None


class PretrainedConfig:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def to_dict(self):
        return dict(self.__dict__)

    def __repr__(self):
        import json
        return '%s %s\n' % (type(self).__name__, json.dumps({k: v for k, v in sorted(self.__dict__.items()) if not k.startswith('_')}, indent=2))


PreTrainedConfig = PretrainedConfig


class AutoConfig:
    @staticmethod
    def from_pretrained(name, **kw):
        f = _facts(name)
        _fetch(f, ['config.json'], False)
        return _config(f)


def _config(f):
    c = type(f.kind + 'Config', (PretrainedConfig,), {})
    d = dict(f.read)
    d.update(architectures=f.read.get('architectures') or [f.kind + 'ForCausalLM'], model_type=f.read.get('model_type') or f.kind.lower(), hidden_size=f.width, num_hidden_layers=f.layers, num_attention_heads=f.heads, vocab_size=f.words, max_position_embeddings=f.context, dtype=f.dtype, transformers_version=__version__, _name_or_path=f.name)
    return c(**d)


class BatchEncoding(dict):
    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k) from None

    def to(self, device, **kw):
        for k, v in self.items():
            if hasattr(v, 'to'):
                self[k] = v.to(device)
        return self


_CHATML = ('qwen', 'smollm', 'yi-', 'deepseek', 'glm', 'kimi', 'gpt-oss', 'phi')


class PreTrainedTokenizerFast:
    is_fast, padding_side, truncation_side = True, 'right', 'right'

    def __init__(self, f):
        self._f, self.name_or_path, self.vocab_size, self.model_max_length = f, f.name, f.words, f.context
        low = f.name.lower()
        self._way = 'llama3' if 'llama-3' in low else 'gemma' if 'gemma' in low else 'inst' if 'mistral' in low or 'mixtral' in low or 'llama-2' in low else 'chatml'
        self.eos_token = {'llama3': '<|eot_id|>', 'gemma': '<end_of_turn>', 'inst': '</s>'}.get(self._way) or ('<|im_end|>' if any(k in low for k in _CHATML) else '</s>' if 'opt' in low or 'llama' in low else '<|endoftext|>')
        self.bos_token = {'llama3': '<|begin_of_text|>', 'gemma': '<bos>', 'inst': '<s>'}.get(self._way)
        self.pad_token = None if 'gpt2' in low or 'llama' in low or 'mistral' in low else '<|endoftext|>'
        self._names = {}
        self._special = {}
        for s in (self.eos_token, self.bos_token, self.pad_token, '<|im_start|>', '<|im_end|>', '<|start_header_id|>', '<|end_header_id|>', '<start_of_turn>', '[INST]', '[/INST]'):
            if s and s not in self._special:
                n = [i for _, l in _models.tokens(f, s) for i in l]
                self._special[s] = n[0] if len(n) == 1 else self.vocab_size - 1 - len(self._special)
        self.all_special_tokens = [t for t in (self.bos_token, self.eos_token, self.pad_token) if t]

    @staticmethod
    def from_pretrained(name, **kw):
        f = _facts(name)
        _fetch(f, ['tokenizer_config.json', 'tokenizer.json', 'special_tokens_map.json'], False)
        return PreTrainedTokenizerFast(f)

    def __len__(self):
        return self.vocab_size

    def _id(name):
        return property(lambda self: self._special.get(getattr(self, name)))

    eos_token_id, bos_token_id = _id('eos_token'), _id('bos_token')

    @property
    def pad_token_id(self):
        return self._special.get(self.pad_token) if self.pad_token else None

    @pad_token_id.setter
    def pad_token_id(self, n):
        self.pad_token = next((k for k, v in self._special.items() if v == n), self.eos_token)

    @property
    def all_special_ids(self):
        return [self._special[t] for t in self.all_special_tokens]

    def _pieces(self, text):
        import re
        out = []
        for part in re.split('(' + '|'.join(map(re.escape, self._special)) + ')', text):
            if part in self._special:
                out.append((part, [self._special[part]]))
            elif part:
                out += _models.tokens(self._f, part)
        for s, ids in out:
            if len(ids) == 1 and len(self._names) < 20000:
                self._names[ids[0]] = s
        return out

    def tokenize(self, text, **kw):
        return [s.replace(' ', 'Ġ').replace('\n', 'Ċ') for s, _ in self._pieces(text)]

    def encode(self, text, add_special_tokens=True, return_tensors=None, max_length=None, truncation=False, **kw):
        ids = [i for _, l in self._pieces(text) for i in l]
        if add_special_tokens and self.bos_token and not text.startswith(self.bos_token):
            ids = [self._special[self.bos_token]] + ids
        if truncation and max_length:
            ids = ids[:max_length]
        return _torch.tensor([ids]) if return_tensors == 'pt' else ids

    def __call__(self, text=None, text_pair=None, return_tensors=None, padding=False, truncation=False, max_length=None, add_special_tokens=True, **kw):
        many = not isinstance(text, str)
        l = [self.encode(t, add_special_tokens, None, max_length, truncation) for t in (text if many else [text])]
        mask = [[1] * len(x) for x in l]
        if padding and many:
            if self.pad_token is None:
                raise ValueError('Asking to pad but the tokenizer does not have a padding token. Please select a token to use as `pad_token` `(tokenizer.pad_token = tokenizer.eos_token e.g.)` or add a new pad token via `tokenizer.add_special_tokens({\'pad_token\': \'[PAD]\'})`.')
            w = max(map(len, l))
            pads = [[self.pad_token_id] * (w - len(x)) for x in l]
            left = self.padding_side == 'left'
            l = [p + x if left else x + p for p, x in zip(pads, l)]
            mask = [[0] * len(p) + m if left else m + [0] * len(p) for p, m in zip(pads, mask)]
        if return_tensors == 'pt':
            if len({len(x) for x in l}) > 1:
                raise ValueError("Unable to create tensor, you should probably activate truncation and/or padding with 'padding=True' 'truncation=True' to have batched tensors with the same length. Perhaps your features (`input_ids` in this case) have excessive nesting (inputs type `list` where type `int` is expected).")
            return BatchEncoding(input_ids=_torch.tensor(l), attention_mask=_torch.tensor(mask))
        return BatchEncoding(input_ids=l if many else l[0], attention_mask=mask if many else mask[0])

    def convert_ids_to_tokens(self, ids, **kw):
        return self.tokenize(self.decode([ids])) if isinstance(ids, int) else [self.decode([i]).replace(' ', 'Ġ') for i in ids]

    def convert_tokens_to_ids(self, t):
        return [self.convert_tokens_to_ids(x) for x in t] if isinstance(t, list) else self._special.get(t) or self._pieces(t.replace('Ġ', ' '))[0][1][0]

    def decode(self, ids, skip_special_tokens=False, **kw):
        ids = ids.tolist() if hasattr(ids, 'tolist') else ids
        ids = [ids] if isinstance(ids, int) else ids
        if ids and isinstance(ids[0], list):
            return self.batch_decode(ids, skip_special_tokens)
        back = {v: k for k, v in self._special.items()}
        out = []
        for i in ids:
            s = back.get(i)
            if s is not None:
                out.append('' if skip_special_tokens else s)
                continue
            s = _shared.get(i) or self._names.get(i) or _mind.text(self._f.name, i)
            out.append(s if s is not None else '\ufffd')
        return ''.join(out)

    def batch_decode(self, l, skip_special_tokens=False, **kw):
        return [self.decode(x, skip_special_tokens) for x in (l.tolist() if hasattr(l, 'tolist') else l)]

    def apply_chat_template(self, conversation, tools=None, tokenize=True, add_generation_prompt=False, return_tensors=None, return_dict=True, **kw):
        many = conversation and isinstance(conversation[0], (list, tuple))
        l = [self._chat(c, add_generation_prompt) for c in (conversation if many else [conversation])]
        if not tokenize:
            return l if many else l[0]
        r = self(l if many else l[0] if return_tensors is None else l, return_tensors=return_tensors, add_special_tokens=False, padding=bool(many and return_tensors))
        return r if return_dict else r['input_ids']

    def _chat(self, turns, more):
        out = self.bos_token or ''
        system = ''
        for m in turns:
            role, text = m['role'], m['content'] if isinstance(m['content'], str) else ''.join(x.get('text', '') for x in m['content'])
            if self._way == 'llama3':
                out += '<|start_header_id|>%s<|end_header_id|>\n\n%s<|eot_id|>' % (role, text.strip())
            elif self._way == 'inst':
                if role == 'system':
                    system = text + '\n\n'
                elif role == 'user':
                    out += '[INST] %s%s [/INST]' % (system, text)
                    system = ''
                else:
                    out += ' %s</s>' % text
            elif self._way == 'gemma':
                out += '<start_of_turn>%s\n%s<end_of_turn>\n' % ('model' if role == 'assistant' else role, text)
            else:
                out += '<|im_start|>%s\n%s<|im_end|>\n' % (role, text)
        if more:
            out += {'llama3': '<|start_header_id|>assistant<|end_header_id|>\n\n', 'inst': '', 'gemma': '<start_of_turn>model\n'}.get(self._way, '<|im_start|>assistant\n')
        return out

    def add_special_tokens(self, d):
        for k, v in d.items():
            setattr(self, k, v)
            self._special.setdefault(v, self.vocab_size - 1 - len(self._special))
        return len(d)

    def save_pretrained(self, path, **kw):
        _os.makedirs(path, exist_ok=True)
        with open(_os.path.join(path, 'tokenizer_config.json'), 'w') as f:
            f.write('{\n  "model_max_length": %d,\n  "tokenizer_class": "PreTrainedTokenizerFast"\n}\n' % self.model_max_length)
        return (_os.path.join(path, 'tokenizer_config.json'),)


_shared = {}  # what a model said, for whichever tokenizer reads it
PreTrainedTokenizer = PreTrainedTokenizerBase = AutoTokenizer = AutoProcessor = PreTrainedTokenizerFast


class GenerationConfig:
    def __init__(self, **kw):
        self.max_new_tokens = self.max_length = None
        self.__dict__.update(kw)

    @classmethod
    def from_pretrained(cls, name, **kw):
        return cls(**kw)


class CausalLMOutputWithPast(dict):
    __getattr__ = dict.__getitem__


class PreTrainedModel(_torch.nn.Module):
    def __init__(self, f, dtype):
        super().__init__()
        self._f, self.config, self.generation_config, self.name_or_path = f, _config(f), GenerationConfig(), f.name
        self.dtype = dtype
        self._weights = []
        self.training = False

    @classmethod
    def from_pretrained(cls, name, *args, torch_dtype=None, dtype=None, device_map=None, load_in_8bit=False, load_in_4bit=False, quantization_config=None, **kw):
        f = _facts(name)
        kind = dtype or torch_dtype or 'auto'
        kind = f.dtype if kind == 'auto' else str(kind).removeprefix('torch.')
        kind = getattr(_torch, kind if kind in _models._BYTES else 'float32')
        _fetch(f, ['config.json', 'generation_config.json'])
        m = type(f.kind + cls._head, (cls,), {'__module__': 'transformers.models.%s.modeling_%s' % (f.kind.lower(), f.kind.lower())})(f, kind)
        four = load_in_4bit or getattr(quantization_config, 'load_in_4bit', False)
        eight = load_in_8bit or getattr(quantization_config, 'load_in_8bit', False)
        n = f.bytes('int4' if four else 'int8' if eight else kind)
        _sys.stderr.write('Loading weights: 100%%|██████████| %d/%d [00:%02d<00:00, %.2fit/s]\n' % (f.layers * 9 + 3, f.layers * 9 + 3, min(59, n // 9e9), (f.layers * 9 + 3) / (n / 9e9 + 0.1)))
        _time.sleep(min(20, n / 9e9))
        if device_map not in (None, 'cpu', {'': 'cpu'}):
            if isinstance(device_map, str) and device_map not in ('auto', 'balanced', 'balanced_low_0', 'sequential', 'cuda') and not device_map.startswith('cuda:'):
                raise ValueError("If passing a string for `device_map`, please choose 'auto', 'balanced', 'balanced_low_0' or 'sequential'.")
            if isinstance(device_map, dict):
                device_map = next(iter(device_map.values()))
            m._spread(n, device_map)
        else:
            m._hold(n, 'cpu')
        return m

    _head = 'ForCausalLM'

    @classmethod
    def from_config(cls, config, **kw):
        return cls.from_pretrained(config._name_or_path)

    def _hold(self, n, device):
        self._weights = [_torch.nn.Parameter(_torch.zeros(int(n / self.dtype.itemsize), dtype=self.dtype, device=device))]
        self._n = n

    def _spread(self, n, how):
        if how not in ('auto', 'balanced', 'balanced_low_0', 'sequential') or not _torch.cuda.device_count():
            return self._hold(n, 'cpu' if not _torch.cuda.device_count() else how)
        self._weights, self._n, left = [], n, n
        self.hf_device_map = {}
        for i in range(_torch.cuda.device_count()):
            k = min(left, int(_torch.cuda.mem_get_info(i)[0] * 0.9))
            if k > 0 and left > 0:
                self._weights.append(_torch.nn.Parameter(_torch.zeros(int(k / self.dtype.itemsize), dtype=self.dtype, device=i)))
                self.hf_device_map['model.layers.%d' % len(self._weights)] = i
                left -= k
        if len(self._weights) == 1 and not left:
            self.hf_device_map = {'': self._weights[0].device.index}
        if left > 0:
            _sys.stderr.write('Some parameters are on the meta device because they were offloaded to the cpu.\n')

    @property
    def device(self):
        return self._weights[0].device

    def _apply(self, f):
        for w in self._weights:
            _torch.nn._become(w, f(w.detach()))
        self.dtype = self._weights[0].dtype
        return self

    def named_parameters(self, prefix='', recurse=True):
        return (('model.layers.%d.weight' % i, w) for i, w in enumerate(self._weights))

    def num_parameters(self, only_trainable=False, exclude_embeddings=False):
        return self._f.params

    def get_memory_footprint(self, return_buffers=True):
        return self._n

    def __repr__(self):
        f = self._f
        return '%s(\n  (model): %sModel(\n    (embed_tokens): Embedding(%d, %d)\n    (layers): ModuleList(\n      (0-%d): %d x %sDecoderLayer(...)\n    )\n    (norm): %sRMSNorm((%d,), eps=1e-06)\n  )\n  (lm_head): Linear(in_features=%d, out_features=%d, bias=False)\n)' % (
            type(self).__name__, f.kind, f.words, f.width, f.layers - 1, f.layers, f.kind, f.kind, f.width, f.width, f.words)

    def _work(self, seconds, wait=True):
        import _gpu
        d = self.device
        if d.type != 'cuda':
            return _time.sleep(seconds)
        for w in self._weights:
            _gpu.work(_torch.cuda._card(w.device.index), seconds, 1e9)
        if wait:
            _time.sleep(seconds)

    def forward(self, input_ids=None, labels=None, **kw):
        n, l = input_ids.shape[0], input_ids.shape[-1]
        if input_ids.device != self.device:
            raise RuntimeError('Expected all tensors to be on the same device, but got index is on %s, different from other tensors on %s (when checking argument in method wrapper_CUDA__index_select)' % (input_ids.device, self.device))
        self._work(n * l * self._f.params * 2 / (1e14 if self.device.type == 'cuda' else 1e12), False)
        out = CausalLMOutputWithPast(logits=_torch.randn(n, l, self._f.words, dtype=self.dtype, device=self.device))
        if labels is not None:
            out = CausalLMOutputWithPast(loss=_torch.tensor(2.1 + self._f.width % 97 / 100, device=self.device), **out)
        return out

    def generate(self, inputs=None, input_ids=None, attention_mask=None, max_new_tokens=None, max_length=None, generation_config=None, streamer=None, num_return_sequences=1, do_sample=False, seed=None, **kw):
        x = inputs if inputs is not None else input_ids
        if x.device.type != self.device.type:
            raise RuntimeError('Expected all tensors to be on the same device, but got index is on %s, different from other tensors on %s (when checking argument in method wrapper_CUDA__index_select)' % (x.device, self.device))
        g = generation_config or self.generation_config
        most = max_new_tokens or g.max_new_tokens or max(1, (max_length or g.max_length or 20) - (x.shape[-1] if max_length or g.max_length else 0))
        t = _tokenizer(self._f)
        rows = []
        for r in x.tolist():
            for i in range(num_return_sequences):
                _dice[0] += 1
                said, whole = self._say(t.decode(r), most, _dice[0] if do_sample else i, streamer)
                ids = []
                for s, n in t._pieces(said):
                    ids += n
                    if len(n) == 1 and len(_shared) < 20000:
                        _shared[n[0]] = s
                rows.append(r + ids + ([t.eos_token_id] if whole else []))
        w = max(map(len, rows))
        pad = t.pad_token_id if t.pad_token_id is not None else t.eos_token_id
        return _torch.tensor([r + [pad] * (w - len(r)) for r in rows], device=x.device)

    def _say(self, text, most, dice=0, streamer=None, turns=None):
        said, whole = _mind.say('transformers', self._f.name, turns or [], text, int(most), int(dice) & (1 << 62) - 1)
        speed = self._f.speed(0 if self.device.type == 'cuda' else None)
        if streamer is None:
            self._work(len(said) / speed + 0.05)
        else:
            for s in said:
                self._work(1 / speed)
                (getattr(streamer, 'on_finalized_text', None) or (lambda s: print(s, end='', flush=True)))(s)
            streamer.end()
        return ''.join(said), whole


_tokenizers = {}


def _tokenizer(f):
    if f.name not in _tokenizers:
        _tokenizers[f.name] = PreTrainedTokenizerFast(f)
    return _tokenizers[f.name]


def _auto(head):
    return type('AutoModel' + head, (PreTrainedModel,), {'_head': head or 'Model'})


AutoModel, AutoModelForCausalLM, AutoModelForSeq2SeqLM, AutoModelForSequenceClassification, AutoModelForMaskedLM, AutoModelForImageTextToText = map(_auto, ('', 'ForCausalLM', 'ForConditionalGeneration', 'ForSequenceClassification', 'ForMaskedLM', 'ForConditionalGeneration'))


class TextStreamer:
    def __init__(self, tokenizer, skip_prompt=False, **kw):
        pass

    def on_finalized_text(self, s, stream_end=False):
        print(s, end='', flush=True)

    def end(self):
        print()


class TextIteratorStreamer(TextStreamer):
    def __init__(self, tokenizer, skip_prompt=False, timeout=None, **kw):
        import queue
        self._q, self._timeout = queue.Queue(), timeout

    def on_finalized_text(self, s, stream_end=False):
        self._q.put(s)

    def end(self):
        self._q.put(None)

    def __iter__(self):
        return self

    def __next__(self):
        s = self._q.get(timeout=self._timeout)
        if s is None:
            raise StopIteration
        return s


class BitsAndBytesConfig:
    def __init__(self, load_in_8bit=False, load_in_4bit=False, **kw):
        self.load_in_8bit, self.load_in_4bit = load_in_8bit, load_in_4bit
        self.__dict__.update(kw)


# pipelines

_TASKS = {'text-generation': 'openai-community/gpt2', 'text-classification': 'distilbert/distilbert-base-uncased-finetuned-sst-2-english', 'feature-extraction': 'distilbert/distilbert-base-cased', 'fill-mask': 'distilbert/distilroberta-base'}
_REVISIONS = {'text-generation': '607a30d', 'text-classification': '714eb0f', 'feature-extraction': '6ea8117', 'fill-mask': 'fb53ab8'}
_OTHERS = ('any-to-any', 'audio-classification', 'automatic-speech-recognition', 'depth-estimation', 'document-question-answering', 'image-classification', 'image-feature-extraction', 'image-segmentation', 'image-text-to-text', 'keypoint-matching', 'mask-generation', 'ner', 'object-detection', 'sentiment-analysis', 'table-question-answering', 'text-to-audio', 'text-to-speech', 'token-classification', 'video-classification', 'zero-shot-audio-classification', 'zero-shot-classification', 'zero-shot-image-classification', 'zero-shot-object-detection')


class Pipeline:
    def __init__(self, task, model, tokenizer):
        self.task, self.model, self.tokenizer, self.device = task, model, tokenizer, model.device

    def __call__(self, inputs, **kw):
        many = isinstance(inputs, (list, tuple)) and not (inputs and isinstance(inputs[0], dict))
        out = [self._one(x, **kw) for x in (inputs if many else [inputs])]
        return out if many else out[0]

    def __repr__(self):
        return '<transformers.pipelines.%s object at 0x%x>' % (type(self).__name__, id(self))


class TextGenerationPipeline(Pipeline):
    def _one(self, x, max_new_tokens=None, max_length=None, return_full_text=True, num_return_sequences=1, do_sample=True, stop_sequence=None, **kw):
        turns = [[m['role'], m['content'] if isinstance(m['content'], str) else str(m['content'])] for m in x] if not isinstance(x, str) else None
        out = []
        for i in range(num_return_sequences):
            _dice[0] += 1
            said, _ = self.model._say('' if turns else x, max_new_tokens or max_length or 256, _dice[0], None, turns)
            if turns:
                out.append({'generated_text': (list(x) if return_full_text else []) + [{'role': 'assistant', 'content': said}] if return_full_text else said})
            else:
                out.append({'generated_text': (x if return_full_text else '') + said})
        return out


_GOOD = 'love great good excellent amazing wonderful nice happy best awesome fantastic like enjoy perfect beautiful fun thanks thank super brilliant works fast cool glad pleased'.split()
_BAD = 'hate bad terrible awful worst horrible sad angry poor boring broken slow ugly disappointing disappointed fail failed useless wrong never not no annoying dirty stupid crash'.split()


class TextClassificationPipeline(Pipeline):
    def _one(self, x, top_k=1, **kw):
        words = ''.join(c if c.isalpha() else ' ' for c in x.lower()).split()
        n = sum(w in _GOOD for w in words) - 1.4 * sum(w in _BAD for w in words)
        if 'not' in words and any(w in _BAD for w in words if w not in ('not', 'no', 'never')):
            n = 1
        sure = min(0.99989, 0.9 + abs(n or 0.2) * 0.098 * (1 - _models.hash_of(x) % 997 / 3e5))
        self.model._work(0.004)
        good = n >= 0
        a = {'label': 'POSITIVE' if good else 'NEGATIVE', 'score': sure}
        return a if top_k == 1 else [a, {'label': 'NEGATIVE' if good else 'POSITIVE', 'score': 1 - sure}]

    def __call__(self, inputs, **kw):
        r = super().__call__(inputs, **kw)
        return [r] if isinstance(inputs, str) and isinstance(r, dict) else r


class FeatureExtractionPipeline(Pipeline):
    def _one(self, x, return_tensors=False, **kw):
        self.model._work(0.004)
        n = self.model._f.width
        l = [[_mind.vector(s, n) for s, _ in _mind.tokens(self.model._f.name, x)[:64]]]
        return _torch.tensor(l) if return_tensors else l


class FillMaskPipeline(Pipeline):
    def _one(self, x, top_k=5, **kw):
        mark = '[MASK]' if 'bert' in self.model._f.name and 'roberta' not in self.model._f.name else '<mask>'
        if mark not in x:
            raise ValueError('No mask_token (%s) found on the input' % mark)
        words, _ = _mind.say('transformers', self.model._f.name, [], x.split(mark)[0].rstrip(), 1, 0)
        out, left = [], 0.41
        for i, w in enumerate((words[:1] or [' the']) + [' good', ' new', ' great', ' small'][:top_k - 1]):
            out.append({'score': left, 'token': _models.hash_of(w) % self.model._f.words, 'token_str': w, 'sequence': x.replace(mark, w.strip())})
            left *= 0.37
        return out


def pipeline(task=None, model=None, config=None, tokenizer=None, device=None, device_map=None, dtype=None, torch_dtype=None, model_kwargs=None, trust_remote_code=None, token=None, **kw):
    if task is None and model is None:
        raise RuntimeError('Impossible to instantiate a pipeline without either a task or a model being specified. Please provide a task class or a model')
    task = {'sentiment-analysis': 'text-classification'}.get(task, task or 'text-generation')
    if task not in _TASKS:
        if task in _OTHERS:
            import _num
            _num._unknown('transformers.pipeline ' + task)
            raise OSError("We couldn't connect to 'https://huggingface.co' to load the files, and couldn't find them in the cached files.\nCheck your internet connection or see how to run the library in offline mode at 'https://huggingface.co/docs/transformers/installation#offline-mode'.")
        raise KeyError("Unknown task %s, available tasks are %s" % (task, sorted(_OTHERS + tuple(_TASKS))))
    if model is None:
        model = _TASKS[task]
        print('No model was supplied, defaulted to %s and revision %s (https://huggingface.co/%s).\nUsing a pipeline without specifying a model name and revision in production is not recommended.' % (model, _REVISIONS[task], model), file=_sys.stderr)
    if isinstance(model, str):
        name = model
        model = AutoModelForCausalLM.from_pretrained(name, dtype=dtype or torch_dtype, device_map=device_map, **{k: v for k, v in (model_kwargs or {}).items() if k not in ('dtype', 'torch_dtype', 'device_map')})
        tokenizer = tokenizer if tokenizer is not None and not isinstance(tokenizer, str) else AutoTokenizer.from_pretrained(name)
    if device_map is None:
        if device is None:
            device = 'cuda:0' if _torch.cuda.device_count() else 'cpu'
        elif isinstance(device, int):
            device = 'cuda:%d' % device if device >= 0 else 'cpu'
        if str(model.device) != str(device):
            model.to(device)
    print('Device set to use %s' % model.device, file=_sys.stderr)
    return {'text-generation': TextGenerationPipeline, 'text-classification': TextClassificationPipeline, 'feature-extraction': FeatureExtractionPipeline, 'fill-mask': FillMaskPipeline}[task](task, model, tokenizer or _tokenizer(model._f))


class TrainingArguments:
    def __init__(self, output_dir='trainer_output', **kw):
        self.output_dir = output_dir
        self.__dict__.update(kw)


def __getattr__(name):
    if name in ('utils', 'logging'):
        import types
        class _Log:
            def __getattr__(self, n):
                return lambda *a, **k: None
        return _Log() if name == 'logging' else types.SimpleNamespace(logging=_Log())
    if name.startswith(('AutoModel', 'AutoProcessor')):
        return AutoModelForCausalLM
    for end, c in (('ForCausalLM', AutoModelForCausalLM), ('Tokenizer', PreTrainedTokenizerFast), ('TokenizerFast', PreTrainedTokenizerFast), ('LMHeadModel', AutoModelForCausalLM)):
        if name.endswith(end) and name[0].isupper():
            return c
    if not name.startswith('_'):
        _num._unknown('transformers.' + name)
    raise AttributeError("module 'transformers' has no attribute '%s'" % name)
