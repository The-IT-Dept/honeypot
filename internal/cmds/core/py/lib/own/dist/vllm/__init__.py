# The part of vllm that runs a model inside of a program. It answers as the server of this machine does, and takes the
# memory that the real one takes: nearly all of the card, or it does not start.
import os as _os
import sys as _sys
import time as _time

import _gpu
import _mind
import _models
import _num

__version__ = _num._version('vllm') or '0.24.0'


class SamplingParams:
    def __init__(self, n=1, presence_penalty=0.0, frequency_penalty=0.0, repetition_penalty=1.0, temperature=1.0, top_p=1.0, top_k=0, min_p=0.0, seed=None, stop=None, stop_token_ids=None, bad_words=None, ignore_eos=False, max_tokens=16, min_tokens=0, logprobs=None, prompt_logprobs=None, skip_special_tokens=True, **kw):
        if n < 1:
            raise ValueError('n must be at least 1, got %d.' % n)
        if temperature < 0:
            raise ValueError('temperature must be non-negative, got %s.' % temperature)
        if not 0 < top_p <= 1:
            raise ValueError('top_p must be in (0, 1], got %s.' % top_p)
        if max_tokens is not None and max_tokens < 1:
            raise ValueError('max_tokens must be at least 1, got %s.' % max_tokens)
        self.n, self.temperature, self.top_p, self.top_k, self.min_p, self.seed, self.ignore_eos, self.max_tokens, self.min_tokens, self.logprobs = n, temperature, top_p, top_k, min_p, seed, ignore_eos, max_tokens, min_tokens, logprobs
        self.presence_penalty, self.frequency_penalty, self.repetition_penalty, self.skip_special_tokens = presence_penalty, frequency_penalty, repetition_penalty, skip_special_tokens
        self.stop, self.stop_token_ids, self.bad_words = [stop] if isinstance(stop, str) else list(stop or []), stop_token_ids or [], bad_words or []

    def __repr__(self):
        return 'SamplingParams(%s)' % ', '.join('%s=%r' % (k, getattr(self, k)) for k in 'n presence_penalty frequency_penalty repetition_penalty temperature top_p top_k min_p seed stop stop_token_ids bad_words ignore_eos max_tokens min_tokens logprobs skip_special_tokens'.split())


class CompletionOutput:
    def __init__(self, index, text, token_ids, finish_reason, stop_reason=None):
        self.index, self.text, self.token_ids, self.cumulative_logprob, self.logprobs, self.finish_reason, self.stop_reason, self.lora_request = index, text, token_ids, None, None, finish_reason, stop_reason, None

    def __repr__(self):
        return 'CompletionOutput(index=%d, text=%r, token_ids=%s, cumulative_logprob=None, logprobs=None, finish_reason=%s, stop_reason=%s)' % (self.index, self.text, self.token_ids, self.finish_reason, self.stop_reason)


class RequestOutput:
    def __init__(self, request_id, prompt, prompt_token_ids, outputs):
        self.request_id, self.prompt, self.prompt_token_ids, self.outputs, self.finished, self.metrics, self.lora_request, self.num_cached_tokens, self.prompt_logprobs = request_id, prompt, prompt_token_ids, outputs, True, None, None, 0, None

    def __repr__(self):
        return 'RequestOutput(request_id=%s, prompt=%r, prompt_token_ids=%s, encoder_prompt=None, encoder_prompt_token_ids=None, prompt_logprobs=None, outputs=%s, finished=True, metrics=None, lora_request=None, num_cached_tokens=0)' % (self.request_id, self.prompt, self.prompt_token_ids, self.outputs)


def _log(where, text, core=False, level='INFO'):
    print('%s%s %s [%s] %s' % ('\x1b[0;36m(EngineCore_DP0 pid=%d)\x1b[0;0m ' % (_os.getpid() + 137) if core and _sys.stderr.isatty() else '(EngineCore_DP0 pid=%d) ' % (_os.getpid() + 137) if core else '', level, _time.strftime('%m-%d %H:%M:%S', _time.gmtime()), where, text), flush=True)


class LLM:
    def __init__(self, model, *, tokenizer=None, tensor_parallel_size=1, dtype='auto', quantization=None, gpu_memory_utilization=0.9, max_model_len=None, max_num_seqs=256, seed=0, enforce_eager=False, trust_remote_code=False, download_dir=None, **kw):
        try:
            self._f = f = _models.Facts(str(model))
        except _models.NoModel:
            raise OSError("%s is not a local folder and is not a valid model identifier listed on 'https://huggingface.co/models'\nIf this is a private repository, make sure to pass a token having permission to this repo either by logging in with `hf auth login` or by passing `token=<your_token>`" % model) from None
        if not 0 < gpu_memory_utilization <= 1:
            raise ValueError('gpu_memory_utilization must be greater than 0 and at most 1. Got %s.' % gpu_memory_utilization)
        _log('utils.py:253', "non-default args: {'model': '%s'}" % model)
        _models.fetch(f, 'vllm', ['config.json'], False)
        _log('model.py:547', 'Resolved architecture: %sForCausalLM' % f.kind)
        most = min(max_model_len or f.context, f.context if not max_model_len else max_model_len)
        if max_model_len and max_model_len > f.context:
            raise ValueError('User-specified max_model_len (%d) is greater than the derived max_model_len (max_position_embeddings=%d or model_max_length=None in model\'s config.json).' % (max_model_len, f.context))
        kind = f.dtype if dtype == 'auto' else str(dtype).removeprefix('torch.')
        kind = 'float16' if kind == 'float32' and dtype == 'auto' else {'half': 'float16', 'float': 'float32'}.get(kind, kind)
        _log('model.py:1510', 'Using max model len %d' % most)
        _models.fetch(f, 'vllm', ['tokenizer_config.json', 'tokenizer.json', 'generation_config.json'], False)
        cards = _gpu.order()
        if not cards:
            raise RuntimeError('Failed to infer device type, please set the environment variable `VLLM_LOGGING_LEVEL=DEBUG` to turn on verbose logging to help debug the issue.')
        if tensor_parallel_size > len(cards):
            raise ValueError('World size (%d) is larger than the number of available GPUs (%d) in this node. If this is intentional and you are using:\n- ray, set distributed_executor_backend="ray".\n- multiprocessing, set nnodes appropriately.' % (tensor_parallel_size, len(cards)))
        _log('core.py:93', "Initializing a V1 LLM engine (v%s) with config: model='%s', tokenizer='%s', dtype=torch.%s, max_seq_len=%d, tensor_parallel_size=%d, seed=%d" % (__version__, model, tokenizer or model, kind, most, tensor_parallel_size, seed or 0), True)
        _time.sleep(1.5)
        self._cards = cards[:tensor_parallel_size]
        weights = f.bytes('float16' if quantization is None else 'int4') / tensor_parallel_size
        for c in self._cards:
            free, all_ = _gpu.room(c)
            want = all_ * gpu_memory_utilization
            if free < want:
                self._failed('ValueError: Free memory on device (%.2f/%.2f GiB) on startup is less than desired GPU memory utilization (%s, %.2f GiB). Decrease GPU memory utilization or reduce GPU memory used by other processes.' % (free / 2 ** 30, all_ / 2 ** 30, gpu_memory_utilization, want / 2 ** 30))
        for c in self._cards:
            _gpu.hold(c, 'vllm', int(weights))
        _models.fetch(f, 'vllm', [], True)
        _log('weight_utils.py:392', "Using model weights format ['*.safetensors']", True)
        took = min(40, 0.4 + weights / 6e9)
        _time.sleep(took)
        _log('default_loader.py:267', 'Loading weights took %.2f seconds' % took, True)
        _log('gpu_model_runner.py:2653', 'Model loading took %.4f GiB and %.6f seconds' % (weights / 2 ** 30, took + 0.61), True)
        cache = all_ * gpu_memory_utilization - weights - 1.1 * 2 ** 30
        each = 2 * 2 * f.width * f.layers / 4 / tensor_parallel_size
        if cache <= 0:
            for c in self._cards:
                _gpu.hold(c, 'vllm', None)
            self._failed('ValueError: No available memory for the cache blocks. Try increasing `gpu_memory_utilization` when initializing the engine.')
        words = int(cache / each) // 16 * 16
        if words < most:
            for c in self._cards:
                _gpu.hold(c, 'vllm', None)
            self._failed("ValueError: To serve at least one request with the models's max seq len (%d), (%.2f GiB KV cache is needed, which is larger than the available KV cache memory (%.2f GiB). Based on the available memory, the estimated maximum model length is %d. Try increasing `gpu_memory_utilization` or decreasing `max_model_len` when initializing the engine." % (most, most * each / 2 ** 30, cache / 2 ** 30, words))
        for c in self._cards:
            _gpu.hold(c, 'vllm', int(all_ * gpu_memory_utilization) - _gpu.CONTEXT)
        _log('gpu_worker.py:298', 'Available KV cache memory: %.2f GiB' % (cache / 2 ** 30), True)
        _log('kv_cache_utils.py:1087', 'GPU KV cache size: {:,} tokens'.format(words), True)
        _log('kv_cache_utils.py:1091', 'Maximum concurrency for {:,} tokens per request: {:.2f}x'.format(most, words / most), True)
        if not enforce_eager:
            self._work(1.8)
            _log('gpu_model_runner.py:3480', 'Graph capturing finished in 2 secs, took 0.%02d GiB' % (12 + f.layers), True)
        _log('core.py:218', 'init engine (profile, create kv cache, warmup model) took %.2f seconds' % (3.1 + f.layers / 9), True)
        self._most, self._seqs, self._n, self._dice = most, max_num_seqs, 0, seed or 0

    def _failed(self, why):
        _log('core.py:866', 'EngineCore failed to start.', True, 'ERROR')
        print('(EngineCore_DP0 pid=%d) %s' % (_os.getpid() + 137, why), file=_sys.stderr, flush=True)
        raise RuntimeError('Engine core initialization failed. See root cause above. Failed core proc(s): {}')

    def _work(self, seconds):
        for c in self._cards:
            _gpu.work(c, seconds, 1e9)
        _time.sleep(seconds)

    def get_tokenizer(self):
        import transformers
        return transformers.AutoTokenizer.from_pretrained(self._f.name)

    def generate(self, prompts, sampling_params=None, use_tqdm=True, **kw):
        l = [prompts] if isinstance(prompts, (str, dict)) else list(prompts)
        return self._run([(None, p if isinstance(p, str) else p.get('prompt') if isinstance(p, dict) else str(p)) for p in l], sampling_params, use_tqdm)

    def chat(self, messages, sampling_params=None, use_tqdm=True, **kw):
        l = [messages] if messages and isinstance(messages[0], dict) else list(messages)
        return self._run([([[m['role'], str(m['content'])] for m in t], '\n'.join('<|im_start|>%s\n%s<|im_end|>' % (m['role'], m['content']) for m in t) + '\n<|im_start|>assistant\n') for t in l], sampling_params, use_tqdm)

    def _run(self, l, params, bar):
        params = params if params is not None else SamplingParams()
        began, out, got, read = _time.monotonic(), [], 0, 0
        for i, (turns, text) in enumerate(l):
            p = params[i] if isinstance(params, (list, tuple)) else params
            ids = [x for _, n in _models.tokens(self._f, text) for x in n]
            if len(ids) >= self._most:
                raise ValueError('The decoder prompt (length %d) is longer than the maximum model length of %d. Make sure that `max_model_len` is no smaller than the number of text tokens.' % (len(ids), self._most))
            read += len(ids)
            said = []
            for k in range(p.n):
                self._dice += 1
                parts, whole = _mind.say('vllm', self._f.name, turns or [], '' if turns else text, int(p.max_tokens or 512), self._dice if p.temperature else k)
                s, why, stop = ''.join(parts), 'stop' if whole else 'length', None
                for w in p.stop:
                    if w in s:
                        s, why, stop = s[:s.index(w)], 'stop', w
                took = [x for _, n in _models.tokens(self._f, s) for x in n]
                got += len(took)
                said.append(CompletionOutput(k, s, took, why, stop))
            out.append(RequestOutput(str(self._n), text, ids, said))
            self._n += 1
        long = max((len(c.token_ids) for r in out for c in r.outputs), default=0)
        speed = self._f.speed(0)
        self._work(max(long / speed, got / (speed * min(len(l) or 1, self._seqs))) + 0.03)
        t = max(_time.monotonic() - began, 1e-3)
        if bar:
            print('Processed prompts: 100%%|██████████| %d/%d [%02d:%02d<00:00, %.2fit/s, est. speed input: %.2f toks/s, output: %.2f toks/s]' % (len(l), len(l), t // 60, t % 60, len(l) / t, read / t, got / t), file=_sys.stderr, flush=True)
        return out

    def shutdown(self):
        for c in self._cards:
            _gpu.hold(c, 'vllm', None)

    __del__ = shutdown


def __getattr__(name):
    if not name.startswith('_'):
        _num._unknown('vllm.' + name)
    raise AttributeError("module 'vllm' has no attribute '%s'" % name)
