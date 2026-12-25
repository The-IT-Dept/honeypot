# What people paste into a report: python3 -m torch.utils.collect_env.
import os
import platform
import subprocess
import sys

from .. import __version__, cuda, version


def _run(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else ''


def _first(cmd, of=None):
    s = _run(cmd).split('\n')[0]
    return (s if of is None else s.partition(of)[2]) or 'Could not collect'


def get_pretty_env_info():
    os_name = _first('grep PRETTY_NAME= /etc/os-release', '=').strip('"')
    gcc = _first('gcc --version').replace('gcc ', '')
    try:
        nvcc = _run('nvcc --version || /usr/local/cuda/bin/nvcc --version').split('release ')[1].split(', V')[1].split('\n')[0]
    except IndexError:
        nvcc = 'Could not collect'
    gpus = '\n'.join('GPU %d: %s' % (i, cuda.get_device_name(i)) for i in range(cuda.device_count()))
    libs = [x for x in _run('pip list --format=freeze').split('\n') if x.split('==')[0] in ('numpy', 'torch', 'torchvision', 'torchaudio', 'triton', 'mypy_extensions', 'flake8', 'optree', 'onnx', 'onnxruntime')]
    return '''PyTorch version: %s
Is debug build: False
CUDA used to build PyTorch: %s
ROCM used to build PyTorch: N/A

OS: %s (%s)
GCC version: %s
Clang version: %s
CMake version: %s
Libc version: glibc-%s

Python version: %s (64-bit runtime)
Python platform: %s
Is CUDA available: %s
CUDA runtime version: %s
CUDA_MODULE_LOADING set to: %s
GPU models and configuration: %s
Nvidia driver version: %s
cuDNN version: Could not collect
Is XPU available: False
HIP runtime version: N/A
MIOpen runtime version: N/A
Is XNNPACK available: True
Caching allocator config: N/A

CPU:
%s

Versions of relevant libraries:
%s
[conda] Could not collect''' % (
        __version__, version.cuda, os_name, platform.machine(), gcc, _first('clang --version'), _first('cmake --version', 'version '), platform.libc_ver()[1] or '2.39', sys.version.replace('\n', ' '), platform.platform(), cuda.is_available(), nvcc, os.environ.get('CUDA_MODULE_LOADING', 'LAZY') if cuda.is_available() else 'N/A',
        '\n' + gpus if '\n' in gpus else gpus or 'No CUDA', _first('nvidia-smi --query-gpu=driver_version --format=csv,noheader'), _run('lscpu'), '\n'.join('[pip3] ' + x for x in libs))


def main():
    print('Collecting environment information...')
    print(get_pretty_env_info())


if __name__ == '__main__':
    main()
