# The library of Python

`lib.zip` holds the files that Ubuntu 24.04 puts in `/usr/lib/python3.12` (Python 3.12.3, PSF licence) and those of the
packages in `/usr/lib/python3/dist-packages` that the pretend machine has: requests, urllib3, certifi, idna, yaml, psutil,
jinja2, markupsafe, packaging, blinker, six and setuptools. Their licences are in `LICENCES.txt`. The interpreter reads
them, and the pretend machine shows them, so that what a visitor finds on the disk is what runs.

`own/` was written here, and stands for what is not Python or not free:

- `own/_*.py`: parts of modules that CPython has in C, and that are easier to write in Python than in Go
- `own/_sqlite3.py`: SQLite for the module `sqlite3`: it reads and writes the real format of the file, and knows the SQL that programs send
  to a small database. No window functions, triggers, foreign keys, WAL or full-text search
- `own/dist/`: small stand-ins for numpy, torch, safetensors, openai, anthropic, httpx, boto3 with botocore, huggingface_hub, paramiko, tqdm, colorama,
  pynvml and chardet, over the Go module `_num`. They give what the real ones print, for what scripts use of them; anything
  else raises the error of a name that is not there, and is logged as unsupported
- `own/stdlib.txt`: the names in `sys.stdlib_module_names`

`own` is embedded beside the archive and needs no packing. To take a newer Ubuntu:

    docker run --rm ubuntu:24.04 sh -c 'apt-get -qq update && apt-get -qq install -y python3-requests python3-yaml python3-psutil python3-jinja2 python3-blinker python3-setuptools >&2; tar cf - /usr/lib/python3.12 /usr/lib/python3/dist-packages' | tar xf - -C /tmp/x
    python3 -I pack.py /tmp/x/usr/lib/python3.12 /tmp/x/usr/lib/python3/dist-packages

chardet is not among them, for its licence is the LGPL.
