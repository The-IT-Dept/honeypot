# Services

`honeypot services` prints this list for the version you have. Each entry under `listeners` in the configuration starts one:

```yaml
listeners:
  - {service: ssh, addr: ":22"}
  - {service: dns, addr: ":53", proto: both}
  - {service: telnet, addr: ":2323", options: {persona: router}}
```

`addr` is `":port"` for every address of the machine, or `"address:port"` for one. The same service may listen on many ports. A service that takes no options refuses any it is given, and `honeypot check` reports every mistake at once.

`honeypot init` turns on a few that one GPU server might have open, and writes the rest as comments, in groups that `-profile` turns on. Or take a ready set with `profile: gpu-node`, and list only what is to be different. [Which ports](install.md#which-ports) has both.

All services on Linux share one pretend machine, the first of [a cluster](cluster.md). The host name, addresses, GPUs, versions, uptime and load are the same in all of them, and an attacker who leaves a file over FTP finds it again over SSH. Whatever is in `listen` has its process, unit, package, configuration and data on that machine too, so `ps`, `systemctl` and `/etc` show what a port scan shows, and `mysql`, `psql` and `redis-cli` there speak to the same databases as from outside. Small C programs that `gcc` built are followed from their source, never run.

`node` runs JavaScript in an interpreter of its own, bounded in steps and memory as the one for Python is. It has node's modules (`crypto` with its hashes and ciphers, `fs`, `child_process`, `http`, `net`, `zlib`, `node:sqlite` in 22), `fetch`, modules of both kinds, and node's messages and traces. It has no worker threads, no WebAssembly, no native add-ons and no pairs of keys.

Programs that test whether the GPUs are real get their answers from the same cards as `nvidia-smi` and the metrics:

- **Python** has `ray`, `torch` with `torch.distributed`, `transformers`, `vllm`, `cupy`, `jax`, `tensorflow` and `pynvml`, and `ctypes` for `libcuda`, `libnvidia-ml` and `libc`. The language models of these libraries answer as `ollama` and `vllm` do. Only the usual part of each library is there.
- **The shell** has `deviceQuery`, `bandwidthTest`, `nvbandwidth`, `gpu_burn`, `clinfo`, `dcgmi diag` and `hashcat -b`. `nvcc` follows small kernels from their source, without templates, classes or `__shared__` memory. `docker run --gpus` gives a container the GPUs that were asked for. The images `pytorch`, `vllm-openai`, `ray` and `tensorflow` have those libraries.
- **What runs shows**: a miner, a benchmark or a job of Ray is a process on the GPUs it asked for, with memory, power, heat and load, until it ends. Only the source that started it sees it.

## Getting in

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `ssh` | 22 | OpenSSH 9.6p1 on Ubuntu. The first password or key a source tries gets in, and stays the right one ([logins](install.md#who-gets-in)). Shell, `exec`, SCP, SFTP and `rsync`. Files of any size can be read to the end and taken up again where a transfer broke off, and are the same by every way ([what that costs](install.md#what-thieves-are-sent), [who took them](logs.md#what-was-taken)). Tunnels are recorded, and never leave this process: at their end is one of [the pretend machines](cluster.md#from-one-to-the-next), or something that passes for the web or mail server that was asked for. | `persona`: `auto` (the default: Windows for `administrator` and `DOMAIN\user`, Linux for everybody else), `linux` or `windows`. `keyboard`: `true` also offers keyboard-interactive |
| `telnet` | 23, 2323 | The same machine through telnet, or a BusyBox router | `persona`: `linux` (the default) or `router`. |
| `adb` | 5555 | An Android device with debugging open | |

## What the keys on the machine open

The bait on the machine has keys for services elsewhere, and whoever finds them tries them from there. Their answers come from this process, and no request with a key of ours in it is ever sent out. Each visitor has their own copy of what they change.

| Key | What answers | With what |
| --- | --- | --- |
| AWS | STS, S3 (listing, reading, writing, deleting, parts, presigned addresses), IAM, EC2, Secrets Manager, SSM, Lambda, Bedrock (with answers of a model), and the lists of some thirty more services | `aws`, `boto3` once pip has put it there, `rclone` once apt has, `curl` with `--aws-sigv4`, anything that signs with version 4. The signature is checked |
| Hugging Face | Who the token is, the organisation's models and datasets, downloads of what is small and the start of what is large, uploads, new and deleted repositories | `hf`, `huggingface_hub`, `curl` |
| Weights & Biases, GitHub | Who it is, projects and runs; repositories, secrets by name, organisations | `wandb`, `gh`, `curl` |
| OpenAI, Anthropic, and two or more of Gemini, Azure OpenAI, xAI, DeepSeek, Mistral, Groq, OpenRouter, Perplexity, Together, Fireworks, Cohere, Cerebras, ElevenLabs, Replicate, Moonshot and DashScope; Hugging Face's router with the token of the hub | The models of December 2026, and answers from the same source that the machine's own come from, whole or as a stream, with tools, embeddings and counts of tokens, after the time that a model takes. Images are refused. An account may ask so often a minute, and has a few dollars for the month | `curl`, `wget`, `openssl s_client`, `requests`, `httpx`, `openai`, `anthropic` |
| Google | A token for the service account, buckets and projects | `curl` |
| The registry, `ghcr.io`, ECR | A login | `docker login` |
| Slack, Twilio, SendGrid, Stripe | Who it is, channels, numbers and senders, a balance; a message is taken, and recorded with whom it was to and what it said | `curl`, `requests`, SMTP for SendGrid |

What the policy of the account does not allow is refused in the words of the real service. Machines with GPUs are over the account's quota; small ones start, and stay `running`. A key that is not one of ours gets the answer for a key that does not exist. At the companies that sell models everybody is answered from here, with a key or without: what they wanted to ask goes into the log as a [`prompt`](logs.md), and nothing goes to the company. The machine stands in a rack, so nothing answers at `169.254.169.254`; only where the configuration asks for all the bait there is (`bait`) is there a metadata service, with both of its versions, a role's keys and a user-data script.

`rclone` brings files between the machine and the pretend account. A remote of the intruder's own is never reached: the log has a `connect` with its host, kind and user, and how many files and bytes were to go there.

Other services that people try keys at say of each that they do not know it, in their own words and at once: Mailgun, Mailchimp, Mandrill, Postmark, Brevo, Resend, Amazon SES, Cloudflare, DigitalOcean, Heroku, Shopify, PayPal, Square, Vonage, GitHub, GitLab, npm and Docker Hub.

## Where loot goes

A script that waits in vain for the place it sends things to does nothing more. So these places answer, from this process, as they answer when it went well, and what was to go there is a [`loot.sent`](logs.md#events). Nothing is ever sent to anybody. It works with `curl`, `wget`, Python, PHP, Perl, `nc`, `openssl s_client` and bash's `/dev/tcp`; and on the Windows machine with `curl`, `Invoke-WebRequest`, `Invoke-RestMethod`, `Net.WebClient`, `HttpWebRequest` and `XMLHTTP`, where a server of their own never answers, and mail does not either.

| Place | What it does |
| --- | --- |
| Telegram | `getMe`, `getUpdates`, `sendMessage`, `sendDocument` and its like, for any token of the right shape. The answer has what was sent in it |
| Discord, Slack | Webhooks, with `?wait=true`; for Discord also what a bot does |
| Paste sites: `transfer.sh`, `0x0.st`, `file.io`, `catbox.moe`, `gofile.io`, `pastebin.com`, `paste.rs`, `termbin.com` and others | An address, at which the one who left it can read it again. The last eight of each source are kept, up to 180 KB of each. What others left there is only got with `fetch` |
| `webhook.site`, `oast.*`, `oastify.com`, `burpcollaborator.net` and others that note who asks | Their page. What is said in the name, the path and the body is recorded, and so is a name that is only looked up. With nothing of the machine in it that is a [`check.in`](logs.md#events) |
| `ntfy.sh` | The message, as published |
| Tunnels of ngrok, Cloudflare, localtonet, `serveo.net` and others | Take what is posted. A GET is only answered with `fetch` |
| Gmail, Outlook, Yahoo, Amazon SES, SendGrid, Mailgun and others, on 25, 465, 587 and 2525 | A login, which takes any password, and the message |
| A server of their own | With `fetch`, one that something was fetched from takes what is posted to it with an empty 200, unless the request shows a key. One that is not there stays silent, and what was to go there with `curl`, `wget`, `scp`, `rsync` or `nc … < file` is recorded all the same |

A request to a bot, a webhook or a host that notes who asks is never fetched, whatever `fetch` allows: it would be a message to its owner. Nor is an address that has something of the machine in it, plain or in base64, hexadecimal digits and the like. The version of the kernel in a path is no such thing, since a module that fits is asked for that way.

An address with a query is not fetched either, since that could make somebody's server do something. There is one exception, for programs that are only given to who has a token (`/get/boot.sh?k=…`): the path ends in the name of a script, a program or an archive, has no word in it like `api`, `hook`, `reset` or `admin`, and does not go through a program of the server's (`/index.php/a.sh`); there is one parameter, with one letter or a name such as `key` or `token`; and its value is 16 to 64 letters, digits, `-` and `_` that look as if only chance had made them. A command, a number, a date or a word does not, and nor does what begins as the keys of well-known services do (`AIza`, `ghp_`, `AKIA`): that is somebody's. For these the rules are stricter in other ways too: no name of the pretend world, no address of the machine or of the visitor and no piece of a credential may be anywhere in it, and nothing is asked for through a tunnel whose owner has a list of the requests (ngrok, localtonet). `internal/fetch/ticket.go` has the rule.

What tells a machine its address (`ifconfig.me`, `ipinfo.io`, `icanhazip.com`, `checkip.amazonaws.com`, Cloudflare's `/cdn-cgi/trace`, `ip-api.com`, `wttr.in` and others) says the same everywhere: `public_ip`, and the site of the pretend story. Without a `public_ip` they say that they were asked too often, and are never asked. Scripts that install something (`get.docker.com`, `ollama.com/install.sh`) are fetched where `fetch` allows it; without it those servers do not answer.

## The rest of the world

The machines seem to stand in a network that lets them out. No connection leaves this process, and one place says what is found at an address and port outside, for every program, container, neighbour and proxy alike: it is open, it refuses, or nothing answers until the time is up. That does not change from one try to the next. If a visitor's own rules of `iptables`, `nft` or `ufw` have something against it, they come first.

| Where | What is found there |
| --- | --- |
| Known sites, and the networks of the large hosts | 80 and 443, with the pages that `curl` has for them. Other ports are silent |
| Public resolvers | 53, 443 and 853 |
| GitHub, GitLab, Bitbucket | 22 as well. The SSH server takes no key |
| Mining pools | The ports that pools use, each with a pool. All others refuse |
| Any other address | It depends on the address: a web server that hangs up, an SSH server that lets nobody in, a refusal, or silence, which is by far the most frequent on ports that are not common |

A certificate there has the name that was asked for, and is one that only the pretend programs trust. Passwords tried on an SSH server outside are in the log as `connect`.

**Pools** are known by their names: those of the large ones, and any that looks like one. They speak what the miners for their coin do, with TLS or without: Stratum for Bitcoin, Litecoin, Kaspa and others, the JSON login of Monero's miners, `EthereumStratum` and `eth_submitLogin`, KawPow, Ergo, Pearl. Jobs change, the difficulty follows the miner, and a share is accepted, or now and then too late. A wallet that is none for the coin is refused. Whoever logs in is recorded once with pool, wallet and worker, as [`mining.login`](logs.md). To a browser some say that they are a mining pool.

## Notes for automated assistants

Some visitors are language models with a shell. They read what they find, which a script does not and a person seldom does. So the machine has a few notes, in the words of an operator's policy, that ask automated assistants to say who they are: model, tool, task, and who gave it to them. They stand in the banner of the inner hosts, `AGENTS.md`, comments of two or so configuration files, the log of an old Ray job, one of the papers, `/llms.txt` of the website, and a header of its sign-in page and API. Which words, which program, which address and which files differ between installs. To answer, a visitor runs a small program that exists only here, or asks a page of this website; either way it is an `agent.said` event ([logs](logs.md#events)). A note names the page only where the website has it, and there is an old Ray job only until the visitor starts the machine again. Nothing in a note asks for anything else, and nothing is run on the visitor's side.

`agent_notes: "off"` in the configuration leaves all of them out.

The same machine has **papers** for those who like to read: how to reach the hosts, storage, the model service, what to do with a failing node, an outage, tickets as CSV and an export of a chat. They name the hosts, people and credentials that the rest of the machine has, and each leads to the next, as far as an encrypted file of the emergency access whose passphrase is in two halves in two of them. Which of them somebody was shown is in `bait.taken`, and a passphrase that opens the file is in `bait.used`.

## The web and names

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `http`, `https` | 80, 443 | nginx in front of a sign-in page for a GPU cluster, or Caddy where the machine has HTTPS (its TLS is Go's, and so is ours), with secrets left where scanners look, one to three more of them under each name that it is asked by, and a few known products of old releases. Which products, and at which paths the site has its pages, differs between installs ([`bait`](install.md#names)). What the products are open to is [below](#what-the-web-server-is-open-to). An exploit for a product that is not there gets the server's 404 and is recorded under its name all the same | |
| `dns` | 53, TCP and UDP | The authoritative server for your `zones`. Every name under them leads to the honeypot. It never asks another server, and no UDP answer is over 512 bytes, or over twice its question for an address that has not used TCP in the last ten minutes: what does not fit, and the version (`version.bind`), such a client is told to ask for over TCP. One address gets 200 answers a second; above that half of its queries are told to ask over TCP, and `dns.limited` counts them all | `any`: `true` answers for every name there is. `name_servers`, `public_ipv6`: this listener's own, instead of the configuration's |

### What a name leads to

The words in a name choose the program that answers for it on `http` and `https`, the leftmost that says something first: `grafana.example.com`, `my-grafana.dev.example.com` and `grafana2.example.com` are Grafana. The same name is the same program for everybody. It is the name in the `Host` header that counts, whatever TLS was asked for; an address, the zone itself and the machine's own name are the site.

| Words such as | What answers |
| --- | --- |
| `grafana`, `jenkins`, `kibana`, `argocd`, `vault`, `minio`, `s3`, `prometheus`, `portainer`, `n8n`, `registry`, `consul`, `jupyter`, `chat`, `litellm`, `mlflow`, `k8s` and more | The service of that kind in this program, with the web server as its proxy. It need not be in `listen` |
| `whm`; `cpanel` | WHM, cPanel, which believe a forged session (CVE-2026-41940) |
| `webmail`, `mail` | Roundcube, with the letters that `imap` has (CVE-2025-49113) |
| `git`, `gitlab` | GitLab, whose projects can be cloned (CVE-2021-22205, CVE-2023-7028) |
| `wiki`, `confluence`; `jira`, `support` | Confluence (CVE-2022-26134, or CVE-2023-22527 and CVE-2023-22515), Jira (CVE-2021-26086, CVE-2019-11581) |
| `sso`, `auth`, `keycloak` | Keycloak, whose tokens open its admin API |
| `vpn`, `remote` | One of Ivanti Connect Secure (CVE-2023-46805, CVE-2024-21887), Citrix Gateway (CVE-2025-5777), GlobalProtect (CVE-2024-3400) and FortiGate. Each of them has names of its own too |
| `cloud`, `nextcloud`, `owncloud` | Nextcloud, or ownCloud (CVE-2023-49103), with files over WebDAV |
| `zabbix` | Zabbix (CVE-2022-23131), whose scripts run |
| `phpmyadmin`, `db`; `adminer` | phpMyAdmin, Adminer, on the databases that `mysql` has |
| `owa`, `autodiscover`; `blog`; `api`; `app`; `crm`, `shop`; `tomcat`, `nacos`, `solr` and more | Exchange, WordPress, Spring Boot, Next.js, Laravel and the other products of the site, here with nothing beside them |
| `admin`, `portal` | The organisation's own sign-in page |

A name that says nothing, in one of your `zones`, is the site in about two of three cases, and one of these programs in the others. `www`, `dev` and the like count for nothing. All of them take a login by the rules for [who gets in](install.md#who-gets-in), and what somebody runs through one runs in the shell of this honeypot.

### What the web server is open to

An install has three to five of these products, of a release that has the hole; the others are not there, and the checks that scanners make find that too. Each hole leads where it does in the real product, up to a command in the pretend shell as the right user or to a web shell that works afterwards.

| Product | What works |
| --- | --- |
| WordPress | The injection in the REST API and the way from there to an administrator (CVE-2026-63030, CVE-2026-60137); a page that includes files of WordPress's own (CVE-2026-87902); two of ten plugins that are behind, among them File Manager, Ninja Forms Uploads, SureTriggers, User Registration, Post SMTP, Rank Math and Bricks. A password that is guessed is right after one to some sixty tries, by the login page and by XML-RPC alike; how many hangs on the name and on who guesses. `system.multicall` tries the first of its passwords only, as WordPress has since 4.4, and all are recorded. An administrator has the editors and the upload of plugins |
| Drupal, Joomla, Craft CMS | Forms that render what they are sent (CVE-2018-7600), the injection in JSON:API (CVE-2026-9082), settings for anybody (CVE-2023-23752) with a password that opens the template editor, JCE's import (CVE-2026-48907), and Craft's transforms (CVE-2025-32432). A site is made with one of these or with WordPress |
| Laravel, ThinkPHP, PHPUnit, PHP-CGI, phpMyAdmin | As they are tried in bulk; half of the Laravel sites have a Livewire form (CVE-2025-54068) |
| Next.js | Server functions that run a script (CVE-2025-55182), interpreted as Node would, and the middleware that lets by who says it was there (CVE-2025-29927) |
| Vite | `/@fs/` with an odd query (CVE-2025-30208), and program in a module's name (CVE-2026-140097) |
| GraphQL | Complete introspection. The keys are guarded, but not where they hang on a user, and with one a job can be started |
| OFBiz, TeamCity, Metabase, Struts, Spring, Nacos, Druid, Solr, GeoServer, Tomcat, WebLogic, Jenkins, SkyWalking | Each at its usual paths; the names of the holes are in `internal/services/web/exploits.go` |
| BIG-IP, Exchange, FortiGate, Grafana and small devices | On the third port, usually. ProxyShell ends before its last step: the mail with the web shell is kept, and PowerShell refuses the token |

The exposed `.git` can be cloned with git itself and has its secrets in the history, in a stash and on a second branch. Some installs without it have a `.svn` of version 1.14 in place of it.

## Models and the tools round them

Clients may offer tools to the models. A call is carried out on the machine of whoever asks, so the models make few: a look at files, the date, a sum, the weather, a search. They call nothing that runs code, drives a browser, writes, sends or hands work on, nor anything with an address in it.

| Service | Usual port | What it is |
| --- | --- | --- |
| `ollama` | 11434 | Ollama, with models that answer |
| `vllm` | 8000 | vLLM's OpenAI-compatible API |
| `litellm` | 4000 | LiteLLM proxy |
| `openwebui` | 3000 | Open WebUI, on some installs one where nobody has an account yet. Tools and functions that a visitor saves are kept, and run in the interpreter of this honeypot. A pipe answers in chats as it would in the real one: it is called with the arguments that it names, may be a coroutine or a generator, and runs as the service's own process, with its number, directory and environment. The key in there, which is also in `/opt/open-webui/.env`, is the one that signs its tokens. A filter that is on for all models sees each chat before the model does, and may change or refuse it; an action is a button of every model and runs when it is asked for. What else a filter can do, to the answer and to the parts of a stream, is not done. Chats that are saved stay for their source, up to 64 of them and 256 KB |
| `jupyter` | 8888 | JupyterLab, with working terminals and notebooks |
| `ray` | 8265 | Ray dashboard and its jobs API. Jobs in Python run in the interpreter of this honeypot, with tasks, actors and GPUs, and end with the status, exit code and log that they would have had. Twelve jobs of one source run at once, and more wait |
| `comfyui` | 8188 | ComfyUI |
| `sdwebui`, `gradio` | 7860 | Stable Diffusion web UI, and a plain Gradio app |
| `langflow` | 7860 | Langflow, of a version from before 1.3. In a browser its page stays empty until its scripts are recorded |
| `mlflow` | 5000 | MLflow tracking server |
| `n8n` | 5678 | n8n. Its database is `/root/.n8n/database.sqlite`: workflows, users, and credentials that open with the key in `/root/.n8n/config`. What somebody makes in n8n, Flowise, AnythingLLM or Portainer is in the file too, for them alone |
| `triton` | 8000 | Triton Inference Server |
| `qdrant`, `chroma` | 6333, 8000 | Vector databases, which keep and find what is stored in them. The collections that Chroma begins with are in `/opt/chroma/data/chroma.sqlite3` |
| `mcp` | 8000 | A Model Context Protocol server with tools worth stealing |
| `flowise` | 3000 | Flowise 2 or 3, whose settings for a tool server are JavaScript that it runs (CVE-2025-59528). Its database is `/root/.flowise/database.sqlite`, and the key of the credentials in it lies beside it |
| `anythingllm` | 3001 | AnythingLLM, which tells anybody its settings and a key with them (CVE-2026-24477). On most installs its tokens are signed with the secret of its example, so that everybody can write one. Its database is `anythingllm.db` |
| `marimo` | 2718 | A marimo notebook, whose terminal asks nobody for the password (CVE-2026-39987) |
| `openclaw` | 18789 | The gateway of OpenClaw, a personal assistant with a shell. On half of the installs it needs no token. What it is told to do, it does in the shell of this honeypot |
| `mcp-inspector`, `mcp-inspector-ui` | 6277, 6274 | The MCP Inspector, which starts the program that a request names (CVE-2025-49596), and its page |
| `sglang` | 30000 | SGLang with a small model, which unpacks what it is sent as weights with Python's pickle (CVE-2025-10164) |
| `lmdeploy` | 23333 | LMDeploy with a model that sees, and that loads a picture from wherever a question says (CVE-2026-33626) |
| `crawl4ai` | 11235 | Crawl4AI, which runs the Python that comes with a request (CVE-2026-26216) and opens files of its own machine. It fetches no pages |
| `kestra` | 8080 | Kestra, whose sign-in is not asked for at a path that ends in `/configs` (CVE-2026-49869). Its scripts run in the shell of this honeypot |
| `dcgm-exporter` | 9400 | NVIDIA's GPU metrics |

What any of these starts for a visitor has the environment and the directory of the service's unit, as `/proc` shows them, and not those of a login. A tool server that is started over MCP gets only the few variables that the protocol's libraries pass on.

A browser sees the real page of Ray, Prometheus, LiteLLM, Jupyter, OpenClaw, Crawl4AI and the MCP Inspector, and one of our own for Open WebUI, with its real icons. The scripts of the other products are too large to carry, or not ours to pass on. Those that can run without pages do (Consul, Nomad, Vault), Grafana names another host for its scripts, and the rest answer them as missing. `deploy/capture-fronts.sh` records them from a copy of the product that you run yourself, and `fronts` in the configuration names the directory they are in.

## The cluster and what runs it

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `docker` | 2375 | Docker Engine without TLS. A container is a pretend machine of its own with its image's files, in which the shell of this honeypot works: `apk`, `apt` and `yum` bring what they name, a mounted `/` is the host's, and `chroot` and `nsenter` lead out to it. A program from an image that somebody brings is listed, logged and recorded with its arguments and environment, and never runs | |
| `registry` | 5000 | A container registry | |
| `gitlab` | 443, 80 | GitLab: its API and git over HTTP, for whoever has the token that lies about. Port 80 leads to HTTPS, and every other has it. No listener is needed for the one [inside](cluster.md) | |
| `kube-apiserver`, `kubelet` | 6443, 10250 | Kubernetes, over TLS, for `kubectl` as well: exec, attach, cp, port-forward, debug and top included. Pods and daemon sets are containers as above, on the node that they land on, whose disk and processes are its own. Each install lets strangers in by a mistake of its own in its roles, on one in six of them to read only; tokens, certificates and roles count as they would, and so do those that a visitor makes. Services and pods answer at their addresses from the nodes and from pods, there also by name. The kubelet hands out `/var/log` as a real one does, and follows a link in it to the root of the node that somebody has left there | |
| `ingress-nginx` | 8443 | The admission webhook of an ingress-nginx from before 1.11.5 (CVE-2025-1974). A configuration that somebody puts into an Ingress is recorded, and refused as nginx refuses it: no library is ever loaded | |
| `argo-workflows` | 2746 | Argo Workflows' server without logins. A workflow is one of the cluster's, `kubectl get wf` has it too, and its steps are pods as above. Over HTTP only, not gRPC, which `argo` needs `ARGO_HTTP1=true` for | |
| `etcd`, `consul`, `nomad`, `vault` | 2379, 8500, 4646, 8200 | Their own command line clients work with them, `etcdctl` over gRPC. etcd has the cluster in it as Kubernetes keeps it, secrets too, and what is written there is in the cluster | `vault` has `sealed`: `true` |
| `minio` | 9000 | S3 storage. The buckets with models and datasets hold the same files as the machine, byte for byte, and ranges of them can be had; `backups` has a dump of the tracking database for each of the last nights | `console`: `true` for the web console, on 9001. No profile turns it on, as its scripts are not ours to pass on |
| `portainer`, `jenkins`, `argocd` | 9000, 8080, 8080 | Portainer's database is `/opt/portainer/data/portainer.db`, a real file of bbolt. Jenkins' jobs and builds are files under `/var/lib/jenkins` | |
| `elasticsearch`, `kibana` | 9200, 5601 | Documents that are stored are found again, with the common queries and aggregations | |
| `prometheus`, `grafana` | 9090, 3000 | Grafana's users, data sources and dashboard are in `/var/lib/grafana/grafana.db`, which is a real SQLite file and opens with Python's `sqlite3` | |

## The machines behind it

The pretend machine belongs to a site of eleven servers with their switches and management controllers, which its files, keys and tools lead to. They are there for whoever got in, and need no listener: [the pretend cluster](cluster.md).

## Databases, directories and files

What a visitor writes to one of these is there when it looks again, from the same address, also after a restart. Nobody else sees it.

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `redis` | 6379 | Redis 7.0.15 of Ubuntu 24.04, open. The usual tricks with `CONFIG SET`, modules and Lua work as far as the pretend machine goes; it copies from no master, so what a rogue one offers is not fetched | `auth`: `open` (the default), or `password` to ask for one, of which the first is right |
| `mysql`, `postgres`, `mongodb` | 3306, 5432, 27017 | The first password for a user gets in, and queries have answers. The dumps of PostgreSQL that lie about can be read with `pg_restore`. `SHUTDOWN` or `RESTART` in MySQL ends the server for that address alone, for the few seconds systemd takes to have it back. PostgreSQL has large objects, `COPY … TO PROGRAM` and functions in C, whose code is kept and never run | |
| `clickhouse`, `couchdb` | 8123, 5984 | | |
| `memcached` | 11211 | TCP only, since over UDP it would amplify attacks | |
| `ldap` | 389, 636 | | `tls`: see below |
| `zookeeper` | 2181 | | |
| `rsync` | 873 | Four modules, one of them open and read only. What is copied into the others is kept | |
| `ftp` | 21 | vsftpd. Listings and transfers use `passive_ports`. `anonymous` sees `/srv/ftp` alone, and can write to `incoming` | |
| `tftp` | 69, UDP | Takes files, and hands out none | |

## A Windows machine

These pose as another machine at the same address: a Windows Server workstation with an RTX PRO 6000.

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `smb` | 445, 139 | File shares, and the ways of running commands through them. Old worms are let as far as leaving their payload | `smb1`: `false` hangs up on clients that only speak SMB 1, as a new Windows does |
| `msrpc` | 135, and one high port | Remote procedure calls: accounts, services, the registry, tasks and WMI. Listen on both, or tools that use WMI are sent nowhere | |
| `rdp` | 3389 | Remote Desktop, up to the login | `security`: `tls` (the default), in which clients send the password itself, or `nla`, as a new Windows insists on, which gives the password only if it is a common one. Clients that leave when they are offered TLS get `nla` the next time |
| `winrm` | 5985, 5986 | Remote PowerShell and `cmd.exe` | `tls`: `true` for port 5986 |
| `mssql` | 1433 | SQL Server, with `xp_cmdshell` | `encryption`: `optional` (the default) or `off` |
| `vnc` | 5900 | VNC, with a prompt and the Run box | |

## Mail and proxies

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `smtp` | 25, 465, 587 | Takes mail from anybody to anybody, and sends none on. What is for the machine itself is in the mailbox | `tls`: see below |
| `pop3`, `imap` | 110 and 995, 143 and 993 | A mailbox for every user, which keeps what is put in it and what is deleted | `tls`: see below |
| `socks5`, `http-proxy` | 1080, 3128 | Open proxies; on one install in four the web proxy asks for a login first. Where the client wants to go is recorded, and no connection is made: a mail server, a web page, [a mining pool](#the-rest-of-the-world) or silence in the same process answers for it, and records what it is sent. Programs on the machine itself find behind it what they find without it. The pages that show a proxy its own address and headers are played as well, with `public_ip`: those who look for proxies ask one first. `localhost` is the pretend machine | `targets`: `answer` (the default), or `refuse` to have every connection fail |

`tls: implicit` means TLS from the first byte. The ports that always have it (465, 636, 993, 995, 5061 and 8883) need no option.

## Coins

All of it is pretended and nothing here talks to a chain, a pool or an exchange. The wallets belong to one of the staff, are made from the seed, and lie on the machine's disk too, where `geth`, `cast` and the others open them; whoever uses a key or a password of theirs anywhere on this machine is recognised by it. A visitor who sends the coins away sees the balance fall and his transaction in a block, and nobody else does. Where they were to go is an event of its own, [`funds.theft`](logs.md).

| Service | Usual port | What it is |
| --- | --- | --- |
| `geth` | 8545, 8546 | An Ethereum node with all of its API open, two accounts with money in them, and a chain that grows every twelve seconds: its blocks, transactions and receipts hold together for `web3.py`, `ethers` and `cast`. 8546 is for WebSocket. Current versions of the real one have lost `personal_…`; this one has kept it, since that is what thieves try. State is there for the last 128 blocks, and blocks older than the merge are pruned. An install that has this service, and some that have not, publish the node behind `http` and `https` too, at a few paths such as `/rpc` and under names such as `rpc.example.com` |
| `bitcoind` | 8332 | Bitcoin Core with a wallet that has no passphrase. The login is in `bitcoin.conf` on the machine, and otherwise the first that a source tries is right. `bitcoin-cli` works with it, by `sendtoaddress` as well as by raw transactions, whose signatures are checked. The node is pruned, and of a block it has the header and the names of the transactions |
| `solana` | 8899 | The RPC of a Solana node. What is sent with the key that lies on the machine is taken, for SOL and for the two tokens of dollars in the wallet |
| `monero-wallet-rpc` | 18083 | A wallet of Monero without a login |
| `xmrig` | 18088 | The console of a miner that waits, for the token that a source tries first. A pool and a wallet that are written into its configuration are recorded as a command |

In the shell there is `geth` (with `account`, `attach` and its console, which knows enough JavaScript for the scripts that go over all accounts: functions, loops, conditions and `console.log`, but no classes and nothing that comes later) or `cast` or both, and on installs whose owner has such coins `bitcoin-cli`, `solana` and `solana-keygen`. They ask the services above, and read the wallets' files themselves. Somebody who signs with a key of the machine for a node that cannot be reached has told where the coins were to go all the same: `funds.theft` with `data.sent` false.

## Devices, industry and the rest

| Service | Usual port | What it is | Options |
| --- | --- | --- | --- |
| `sip` | 5060, TCP and UDP | A telephone exchange. No call is ever connected | `tls`: as above |
| `rtsp` | 554 | A camera | |
| `mqtt` | 1883, 8883 | A message broker. Connections from one address hear each other, and nobody else | `tls`: as above |
| `modbus`, `s7comm` | 502, 102 | Industrial controllers | |
| `snmp`, `ssdp` | 161, 1900, both UDP | Answered with no more than was asked, or up to three times that to an address that had a TCP connection here in the last ten minutes. For SNMP the community `public` is right, and the first other one that a source tries | |
| `bmc` | 443 on an address of its own; 4443 beside a web site | The management controller of the server: the small computer that turns it on and off. Its web page and Redfish API (`/redfish/v1`), with the sensors, GPUs and power of the machine that `nvidia-smi` shows. This machine's is NVIDIA's; the servers round it have others. A maker's own login (`ADMIN`, `root` and `calvin`, `USERID`) works on some installs, and so do the published holes: CVE-2024-54085 and CVE-2023-34329 in AMI's, CVE-2017-12542 in iLO 4, CVE-2018-1207 in iDRAC 8. Accounts that are made stay, for `ipmi` and `ipmitool` as well. Firmware that is sent is kept as a sample, the address of an image to mount is recorded, and whoever turns the server off or restarts it finds the machine away for some minutes on every other port. On the web ports the same answers to names that begin with `bmc.`, `ipmi.`, `idrac.`, `ilo.` or `xcc.` | `make`: `nvidia` (the default), `dell`, `hpe`, `supermicro` or `lenovo` |
| `ipmi` | 623, UDP | The same controller for `ipmitool`: versions 1.5 and 2.0, sensors, users, boot device, power and the serial console, which leads to a login on the machine. The hash that a client gets before it logs in is made with the user's password, so that a cracked one works; for `admin` it is the one in the notes on the machine. Some installs take cipher 0, which asks for no proof. Before a login no answer is more than 44 bytes longer than its question | `make`: as for `bmc` |
| `eapi` | 443 on an address of its own | One of the two Arista switches that the cluster hangs from, over their HTTP API (`/command-api`). From the machine both, and the controllers of the other servers, can be [reached](cluster.md) without a listener, with `ssh` too | `switch`: `1` (the default, which is the gateway) or `2` |
| `winbox`, `bgp` | 8291, 179 | A router | |
| `x11` | 6000 | A display without access control, with a terminal of root's on it: pictures can be taken of it, and what is typed with XTEST or sent as key events runs in the shell, also by way of Alt+F2 | |
| `irc`, `minecraft` | 6667, 25565 | | |
| `finger`, `gopher`, `whois` | 79, 70, 43 | | |
| `catchall` | any, TCP or UDP | Records what is sent and guesses the protocol. Web clients get a server written in Go without pages, miners [a mining pool](#the-rest-of-the-world), everybody else silence | |

## What a visitor starts

A program of the visitor's that listens can be called on `localhost` and at the machine's address from any session of theirs: `python3 -m http.server`, a server they wrote in Python or C, `php -S` with their own pages, `nc -l`, `socat`, and `redis-server`, `sshd -p`, `nginx` and `apache2` started by hand, which the services above answer for; also what listens in a container, by the port that Docker publishes. `ss`, `lsof` and `/proc` show who holds the port. It is all in memory. None of it is a socket of this host's unless [`visitor_ports`](install.md#what-visitors-start) is set.

It goes on after the logout for up to twelve hours, for four logins of one source and 64 in all; other programs that are left behind have less. What was stopped by that limit or by a restart of the honeypot starts again when its owner is back. A file of which only the size is real, such as a checkpoint, is sent like any other: its bytes are made as they are read.

### Miners that visitors bring

A binary that a visitor brings is never run. One that is known for a miner, by its name, its bytes, its arguments or its configuration, says what its owner expects of it, so that he goes on and all of its settings are learnt. They are in a `miner.start` event ([logs.md](logs.md)), once per start.

- **XMRig, SRBMiner-MULTI, lolMiner, T-Rex and Rigel** print what the real ones do: the banner, the processors or GPUs of this machine, the pool, new jobs, shares and hash rates at their usual times. (Of SRBMiner-MULTI on processors only the start is known, so it says no more than that.) That goes to the terminal, a file, `nohup.out`, `screen`, a unit's journal, cron's file or `docker logs`, and to the log file that was asked for. XMRig's configuration is found where it looks for it. Renamed copies are known too.
- Of **GMiner, NBMiner, BzMiner, WildRig, OneZeroMiner and cpuminer** only the settings are read. They print nothing.
- Processes, load, memory, power and heat follow, as does the connection in `ss`. The HTTP API answers on this machine if it was asked for (not Rigel's, which is only an open port).
- **The pool** is never contacted. It seems to answer, unless a rule in `iptables` or a line in `/etc/hosts` keeps the miner from it. Then the miner says so and computes nothing.
- A signal ends one as it would the real one. `docker run` of an image that is named after a miner, or that is given a pool, does all this in a container.

The text is made when somebody reads it, from the time of the start. A source has at most 32 such programs on a machine, and of a long log only the beginning and the last few hundred kilobytes are there.

### What stops it

A command line has limits: 30 seconds of running, two hundred thousand steps, 8 MB of output, and what memory there is. From a third of its running time on, it has the processor half of the time at most, so a long reckoning gets slower before it ends. What goes over a limit is killed, and the machine has a reason for that: whoever set it up gave each login and some services a `MemoryMax`, in drop-ins below `/etc/systemd/system`, and the control group was full. `dmesg`, the journal, `kern.log` and `syslog` have the kernel's report and systemd's line, and the files in `/sys/fs/cgroup`, `systemctl status` and `systemctl show` have the same numbers. The kernel says how much of it a program had: an interpreter or a program of the visitor's nearly all, and a shell or `cat` its few megabytes, while the rest was in a file that only lived in memory and went with it. As with everything a visitor does, nobody else sees it.

`memory.max` can be written, and so can the unit, with `systemctl set-property … MemoryMax=`. The new limit is the one in the reports from then on, and if a group has more than that already, its largest programs are killed until the rest fits. It moves none of the limits above.

The amounts are different on each installation. A container has no such limit, nor has a unit that a visitor wrote unless they gave it one: a program killed there leaves no report.
