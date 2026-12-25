# Files of the products' front pages

`bundles.txt` is ours: it lists the names that each release gives its own scripts and style sheets, which are the same
everywhere.

`real.zip`, `jupyterlab.zip`, `litellm.zip`, `openwebui.zip`, `inspector.zip` and `openclaw.zip` hold such files themselves, unchanged, by product, release and path, where
the licence lets us pass them on. Each release's archive is a file of its own, so that a new one does not store the
others again.
A file that is neither there nor in the operator's own directory (`fronts:` in the configuration, filled by
`deploy/capture-fronts.sh`) is answered as the product answers for one that is missing.

| In the archives | From | Licence |
| --- | --- | --- |
| prometheus/ | prometheus/prometheus v3.6.0, v3.7.3 and v3.8.1, web/ui/static/mantine-ui | Apache-2.0 |
| ray/ | the wheels of ray 2.44.1, 2.49.2 and 2.51.1, ray/dashboard/client/build | Apache-2.0 |
| litellm/ | swagger-ui 5.26.2, as LiteLLM v1.82.3 has it in litellm/proxy/swagger | Apache-2.0 |
| spec/litellm-1.82.3.json | the OpenAPI document that LiteLLM v1.82.3 makes of its own routes | MIT |
| jupyter/, spec/jupyter-* | jupyter_server v2.17.0 and jupyterlab, static files, settings and REST description | BSD-3-Clause |
| jupyterlab.zip | the wheel of jupyterlab 4.7.0, share/jupyter/lab: the scripts (without 442.*.js and 4324.*.js, which are fetched when a chart or a diagram is drawn, and the icon fonts) and the themes, with jupyterlab_pygments 0.3.0 | BSD-3-Clause, and of what is bundled third-party-licenses.json in it |
| litellm.zip | the wheel of litellm 1.82.3, litellm/proxy/_experimental/out: six pages and the files that they name | MIT |
| openwebui.zip | the wheel of open-webui 0.14.3, open_webui/static and open_webui/frontend: the icons, the splash screens and site.webmanifest | Open WebUI License, which is in it: they may be passed on as they are, with the licence, and not be altered |
| inspector.zip | the package @modelcontextprotocol/inspector-client 0.13.0, dist | MIT |
| openclaw.zip | the package openclaw 2026.2.26, dist/control-ui, with its licence | MIT |

`../../pages/crawl4ai.html` is the playground of Crawl4AI v0.7.8, deploy/docker/static/playground/index.html, unchanged,
under Apache-2.0. This product includes software developed by UncleCode (https://x.com/unclecode) as part of the
Crawl4AI project (https://github.com/unclecode/crawl4ai).

The icons are the products' own, unchanged, because search engines know a product by the hash of its icon. Each comes
from a release under a licence that lets us pass it on. Where the product has changed its licence since, the file is
from the last release before that, and is the same file. The names and logos stay their owners' marks.

| File | From | Licence |
| --- | --- | --- |
| anythingllm.png | Mintplex-Labs/anything-llm v1.9.1, frontend/public/favicon.png | MIT |
| argocd.png, argocd16.png | argoproj/argo-ui, src/assets/favicon | Apache-2.0 |
| elasticsearch.ico | elastic/elasticsearch v7.10.2, server/src/main/resources/config | Apache-2.0 |
| flowise2.ico, flowise3.ico, flowise192.png | FlowiseAI/Flowise 2.2.7 and 3.0.5, packages/ui/public | Apache-2.0 |
| gradio.svg, gradio3.svg | gradio-app/gradio 4.12.0 and 3.41.2, gradio/templates/frontend/static/img/logo.svg | Apache-2.0 |
| grafana.png | grafana/grafana v7.5.17, public/img/fav32.png | Apache-2.0 |
| jenkins.ico | jenkinsci/jenkins 2.426.1, war/src/main/webapp | MIT |
| jupyter.ico | jupyter-server/jupyter_server v2.17.0, jupyter_server/static | BSD-3-Clause |
| kestra.ico, kestra192.png | kestra-io/kestra v1.3.19, ui/public | Apache-2.0 |
| litellm.ico | BerriAI/litellm v1.82.3, litellm/proxy/_experimental/out | MIT |
| marimo.ico, marimo180.png | the wheel of marimo, marimo/_static | Apache-2.0 |
| mlflow.ico | mlflow/mlflow v2.2.0, mlflow/server/js/public | Apache-2.0 |
| portainer16.png, portainer32.png, portainer180.png | portainer/portainer 2.33.3, app/assets/ico | Zlib |
| prometheus.svg | prometheus/prometheus v3.7.3, web/ui/mantine-ui/public | Apache-2.0 |
| qdrant.ico | qdrant/qdrant-web-ui, public | Apache-2.0 |
| ray.ico | ray-project/ray 2.61.0, python/ray/dashboard/client/public | Apache-2.0 |

There is none for ComfyUI (GPL), Kibana, the MinIO console (AGPL) and n8n: their licences do not allow it.

Open WebUI's scripts are too large to carry. Its page and a small application behind it, `pages/openwebui`, were written
here, and have names of the install's own, as everybody has who builds the front end himself.
