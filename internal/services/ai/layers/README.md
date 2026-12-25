The small layers of models in Ollama's library, byte for byte as registry.ollama.ai serves them: templates, parameters,
system prompts and licences. Each file has the name of the first 12 digits of its SHA-256 sum, which the manifests in
`internal/world/ollama` list in full.

Only licences that let anybody copy them (Apache 2.0 and MIT) are here. What `/api/show` says of the other models has
no licence in it.
