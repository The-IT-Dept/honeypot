package world

// Node.js of Ubuntu is too old for most of what people run on it, who then take NodeSource's package. That brings npm.
var (
	ubuntuNode = Package{"nodejs", "18.19.1+dfsg-6ubuntu5", "amd64", "evented I/O for V8 javascript - runtime executable"}
	sourceNode = Package{"nodejs", "22.21.1-1nodesource1", "amd64", "Node.js event-based server-side javascript engine"}
)

// needsNode are the services whose program wants the newer one.
var needsNode = []string{"n8n", "flowise", "mcp-inspector", "mcp-inspector-ui", "openclaw", "anythingllm"}

// nodeJS is the package on this machine: there is only one.
func nodeJS() Package {
	for _, s := range needsNode {
		if serving(nil).has(s) {
			return sourceNode
		}
	}
	return ubuntuNode
}

// NodeVersion is what node says of itself here, and npm.
func NodeVersion() (node, npm string) {
	if nodeJS() == sourceNode {
		return "v22.21.1", "10.9.4"
	}
	return "v18.19.1", "9.2.0"
}
