# Run the published MCP server over stdio for JSON-RPC clients.
# The repository-wide Apache-2.0 declaration in REUSE.toml covers this file.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f

# Match the release tag to the workspace version. Keep the temporary manifest
# outside npm's project lookup and verify the installed package before shipping.
COPY packages/mcp/package.json /tmp/mcp-release.json
RUN set -eu; \
    version="$(node -p "require('/tmp/mcp-release.json').version")"; \
    npm install -g --ignore-scripts --no-audit --no-fund "@quantakrypto/mcp@$version"; \
    test "$(node -p "require('$(npm root -g)/@quantakrypto/mcp/package.json').version")" = "$version"; \
    rm /tmp/mcp-release.json

USER node
ENTRYPOINT ["quantakrypto-mcp"]
