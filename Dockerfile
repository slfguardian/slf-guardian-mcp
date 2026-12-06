# Stdio bridge for the hosted SLF Guardian MCP endpoint.
# Runs the published npm package so the image always matches the release.
FROM node:22-alpine

LABEL org.opencontainers.image.title="SLF Guardian MCP" \
      org.opencontainers.image.description="Pre-action security checks for AI agents: code, packages, prompts, commands, domains, sites." \
      org.opencontainers.image.url="https://mcp.slfguardian.com" \
      org.opencontainers.image.source="https://github.com/slfguardian/slf-guardian-mcp" \
      org.opencontainers.image.licenses="MIT"

RUN npm install -g @slfguardian/slf-guardian-mcp@2.1.0 && npm cache clean --force

ENV SLF_ENDPOINT=https://mcp.slfguardian.com/mcp

ENTRYPOINT ["slf-guardian-mcp"]
