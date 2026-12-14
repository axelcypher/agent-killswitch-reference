## Policy ssh-mcp: AppRole ssh-mcp (compose service ssh-mcp), killswitch.
## Signs the read certificate (principal agent-ro, 1 h) for the key ssh-mcp generates at every start.
## Root certificates are signed by agent-switch only (policy agent-switch).
path "ssh-agents/sign/agent-ro" {
  capabilities = ["update"]
}
