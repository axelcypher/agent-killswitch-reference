## Policy agent-switch: AppRole agent-switch (compose service agent-switch), killswitch.
## Root certificates for ssh-mcp (principals root@<device>, 15-minute slices) while the admin has switched a
## device to root, and short-lived tokens of the ServiceAccount kube-system/mcp-editor (ClusterRole edit)
## while k3s is switched to write. A token can not be revoked early (TokenRequest); the gateway
## blocks the k3s write tools at once and agent-switch empties the kubeconfig.
path "ssh-agents/sign/agent-root" {
  capabilities = ["update"]
}
path "k8s-agents/creds/mcp-edit" {
  capabilities = ["update"]
}
