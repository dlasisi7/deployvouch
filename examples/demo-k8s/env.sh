# Source this: points kubectl at the demo cluster and loads a throwaway signing key.
export KUBECONFIG="$PWD/kubeconfig"
export DEPLOYVOUCH_ACTOR=agent:deploy-bot
[ -s .demo-key ] || deployvouch keygen | grep '^DEPLOYVOUCH_' > .demo-key
set -a; . ./.demo-key; set +a
[ -n "$DEPLOYVOUCH_PUBLIC_KEY" ] || echo "env.sh: no signing key, is deployvouch on your PATH?" >&2
