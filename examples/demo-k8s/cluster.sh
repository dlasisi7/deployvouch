#!/bin/sh
# ./cluster.sh up | reset | down. Uses its own kubeconfig, never your default one.
set -e
cd "$(dirname "$0")"
export KUBECONFIG="$PWD/kubeconfig"
case "$1" in
up)
  if kind get clusters | grep -qx dvdemo; then
    kind export kubeconfig --name dvdemo --kubeconfig "$KUBECONFIG"
  else
    kind create cluster --name dvdemo --kubeconfig "$KUBECONFIG" --wait 120s
  fi
  until kubectl get serviceaccount default >/dev/null 2>&1; do sleep 1; done
  kubectl apply -f shop.yaml
  kubectl delete pod prepull --ignore-not-found
  kubectl run prepull --image=nginx:1.28 --restart=Never
  kubectl wait --for=condition=Ready pod/prepull --timeout=180s
  kubectl delete pod prepull
  kubectl rollout status deployment/shop --timeout=180s
  cp ../../testdata/gcp-k8s-plan.json plan.json
  ;;
reset)
  kubectl apply -f shop.yaml
  kubectl rollout status deployment/shop --timeout=180s
  rm -rf .deployvouch
  ;;
down)
  kind delete cluster --name dvdemo
  rm -f kubeconfig plan.json .demo-key
  ;;
*)
  echo "usage: $0 up|reset|down" >&2
  exit 2
  ;;
esac
