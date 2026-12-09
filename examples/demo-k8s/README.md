# One deploy, start to finish, on a real cluster

![A plan is denied, a Kubernetes deploy exits 0 without rolling out and is caught, the fix passes, and the signed receipts are checked](../../docs/demo.gif)

Gate a plan, watch a Kubernetes deploy exit 0 without rolling out, catch it, fix it, and check the signed receipts. Needs Docker, [kind](https://kind.sigs.k8s.io), `kubectl` and `deployvouch`. The cluster is a throwaway with its own kubeconfig, so your default context is never touched.

```sh
cd examples/demo-k8s
./cluster.sh up
. ./env.sh

deployvouch gate --plan plan.json                        # exit 2, the plan is denied
kubectl set image deployment/shop web=nginx:1.29.9      # exit 0, but that image doesn't exist
deployvouch verify --checks checks.yaml                  # exit 4, the old pods are still the ones running
deployvouch run --checks checks.yaml -- kubectl set image deployment/shop web=nginx:1.28    # exit 0
deployvouch receipt verify --public-key "$DEPLOYVOUCH_PUBLIC_KEY" .deployvouch/receipts/*.json

./cluster.sh down
```

`./cluster.sh reset` puts the shop back on its first image and clears the receipts. No cluster to hand? [examples/demo](../demo) shows the same catch with a shell script and nothing else.
