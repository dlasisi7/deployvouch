# A deploy that exits 0 and publishes nothing

![The deploy script exits 0 with nothing published, DeployVouch exits 4, and after the build is fixed it exits 0](demo.gif)

To run it yourself:

No cloud account needed.

```sh
cd examples/demo
./deploy.sh; echo "exit $?"                                             # exit 0, nothing published
deployvouch run --checks checks.yaml -- ./deploy.sh; echo "exit $?"     # exit 4
./build.sh
deployvouch run --checks checks.yaml -- ./deploy.sh; echo "exit $?"     # exit 0
```

`deploy.sh` copies a build that was never made. The copy fails, nothing stops the script, and it prints "published". `checks.yaml` says what a real publish leaves behind.
