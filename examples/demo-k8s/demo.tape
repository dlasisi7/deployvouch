# Recreates docs/demo.gif. From the repo root, with deployvouch on PATH:
#   examples/demo-k8s/cluster.sh up && examples/demo-k8s/cluster.sh reset && vhs examples/demo-k8s/demo.tape
Output docs/demo.gif
Set Shell bash
Set FontSize 14
Set Width 1200
Set Height 560
Set Padding 20
Set TypingSpeed 28ms
Hide
Type "cd examples/demo-k8s && . ./env.sh && export PS1='$ ' && clear" Enter
Show
Type "# An AI agent wrote this Terraform plan. Gate it before anything is applied." Enter
Sleep 600ms
Type 'deployvouch gate --plan plan.json; echo "exit $?"' Enter
Sleep 8s
Type "clear" Enter
Type "# Now the deploy. The agent ships a new image and the pipeline goes green." Enter
Sleep 600ms
Type 'kubectl set image deployment/shop web=nginx:1.29.9; echo "exit $?"' Enter
Sleep 3s
Type "# Exit 0. Is it live? Ask the cluster." Enter
Sleep 600ms
Type 'deployvouch verify --checks checks.yaml; echo "exit $?"' Enter
Sleep 20s
Type "clear" Enter
Type "# Ship the fix with the check built in." Enter
Sleep 600ms
Type 'deployvouch run --checks checks.yaml -- kubectl set image deployment/shop web=nginx:1.28; echo "exit $?"' Enter
Sleep 9s
Type "# Every step left a signed receipt anyone can check." Enter
Sleep 600ms
Type 'deployvouch receipt verify --public-key "$DEPLOYVOUCH_PUBLIC_KEY" .deployvouch/receipts/*.json' Enter
Sleep 9s
