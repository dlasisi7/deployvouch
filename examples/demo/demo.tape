# Recreates examples/demo/demo.gif: vhs examples/demo/demo.tape (from the repo root, deployvouch on PATH)
Output examples/demo/demo.gif
Set Shell bash
Set FontSize 15
Set Width 880
Set Height 440
Set Padding 18
Set TypingSpeed 35ms
Hide
Type "cd examples/demo && rm -rf build live .deployvouch && export PS1='$ ' && clear" Enter
Show
Type "./deploy.sh; echo exit $?" Enter
Sleep 2.5s
Type "deployvouch run --checks checks.yaml -- ./deploy.sh; echo exit $?" Enter
Sleep 6s
Type "clear && ./build.sh" Enter
Sleep 1.5s
Type "deployvouch run --checks checks.yaml -- ./deploy.sh; echo exit $?" Enter
Sleep 6s
Hide
Type "rm -rf build live .deployvouch" Enter
Sleep 500ms
