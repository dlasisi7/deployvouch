# Bundled kubectl

The image builds the [Kubernetes v1.37.4 entry point](https://github.com/kubernetes/kubernetes/blob/v1.37.4/cmd/kubectl/kubectl.go) from its original Apache-2.0 source with the matching client modules. The source file has SHA-256 `b9660b8cacc734cf667f56fd55ae622e8f829536ac18aadf5fb1db0f8eb7edd5`. The client reports `v1.37.4+deployvouch` to distinguish this build from the upstream binary.

This module isolates Kubernetes dependencies from the CLI. The lockfile includes the patched network and tracing libraries. The Docker build verifies the dependencies and includes the Kubernetes license in the image.

When updating the client, refresh the upstream entry point and hash, all three Kubernetes module versions, the Dockerfile and both workflow version checks together. Run `go mod tidy` and `go mod verify` in this directory. Test `kubectl version --client -o json` on both image architectures.
