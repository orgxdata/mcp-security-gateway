# Contributing to MCP Security Gateway

You can start with a question, a correction, or an experiment. If you’re building something for your own use, feel free to keep developing it in your fork.

## Where to start

Follow the [read-only demo](README.md#read-only-demo) with your preferred client. Share the smallest working setup and the expected response. New synthetic fixtures, clearer validation messages, and accessibility improvements to the examples are welcome too.

For small fixes, feel free to send a pull request directly. For a larger change, [open an issue](https://github.com/orgxdata/mcp-security-gateway/issues) if you’d like feedback before you invest time in it.

## Send a change

1. [Fork the repository](https://github.com/orgxdata/mcp-security-gateway/fork) and create a branch for your change.
2. Keep the change focused. If it changes behavior, add a small example or test that shows what should happen.
3. Check the result locally. For documentation edits, preview the Markdown and check the links or commands you changed.
4. [Open a pull request](https://github.com/orgxdata/mcp-security-gateway/compare) from your branch to `orgxdata/mcp-security-gateway` on `main`. Describe what changed, why it helps, and what you checked. Mention anything you couldn’t run.

## Local checks

Start at the repository root in Bash. Use the Python version listed in the [README](README.md).

```bash
python mcp_server/ois_mcp_sdk_wrapper.py --check-only
PYTHONUTF8=1 PYTHONPATH="$PWD/src" python -m unittest discover -s tests -v
```

See [testing](README.md#testing) for dependencies and Windows instructions. Include your OS, Python version, SDK version, transport, and any skipped tests. Distinguish a successful installation check from a working client session.

## Report a problem

For ordinary bugs, include the smallest example that reproduces the problem, what you expected, and what happened. Include the operating system and Python version when relevant.

Use synthetic inputs and local sessions. Remove access tokens, authorization headers, client secrets, and private paths from logs and screenshots. For a permission change, describe which operations should be available to which caller.

Keep sensitive security reports out of public issues and pull requests. Use GitHub’s private vulnerability reporting option if the repository has it enabled.

[Back to the README](README.md) · [MIT License](LICENSE)
