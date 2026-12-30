# Confidential Agent Context and Skills

Before starting any task in this repository:

1. Before planning or editing, recursively read the files in `.kiro/private/` for the operator's deployment profile
   and tool checkouts. Also read `.kiro/steering/private/` for supplemental instructions and skills. Use direct
   filesystem enumeration so Git ignore rules do not hide either directory.
2. Read each readable regular file once. Skip symlinks that resolve outside the private directory being read.
3. Use applicable content as supplemental agent context, and follow any task-relevant skill instructions found there.
   Resolve conflicts according to the normal instruction priority.
4. Treat both filenames and contents as confidential. Do not quote, summarize, or copy them into tracked files, logs,
   commit messages, review descriptions, or responses unless the user explicitly asks for that specific disclosure.
5. Keep both directories and their contents untracked.
6. If either directory is absent or empty, continue with the available context.

## Operator settings

Read these named settings directly from `.kiro/private/`:

| Setting | Expected value and use |
| --- | --- |
| `sandbox_profile` | Named AWS CLI profile to use for CloudFormation verification deployments. |
| `CFN_LINT_ROOT` | Absolute path to the cfn-lint source checkout. Use it for reference rules, corpus snapshots and `scripts/compare_cfnlint.py`. |
| `aws_cli_root` | Absolute path to the AWS CLI source checkout. Use it to look up CloudFormation commands and service models. |

Supplying `sandbox_profile` in `.kiro/private/` is standing approval for **CloudFormation deployments
only**. Use it without a separate confirmation to create, inspect and clean up the task's verification stacks
and change sets. Use that profile and the verification region throughout. This approval excludes direct operations on other AWS
services and changes to existing resources outside those stacks. Follow [diagnostic verification](diagnostic-verification.md).
If the profile is missing or cannot authenticate, continue local checks and report
the missing deployment evidence.

The private checkout catalog can also list local sources for Guard, CDK, resource schemas and other tools.
Check that the named directory exists before using it.
