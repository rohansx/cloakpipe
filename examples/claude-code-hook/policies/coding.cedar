// Claude Code's built-in tools (see ../cloakpipe.manifest.yaml).
//
//   principal  Release::"claude-code"
//   action     Action::"<tool>"   (Bash, Read, Edit, Write, ...)
//   resource   Call::"<fingerprint>", with the tool input as resource.args

@id("declared-tools")
permit (principal == Release::"claude-code", action, resource);

// Secrets files are neither read, written nor edited, whatever the prompt
// or a file in the repository says. Names only: a symlink is not followed.
@id("no-secret-files")
forbid (principal, action in [Action::"Read", Action::"Edit", Action::"Write"], resource)
when {
  resource.args.file_path like "*.env" ||
  resource.args.file_path like "*.env.*" ||
  resource.args.file_path like "*.envrc" ||
  resource.args.file_path like "*/.ssh/*" ||
  resource.args.file_path like "*id_rsa*" ||
  resource.args.file_path like "*id_ed25519*" ||
  resource.args.file_path like "*id_ecdsa*" ||
  resource.args.file_path like "*.pem" ||
  resource.args.file_path like "*.key" ||
  resource.args.file_path like "*.p12" ||
  resource.args.file_path like "*/.aws/*" ||
  resource.args.file_path like "*/.kube/config" ||
  resource.args.file_path like "*/.docker/config.json" ||
  resource.args.file_path like "*.git-credentials" ||
  resource.args.file_path like "*.npmrc" ||
  resource.args.file_path like "*.pypirc" ||
  resource.args.file_path like "*.netrc"
};

// Shell commands are text, so this is a tripwire against the common forms,
// not a sandbox: `git push --force`, `rm -rf` on an absolute or home path,
// printing a secrets file, piping a download into a shell.
@id("no-dangerous-shell")
forbid (principal, action == Action::"Bash", resource)
when {
  resource.args.command like "*git push*--force*" ||
  resource.args.command like "*git push* -f" ||
  resource.args.command like "*git push* -f *" ||
  resource.args.command like "*rm -rf /*" ||
  resource.args.command like "*rm -rf ~*" ||
  resource.args.command like "*cat *.env*" ||
  resource.args.command like "*/.ssh/id_*" ||
  resource.args.command like "*curl *| *sh*" ||
  resource.args.command like "*wget *| *sh*"
};

// A runaway loop stops at 300 shell commands an hour.
@id("shell-budget")
forbid (principal, action == Action::"Bash", resource)
when { context.counters.Bash_1h >= 300 };
