// Read-only project access (see ../cloakpipe.manifest.yaml). The manifest
// already refuses every tool it does not declare; this policy adds what a
// per-argument contract cannot say well.
//
//   principal  Release::"coding-agent-fs"
//   action     Action::"<tool>"
//   resource   Call::"<fingerprint>", with the call's arguments as resource.args
//   context    { task, counters: { <tool>_1h, <tool>_24h }, time: { unix, hour_utc, weekday } }

@id("read-only-tools")
permit (
  principal == Release::"coding-agent-fs",
  action in [
    Action::"list_allowed_directories",
    Action::"list_directory",
    Action::"directory_tree",
    Action::"search_files",
    Action::"get_file_info",
    Action::"read_text_file"
  ],
  resource
);

// Never hand secrets files to the model, whatever the prompt says. The
// manifest only admits canonical paths, so these text matches cannot be
// stepped around with `/./` or `..`. They match names, not targets: a
// symlink named notes.txt that points at .env is still read, so keep
// secrets out of the served directory or resolve links before serving it.
@id("no-secrets")
forbid (principal, action == Action::"read_text_file", resource)
when {
  resource.args.path like "*.env" ||
  resource.args.path like "*.env.*" ||
  resource.args.path like "*.envrc" ||
  resource.args.path like "*/.ssh/*" ||
  resource.args.path like "*id_rsa*" ||
  resource.args.path like "*id_ed25519*" ||
  resource.args.path like "*id_ecdsa*" ||
  resource.args.path like "*.pem" ||
  resource.args.path like "*.key" ||
  resource.args.path like "*.p12" ||
  resource.args.path like "*/.aws/*" ||
  resource.args.path like "*/.kube/config" ||
  resource.args.path like "*/.docker/config.json" ||
  resource.args.path like "*.git-credentials" ||
  resource.args.path like "*.npmrc" ||
  resource.args.path like "*.pypirc" ||
  resource.args.path like "*.netrc"
};

// A runaway loop reading the whole tree stops at 500 files an hour.
@id("read-budget")
forbid (principal, action == Action::"read_text_file", resource)
when { context.counters.read_text_file_1h >= 500 };
