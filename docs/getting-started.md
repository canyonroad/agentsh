# Getting started: config vs policies

This guide answers the most common setup questions: what goes in the config
file, what goes in a policy file, where policies live, and how to use your own
policy from a project directory.

## 1. Config file vs policy file

There are two different YAML files. The server needs both.

| | Config file (`config.yml` / `server-config.yaml`) | Policy file (e.g. `default.yaml`) |
|---|---|---|
| Answers | **How the server runs** | **What the agent may do** |
| Lives in | `configs/server-config.yaml` (sample), `AGENTSH_CONFIG`, or the default user/system config path | `policies.dir` (see below) |
| Contains | listen addresses, auth, approvals, enforcement backends (seccomp/Landlock/FUSE/eBPF/ptrace), proxies, DLP, `policies.dir`, `policies.default`, `policies.allowed` | `file_rules`, `network_rules`, `command_rules`, `unix_socket_rules`, `signal_rules`, `http_services`, `db_services`, `env_policy`, … |
| Chosen by | `--config` / `AGENTSH_CONFIG` | **name** (file name without `.yml`/`.yaml`) via `--policy` or `policies.default` |

- Start the server with a config: `agentsh server --config configs/server-config.yaml`
- Create a session with a policy name: `agentsh session create --workspace . --policy default`
- `policies.dir` in the config tells the server **where** policies live;
  `policies.default` and `policies.allowed` tell it **which** names may be used.

## 2. Where the built-in policies live

- **In the repository:** `configs/policies/*.yaml` (`default.yaml`,
  `dev-safe.yaml`, `agent-strict.yaml`, `system-readonly.yaml`, …).
- **Installed packages (deb/rpm/apk):** `/etc/agentsh/policies/`.
- **macOS app bundle:** `configs/policies/` inside the app's `Resources`,
  seeded on first run into `~/Library/Application Support/agentsh/policies/`.
- **User config dir (Linux):** `~/.config/agentsh/policies/`
  (`$XDG_CONFIG_HOME/agentsh/policies`).

Which directory the server actually uses depends on how it was started (config
source). Check what the server resolved and which policies it sees:

```bash
agentsh policy list --config configs/server-config.yaml
# -> {"dir": "configs/policies", "policies": ["default.yaml", ...]}
```

### Should I edit a built-in policy or copy it?

Copy it. Keep built-in files as a reference and add your own file so upgrades
do not overwrite your changes. You can put your file in the configured
`policies.dir` (for example `~/.config/agentsh/policies/my-project.yaml`) or
point `policies.dir` at your own directory (next section).

## 3. Using a policy stored in your project directory

Policies are selected **by name** from `policies.dir`, not by passing a file
path to `agentsh session create`. Three practical options:

**Option A — a dedicated policy directory for the server (simplest).**
Put your policy in the configured `policies.dir` and allow it:

```yaml
# config.yml (server config)
policies:
  dir: /home/me/.config/agentsh/policies
  default: my-project
  allowed: [my-project]      # empty list => only policies.default is allowed
```

```bash
cp my-project-policy.yaml /home/me/.config/agentsh/policies/my-project.yaml
agentsh policy validate my-project --config config.yml
agentsh session create --workspace . --policy my-project
```

**Option B — point `policies.dir` at your project's policy folder.**
If you keep policies inside the repo, point the server at that directory:

```yaml
policies:
  dir: /home/me/project/.agentsh/policies
  default: project
  allowed: [project]
```

Note: when the server runs with that config, `policies.dir` is that single
directory — it does not also search `/etc/agentsh/policies`. Copy in any
built-in policy you still want by name, or keep one directory with both.

**Option C — one policy for all your projects using variables.**
Policies support `${PROJECT_ROOT}`, `${GIT_ROOT}`, `${HOME}`, `${TMPDIR}`,
expanded at session creation, so a single policy in the shared policy dir can
follow whichever project you run in:

```yaml
file_rules:
  - name: allow-workspace
    paths: ["${PROJECT_ROOT}/**"]
    operations: ["*"]
    decision: allow
```

Also check `policies.allowed`: with an empty `allowed` list, only
`policies.default` can be used. A `--policy NAME` that is not in
`policies.allowed` is rejected with `policy "NAME" is not in policies.allowed`.

## 4. Minimal end-to-end example

```bash
# 1. Validate the policy (parses and compiles it)
agentsh policy validate /path/to/my-policy.yaml

# 2. Start the server with a config that points at the policy's directory
agentsh server --config configs/server-config.yaml &

# 3. Create a session with the policy name (file name without extension)
SID=$(agentsh session create --workspace . --policy my-policy --json | jq -r .id)

# 4. Run commands under it
agentsh exec "$SID" -- ls -la
```

Useful policy commands:

```bash
agentsh policy list                # names in the resolved policies directory
agentsh policy show my-policy      # print the parsed policy as JSON
agentsh policy validate my-policy  # parse + compile check (accepts a path too)
agentsh policy generate latest --output=ci-policy.yaml   # draft from session activity
```

## 5. Is there a YAML schema?

Yes, in two places:

- **Policy schema reference (authoritative field list):**
  [`skills/agentsh-policy-shared/schema-reference.md`](../skills/agentsh-policy-shared/schema-reference.md)
  — top-level fields, every rule type, valid operations, and decisions.
- **Config schema:** [`configs/server-config.yaml`](../configs/server-config.yaml)
  is the fully commented template; every field is defined with its YAML tag in
  `internal/config/config.go`.

More detail and examples:

- [`docs/operations/policies.md`](operations/policies.md) — variables, rule
  semantics, per-action behavior, env policy.
- [`configs/policies/default.yaml`](../configs/policies/default.yaml) — a
  complete built-in policy you can copy.
- [`docs/cookbook/command-policies.md`](cookbook/command-policies.md) — common
  command policy recipes.
- [`docs/spec.md` §9](spec.md#91-policy-model) — policy evaluation model
  (first matching rule wins).
