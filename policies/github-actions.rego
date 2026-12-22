package main

import rego.v1

# Deny actions not pinned to a 40-character commit SHA
deny contains msg if {
	some step in input.jobs[_].steps
	uses := step.uses
	not is_sha_pinned(uses)
	msg := sprintf("Action '%s' is not pinned to a 40-character commit SHA", [uses])
}

is_sha_pinned(uses) if {
	parts := split(uses, "@")
	count(parts) == 2
	ref := parts[1]
	regex.match("^[0-9a-fA-F]{40}$", ref)
}

# Deny pull_request_target trigger to prevent untrusted PR code/token exposure
deny contains msg if {
	some trigger in input.on
	trigger == "pull_request_target"
	msg := "Workflow trigger 'pull_request_target' is forbidden in Fortress CI"
}

# Deny workflows that omit top-level permissions
deny contains msg if {
	not input.permissions
	msg := "Workflow must declare top-level 'permissions' for least privilege"
}

# Deny write-all or read-all permissions at workflow or job scope
deny contains msg if {
	input.permissions in {"write-all", "read-all"}
	msg := sprintf("Workflow must not use blanket '%s' permissions", [input.permissions])
}

deny contains msg if {
	some job in input.jobs
	job.permissions in {"write-all", "read-all"}
	msg := sprintf("Jobs must not use blanket '%s' permissions", [job.permissions])
}

# Deny contents: write at workflow or job scope
deny contains msg if {
	input.permissions.contents == "write"
	msg := "Workflow must not grant 'contents: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.contents == "write"
	msg := sprintf("Job '%s' must not grant 'contents: write' permission", [job_name])
}

# Deny id-token: write at workflow or job scope
deny contains msg if {
	input.permissions["id-token"] == "write"
	msg := "Workflow must not grant 'id-token: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["id-token"] == "write"
	msg := sprintf("Job '%s' must not grant 'id-token: write' permission", [job_name])
}

# Deny packages: write at workflow or job scope
deny contains msg if {
	input.permissions.packages == "write"
	msg := "Workflow must not grant 'packages: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.packages == "write"
	msg := sprintf("Job '%s' must not grant 'packages: write' permission", [job_name])
}

# Deny actions: write at workflow or job scope
deny contains msg if {
	input.permissions.actions == "write"
	msg := "Workflow must not grant 'actions: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.actions == "write"
	msg := sprintf("Job '%s' must not grant 'actions: write' permission", [job_name])
}

# Deny deployments: write at workflow or job scope
deny contains msg if {
	input.permissions.deployments == "write"
	msg := "Workflow must not grant 'deployments: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.deployments == "write"
	msg := sprintf("Job '%s' must not grant 'deployments: write' permission", [job_name])
}

# Deny checks: write at workflow or job scope
deny contains msg if {
	input.permissions.checks == "write"
	msg := "Workflow must not grant 'checks: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.checks == "write"
	msg := sprintf("Job '%s' must not grant 'checks: write' permission", [job_name])
}

# Deny security-events: write at workflow or job scope
deny contains msg if {
	input.permissions["security-events"] == "write"
	msg := "Workflow must not grant 'security-events: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["security-events"] == "write"
	msg := sprintf("Job '%s' must not grant 'security-events: write' permission", [job_name])
}

# Deny statuses: write at workflow or job scope
deny contains msg if {
	input.permissions.statuses == "write"
	msg := "Workflow must not grant 'statuses: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.statuses == "write"
	msg := sprintf("Job '%s' must not grant 'statuses: write' permission", [job_name])
}

# Deny issues: write at workflow or job scope
deny contains msg if {
	input.permissions.issues == "write"
	msg := "Workflow must not grant 'issues: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.issues == "write"
	msg := sprintf("Job '%s' must not grant 'issues: write' permission", [job_name])
}

# Deny pull-requests: write at workflow or job scope
deny contains msg if {
	input.permissions["pull-requests"] == "write"
	msg := "Workflow must not grant 'pull-requests: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["pull-requests"] == "write"
	msg := sprintf("Job '%s' must not grant 'pull-requests: write' permission", [job_name])
}

# Deny discussions: write at workflow or job scope
deny contains msg if {
	input.permissions.discussions == "write"
	msg := "Workflow must not grant 'discussions: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.discussions == "write"
	msg := sprintf("Job '%s' must not grant 'discussions: write' permission", [job_name])
}

# Deny pages: write at workflow or job scope
deny contains msg if {
	input.permissions.pages == "write"
	msg := "Workflow must not grant 'pages: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.pages == "write"
	msg := sprintf("Job '%s' must not grant 'pages: write' permission", [job_name])
}

# Deny models: write at workflow or job scope
deny contains msg if {
	input.permissions.models == "write"
	msg := "Workflow must not grant 'models: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.models == "write"
	msg := sprintf("Job '%s' must not grant 'models: write' permission", [job_name])
}

# Deny attestations: write at workflow or job scope
deny contains msg if {
	input.permissions.attestations == "write"
	msg := "Workflow must not grant 'attestations: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.attestations == "write"
	msg := sprintf("Job '%s' must not grant 'attestations: write' permission", [job_name])
}

# Deny organization-administration: write at workflow or job scope
deny contains msg if {
	input.permissions["organization-administration"] == "write"
	msg := "Workflow must not grant 'organization-administration: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["organization-administration"] == "write"
	msg := sprintf("Job '%s' must not grant 'organization-administration: write' permission", [job_name])
}

# Deny repository-projects: write at workflow or job scope
deny contains msg if {
	input.permissions["repository-projects"] == "write"
	msg := "Workflow must not grant 'repository-projects: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["repository-projects"] == "write"
	msg := sprintf("Job '%s' must not grant 'repository-projects: write' permission", [job_name])
}

# Deny environments: write at workflow or job scope
deny contains msg if {
	input.permissions.environments == "write"
	msg := "Workflow must not grant 'environments: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.environments == "write"
	msg := sprintf("Job '%s' must not grant 'environments: write' permission", [job_name])
}

# Deny oidc-token: write at workflow or job scope
deny contains msg if {
	input.permissions["oidc-token"] == "write"
	msg := "Workflow must not grant 'oidc-token: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["oidc-token"] == "write"
	msg := sprintf("Job '%s' must not grant 'oidc-token: write' permission", [job_name])
}

# Deny environments: write at workflow or job scope
deny contains msg if {
	input.permissions.environments == "write"
	msg := "Workflow must not grant 'environments: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.environments == "write"
	msg := sprintf("Job '%s' must not grant 'environments: write' permission", [job_name])
}

# Deny oidc-token: write at workflow or job scope
deny contains msg if {
	input.permissions["oidc-token"] == "write"
	msg := "Workflow must not grant 'oidc-token: write' permission"
}

deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["oidc-token"] == "write"
	msg := sprintf("Job '%s' must not grant 'oidc-token: write' permission", [job_name])
}

# Deny workflow_run trigger to avoid cross-workflow privilege escalation
deny contains msg if {
	some trigger in input.on
	trigger == "workflow_run"
	msg := "Workflow trigger 'workflow_run' is forbidden in Fortress CI"
}

# Deny repository_dispatch trigger unless event types are explicitly restricted
deny contains msg if {
	input.on["repository_dispatch"]
	not input.on["repository_dispatch"].types
	msg := "Workflow trigger 'repository_dispatch' must specify explicit event types"
}

# Deny production environment jobs with timeout-minutes greater than 30
deny contains msg if {
	some job_name, job in input.jobs
	env_name := object.get(job, "environment", "")
	is_string(env_name)
	lower(env_name) in {"production", "prod"}
	timeout := object.get(job, "timeout-minutes", 0)
	is_number(timeout)
	timeout > 30
	msg := sprintf("Job '%s' targeting production environment must set timeout-minutes to 30 or less", [job_name])
}

# Deny actions/checkout steps that do not explicitly disable credential persistence
deny contains msg if {
	some step in input.jobs[_].steps
	startswith(step.uses, "actions/checkout@")
	with_cfg := object.get(step, "with", {})
	object.get(with_cfg, "persist-credentials", true) != false
	msg := "actions/checkout must set with.persist-credentials to false"
}

# Deny actions/checkout steps that do not explicitly set submodules to false
deny contains msg if {
	some step in input.jobs[_].steps
	startswith(step.uses, "actions/checkout@")
	with_cfg := object.get(step, "with", {})
	object.get(with_cfg, "submodules", true) != false
	msg := "actions/checkout must set with.submodules to false"
}

# Deny docker:// step references that are not pinned by sha256 digest
deny contains msg if {
	some step in input.jobs[_].steps
	uses := step.uses
	startswith(uses, "docker://")
	not contains(uses, "@sha256:")
	msg := sprintf("Docker step '%s' must be pinned by @sha256: digest", [uses])
}

# Deny jobs that omit timeout-minutes or set a non-positive value
deny contains msg if {
	some job_name, job in input.jobs
	timeout := object.get(job, "timeout-minutes", 0)
	not is_number(timeout)
	msg := sprintf("Job '%s' must set a numeric timeout-minutes", [job_name])
}

deny contains msg if {
	some job_name, job in input.jobs
	timeout := object.get(job, "timeout-minutes", 0)
	is_number(timeout)
	timeout <= 0
	msg := sprintf("Job '%s' must set timeout-minutes greater than 0", [job_name])
}

# Deny workflows missing top-level concurrency with cancel-in-progress enabled
deny contains msg if {
	not input.concurrency
	msg := "Workflow must declare top-level 'concurrency' to prevent overlapping runs"
}

deny contains msg if {
	input.concurrency
	object.get(input.concurrency, "cancel-in-progress", false) != true
	msg := "Workflow concurrency must set cancel-in-progress to true"
}

# Deny self-hosted runners on any job
deny contains msg if {
	some job_name, job in input.jobs
	runner := job["runs-on"]
	is_string(runner)
	runner == "self-hosted"
	msg := sprintf("Job '%s' must not use a self-hosted runner", [job_name])
}

deny contains msg if {
	some job_name, job in input.jobs
	some label in job["runs-on"]
	label == "self-hosted"
	msg := sprintf("Job '%s' must not use a self-hosted runner", [job_name])
}

# Deny continue-on-error: true on workflow steps or jobs
deny contains msg if {
	some step in input.jobs[_].steps
	step["continue-on-error"] == true
	msg := "Steps must not set continue-on-error to true"
}

deny contains msg if {
	some job_name, job in input.jobs
	job["continue-on-error"] == true
	msg := sprintf("Job '%s' must not set continue-on-error to true", [job_name])
}

# Deny secrets.* references inside env blocks on jobs or steps
deny contains msg if {
	some job_name, job in input.jobs
	some env_key, env_val in object.get(job, "env", {})
	is_string(env_val)
	contains(env_val, "secrets.")
	not grafana_cloud_env_allowed(job_name, env_key)
	msg := sprintf("Job '%s' env '%s' must not reference secrets directly", [job_name, env_key])
}

deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	some env_key, env_val in object.get(step, "env", {})
	is_string(env_val)
	contains(env_val, "secrets.")
	msg := sprintf("Job '%s' step env '%s' must not reference secrets directly", [job_name, env_key])
}

# Deny object-form job environment missing explicit name
deny contains msg if {
	some job_name, job in input.jobs
	env_cfg := object.get(job, "environment", null)
	is_object(env_cfg)
	not env_cfg.name
	msg := sprintf("Job '%s' environment object must specify 'name'", [job_name])
}

# Deny sh shell steps missing set -eu
deny contains msg if {
	some step in input.jobs[_].steps
	step.shell == "sh"
	cmd := step.run
	is_string(cmd)
	not contains(cmd, "set -eu")
	msg := "POSIX sh steps must include 'set -eu'"
}

# Deny piping remote downloads directly to sh or bash
deny contains msg if {
	some step in input.jobs[_].steps
	cmd := step.run
	is_string(cmd)
	regex.match(`(curl|wget)\b[^\n]*\|\s*(sh|bash)\b`, cmd)
	msg := "Piping downloaded content directly to sh or bash is forbidden"
}

# Deny sudo usage inside run steps
deny contains msg if {
	some step in input.jobs[_].steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bsudo\b`, cmd)
	msg := "Using 'sudo' inside workflow shell steps is forbidden"
}

# Deny job-level id-token: write escalation
deny contains msg if {
	some job_name, job in input.jobs
	job.permissions["id-token"] == "write"
	msg := sprintf("Job '%s' must not escalate to 'id-token: write'", [job_name])
}

# Deny job-level contents: write escalation
deny contains msg if {
	some job_name, job in input.jobs
	job.permissions.contents == "write"
	msg := sprintf("Job '%s' must not escalate to 'contents: write'", [job_name])
}

# Deny secrets.* references inside workflow-level env block
deny contains msg if {
	some env_key, env_val in object.get(input, "env", {})
	is_string(env_val)
	contains(env_val, "secrets.")
	msg := sprintf("Workflow env '%s' must not reference secrets directly", [env_key])
}

# Deny floating ubuntu-latest runner label in favor of versioned runner images
deny contains msg if {
	some job_name, job in input.jobs
	runner := job["runs-on"]
	is_string(runner)
	runner == "ubuntu-latest"
	msg := sprintf("Job '%s' must not use floating 'ubuntu-latest' runner", [job_name])
}

# Deny working-directory values containing parent path traversal
deny contains msg if {
	some step in input.jobs[_].steps
	workdir := object.get(step, "working-directory", "")
	is_string(workdir)
	contains(workdir, "..")
	msg := sprintf("Step working-directory '%s' must not traverse parent directories", [workdir])
}

# Deny full-history git checkout via fetch-depth: 0
deny contains msg if {
	some step in input.jobs[_].steps
	startswith(step.uses, "actions/checkout@")
	with_cfg := object.get(step, "with", {})
	object.get(with_cfg, "fetch-depth", 1) == 0
	msg := "actions/checkout must not set with.fetch-depth to 0"
}

# Deny staging environment jobs with timeout-minutes greater than 20
deny contains msg if {
	some job_name, job in input.jobs
	env_name := object.get(job, "environment", "")
	is_string(env_name)
	lower(env_name) in {"staging", "stage"}
	timeout := object.get(job, "timeout-minutes", 0)
	is_number(timeout)
	timeout > 20
	msg := sprintf("Job '%s' targeting staging environment must set timeout-minutes to 20 or less", [job_name])
}

# Deny world-writable chmod 777 commands in run steps
deny contains msg if {
	some step in input.jobs[_].steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bchmod\b[^\n]*\b777\b`, cmd)
	msg := "Using 'chmod 777' inside workflow shell steps is forbidden"
}

# Deny secrets.* references inside job-level env block
deny contains msg if {
	some job_name, job in input.jobs
	some env_key, env_val in object.get(job, "env", {})
	is_string(env_val)
	contains(env_val, "secrets.")
	not grafana_cloud_env_allowed(job_name, env_key)
	msg := sprintf("Job '%s' env '%s' must not reference secrets directly", [job_name, env_key])
}

# Deny self-hosted or ubuntu-latest inside array-form runs-on
deny contains msg if {
	some job_name, job in input.jobs
	runners := job["runs-on"]
	is_array(runners)
	some r in runners
	r in {"self-hosted", "ubuntu-latest"}
	msg := sprintf("Job '%s' runs-on array must not include forbidden label '%s'", [job_name, r])
}

# Deny broad destructive rm -rf commands in run steps
deny contains msg if {
	some step in input.jobs[_].steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\brm\b[^\n]*-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/|~|\*)(\s|$|;)`, cmd)
	msg := "Destructive 'rm -rf' on root, home, or wildcard paths is forbidden"
}

# Deny secrets.* references inside step-level env block
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	some env_key, env_val in object.get(step, "env", {})
	is_string(env_val)
	contains(env_val, "secrets.")
	msg := sprintf("Job '%s' step env '%s' must not reference secrets directly", [job_name, env_key])
}

# Deny continue-on-error: true on workflow steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	object.get(step, "continue-on-error", false) == true
	msg := sprintf("Job '%s' step must not set continue-on-error to true", [job_name])
}

# Deny third-party uses steps not pinned to a 40-character SHA
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	ref := object.get(step, "uses", "")
	is_string(ref)
	contains(ref, "@")
	not startswith(ref, "./")
	not startswith(ref, "docker://")
	parts := split(ref, "@")
	sha := parts[count(parts) - 1]
	not regex.match(`^[0-9a-fA-F]{40}$`, sha)
	msg := sprintf("Job '%s' action '%s' must be pinned to a 40-character commit SHA", [job_name, ref])
}

# Deny jobs missing timeout-minutes or exceeding 60 minutes
deny contains msg if {
	some job_name, job in input.jobs
	timeout := object.get(job, "timeout-minutes", null)
	timeout == null
	msg := sprintf("Job '%s' must specify 'timeout-minutes'", [job_name])
}

deny contains msg if {
	some job_name, job in input.jobs
	timeout := object.get(job, "timeout-minutes", 0)
	is_number(timeout)
	timeout > 60
	msg := sprintf("Job '%s' timeout-minutes must not exceed 60", [job_name])
}

# Deny docker:// action references missing a @sha256: digest
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	ref := object.get(step, "uses", "")
	is_string(ref)
	startswith(ref, "docker://")
	not contains(ref, "@sha256:")
	msg := sprintf("Job '%s' docker action '%s' must be pinned with @sha256:", [job_name, ref])
}

# Deny curl or wget invocations missing fail-fast flags
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(curl|wget)\b`, cmd)
	not regex.match(`\b(curl|wget)\b[^\n]*(-[a-zA-Z]*f[a-zA-Z]*|--fail)\b`, cmd)
	msg := sprintf("Job '%s' curl/wget command must fail fast on HTTP errors", [job_name])
}

# Deny workflow concurrency blocks missing cancel-in-progress: true
deny contains msg if {
	conc := object.get(input, "concurrency", null)
	is_object(conc)
	object.get(conc, "cancel-in-progress", false) != true
	msg := "Workflow concurrency block must set 'cancel-in-progress: true'"
}

# Deny upload-artifact retention-days exceeding 14 days
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	startswith(object.get(step, "uses", ""), "actions/upload-artifact@")
	retention := object.get(object.get(step, "with", {}), "retention-days", 0)
	is_number(retention)
	retention > 14
	msg := sprintf("Job '%s' upload-artifact retention-days must not exceed 14", [job_name])
}

# Deny eval usage inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\beval\b`, cmd)
	msg := sprintf("Job '%s' must not use 'eval' in shell steps", [job_name])
}

# Deny matrix strategy max-parallel exceeding 4
deny contains msg if {
	some job_name, job in input.jobs
	max_p := object.get(object.get(job, "strategy", {}), "max-parallel", 0)
	is_number(max_p)
	max_p > 4
	msg := sprintf("Job '%s' strategy max-parallel must not exceed 4", [job_name])
}

# Deny unencrypted git:// or http:// clone/remote URLs in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(git\s+(clone|fetch|remote)|curl|wget)\b[^\n]*\b(git|http)://`, cmd)
	msg := sprintf("Job '%s' must use encrypted https:// or ssh URLs instead of git:// or http://", [job_name])
}

# Deny printing or exposing secrets.* expressions in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "secrets.")
	msg := sprintf("Job '%s' must not reference secrets directly inside run steps", [job_name])
}

# Deny pull_request_target workflow trigger
deny contains msg if {
	on_cfg := object.get(input, "on", {})
	is_object(on_cfg)
	object.get(on_cfg, "pull_request_target", null) != null
	msg := "Workflow trigger 'pull_request_target' is forbidden"
}

# Deny actions/cache targeting temporary directories
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	startswith(object.get(step, "uses", ""), "actions/cache@")
	cache_path := object.get(object.get(step, "with", {}), "path", "")
	is_string(cache_path)
	regex.match(`(^|[/\s])/?(var/)?tmp(/|$)`, cache_path)
	msg := sprintf("Job '%s' actions/cache path '%s' must not target temp directories", [job_name, cache_path])
}

# Deny shell output redirection into /etc or /usr/local/bin
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`>\s*/(etc|usr/local/bin)/`, cmd)
	msg := sprintf("Job '%s' must not redirect output into /etc or /usr/local/bin", [job_name])
}

# Deny checkout targeting pull request head fork repositories
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	startswith(object.get(step, "uses", ""), "actions/checkout@")
	repo_arg := object.get(object.get(step, "with", {}), "repository", "")
	is_string(repo_arg)
	contains(repo_arg, "github.event.pull_request.head.repo")
	msg := sprintf("Job '%s' checkout must not target pull request head fork repository", [job_name])
}

# Deny unpinned latest labels on macos or windows runners
deny contains msg if {
	some job_name, job in input.jobs
	runner := job["runs-on"]
	is_string(runner)
	runner in {"macos-latest", "windows-latest"}
	msg := sprintf("Job '%s' must not use floating runner '%s'", [job_name, runner])
}

# Deny backgrounded shell commands ending with '&' in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`(?m)[^&]&\s*$`, cmd)
	msg := sprintf("Job '%s' must not background commands with '&' in run steps", [job_name])
}

# Deny actions/checkout with persist-credentials set to true
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	startswith(object.get(step, "uses", ""), "actions/checkout@")
	object.get(object.get(step, "with", {}), "persist-credentials", false) == true
	msg := sprintf("Job '%s' actions/checkout must not set persist-credentials to true", [job_name])
}

# Deny actions/checkout pulling git submodules
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	startswith(object.get(step, "uses", ""), "actions/checkout@")
	sub := object.get(object.get(step, "with", {}), "submodules", "")
	sub in {true, "true", "recursive"}
	msg := sprintf("Job '%s' actions/checkout must not enable submodules", [job_name])
}

# Deny unbounded 'while true' loops inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bwhile\s+true\b`, cmd)
	msg := sprintf("Job '%s' must not use unbounded 'while true' loops in run steps", [job_name])
}

# Deny piping remote downloads directly to shell interpreters
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(curl|wget)\b[^\n]*\|\s*(ba)?sh\b`, cmd)
	msg := sprintf("Job '%s' must not pipe remote downloads directly into sh or bash", [job_name])
}

# Deny writing credential/token variables into GITHUB_ENV
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`GITHUB_ENV`, cmd)
	regex.match(`(?i)(token|secret|password|passwd|private_key|api_key)`, cmd)
	msg := sprintf("Job '%s' must not write sensitive values into GITHUB_ENV", [job_name])
}

# Deny job service container images not pinned to a @sha256: digest
deny contains msg if {
	some job_name, job in input.jobs
	some svc_name, svc in object.get(job, "services", {})
	img := object.get(svc, "image", "")
	is_string(img)
	not contains(img, "@sha256:")
	msg := sprintf("Job '%s' service '%s' image '%s' must be pinned with @sha256:", [job_name, svc_name, img])
}

# Deny job-level container image not pinned with @sha256:
deny contains msg if {
	some job_name, job in input.jobs
	ctr := object.get(job, "container", null)
	is_object(ctr)
	img := object.get(ctr, "image", "")
	is_string(img)
	not contains(img, "@sha256:")
	msg := sprintf("Job '%s' container image '%s' must be pinned with @sha256:", [job_name, img])
}

# Deny parent traversal or unsafe path injection into GITHUB_PATH
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_PATH")
	contains(cmd, "..")
	msg := sprintf("Job '%s' must not write parent-traversing paths into GITHUB_PATH", [job_name])
}

# Deny enabling shell xtrace ('set -x') in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bset\b[^\n]*-[a-zA-Z]*x`, cmd)
	msg := sprintf("Job '%s' must not enable shell xtrace ('set -x') in run steps", [job_name])
}

# Deny overriding PATH inside GITHUB_ENV
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_ENV")
	regex.match(`\bPATH=`, cmd)
	msg := sprintf("Job '%s' must not overwrite PATH inside GITHUB_ENV", [job_name])
}

# Deny privileged container flags or dangerous capabilities in run steps or options
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker\s+run|podman\s+run)\b[^\n]*(--privileged|--cap-add[=\s]+(SYS_ADMIN|ALL))`, cmd)
	msg := sprintf("Job '%s' must not run privileged containers or broad capabilities", [job_name])
}

# Deny chroot or nsenter namespace escape commands in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(chroot|nsenter)\b`, cmd)
	msg := sprintf("Job '%s' must not use 'chroot' or 'nsenter' in run steps", [job_name])
}

# Deny writing sensitive values or secrets into GITHUB_OUTPUT
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_OUTPUT")
	regex.match(`(?i)(secrets\.|token|secret|password|passwd|private_key|api_key)`, cmd)
	msg := sprintf("Job '%s' must not write sensitive values into GITHUB_OUTPUT", [job_name])
}

# Deny mounting /var/run/docker.sock in run steps or container options
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "/var/run/docker.sock")
	msg := sprintf("Job '%s' must not reference /var/run/docker.sock in run steps", [job_name])
}

# Deny netcat/ncat shell execution flags (-e or -c) in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(nc|netcat|ncat)\b[^\n]*\s-[ec]\b`, cmd)
	msg := sprintf("Job '%s' must not use netcat/ncat with '-e' or '-c' flags", [job_name])
}

# Deny writing sensitive values or secrets into GITHUB_STATE
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_STATE")
	regex.match(`(?i)(secrets\.|token|secret|password|passwd|private_key|api_key)`, cmd)
	msg := sprintf("Job '%s' must not write sensitive values into GITHUB_STATE", [job_name])
}

# Deny host network namespace in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--(network|net)[=\s]+host\b`, cmd)
	msg := sprintf("Job '%s' must not use host networking in container run commands", [job_name])
}

# Deny sudo usage inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bsudo\b`, cmd)
	msg := sprintf("Job '%s' must not use 'sudo' inside run steps", [job_name])
}

# Deny writing sensitive values or secrets into GITHUB_PATH
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_PATH")
	regex.match(`(?i)(secrets\.|token|secret|password|passwd|private_key|api_key)`, cmd)
	msg := sprintf("Job '%s' must not write sensitive values into GITHUB_PATH", [job_name])
}

# Deny host PID namespace in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--pid[=\s]+host\b`, cmd)
	msg := sprintf("Job '%s' must not use host PID namespace in container run commands", [job_name])
}

# Deny 'su' user-switching escalation inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bsu\b(\s|$)`, cmd)
	msg := sprintf("Job '%s' must not use 'su' inside run steps", [job_name])
}

# Deny host IPC namespace in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--ipc[=\s]+host\b`, cmd)
	msg := sprintf("Job '%s' must not use host IPC namespace in container run commands", [job_name])
}

# Deny disabling seccomp or apparmor profiles in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--security-opt[=\s]+(seccomp|apparmor)[=:]+unconfined\b`, cmd)
	msg := sprintf("Job '%s' must not disable seccomp or apparmor in container run commands", [job_name])
}

# Deny passing host --device flags in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--device[=\s]+`, cmd)
	msg := sprintf("Job '%s' must not pass '--device' in container run commands", [job_name])
}

# Deny passing --env-file in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--env-file[=\s]+`, cmd)
	msg := sprintf("Job '%s' must not pass '--env-file' in container run commands", [job_name])
}

# Deny dd writing directly to /dev/ targets in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bdd\b[^\n]*\bof=/dev/`, cmd)
	msg := sprintf("Job '%s' must not use 'dd' with output targeting /dev/", [job_name])
}

# Deny sensitive host directory mounts in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*(--mount|-v)[=\s]+[^\n]*(/etc|/root|/boot|/proc)\b`, cmd)
	msg := sprintf("Job '%s' must not mount sensitive host directories in container run commands", [job_name])
}

# Deny host user namespace in container run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|podman)\s+run\b[^\n]*--userns[=\s]+host\b`, cmd)
	msg := sprintf("Job '%s' must not use host user namespace in container run commands", [job_name])
}

# Deny mkfs or wipefs commands inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(mkfs(\.[a-zA-Z0-9]+)?|wipefs)\b`, cmd)
	msg := sprintf("Job '%s' must not use 'mkfs' or 'wipefs' inside run steps", [job_name])
}

# Deny GITHUB_ENV heredoc injection carrying sensitive keys or PATH overrides
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_ENV")
	contains(cmd, "<<")
	regex.match(`(?i)(token|secret|password|passwd|private_key|api_key|^PATH=)`, cmd)
	msg := sprintf("Job '%s' must not inject sensitive keys or PATH via GITHUB_ENV heredoc", [job_name])
}

# Deny disabling SSH host key verification in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`(StrictHostKeyChecking[=\s]+no|UserKnownHostsFile[=\s]+/dev/null)`, cmd)
	msg := sprintf("Job '%s' must not disable SSH host key verification in run steps", [job_name])
}

# Deny modifying firewall rules with iptables or ufw inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(iptables|ufw)\b`, cmd)
	msg := sprintf("Job '%s' must not modify firewall rules with iptables or ufw in run steps", [job_name])
}

# Deny disabling TLS certificate checks in curl or wget run commands
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(curl\b[^\n]*(\s-k\b|--insecure\b)|wget\b[^\n]*--no-check-certificate\b)`, cmd)
	msg := sprintf("Job '%s' must not disable TLS certificate verification in run steps", [job_name])
}

# Deny setuid/setgid permission changes via chmod in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bchmod\b[^\n]*([ug]\+s|\b[2467][0-7]{3}\b)`, cmd)
	msg := sprintf("Job '%s' must not set setuid or setgid bits via chmod in run steps", [job_name])
}

# Deny writing into cron directories in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "/etc/cron")
	msg := sprintf("Job '%s' must not write into /etc/cron paths in run steps", [job_name])
}

deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "/var/spool/cron")
	msg := sprintf("Job '%s' must not write into /var/spool/cron paths in run steps", [job_name])
}

# Deny loading or unloading kernel modules inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(insmod|rmmod|modprobe)\b`, cmd)
	msg := sprintf("Job '%s' must not manage kernel modules in run steps", [job_name])
}

# Deny writing into /etc/systemd/system inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "/etc/systemd/system")
	msg := sprintf("Job '%s' must not write into /etc/systemd/system in run steps", [job_name])
}

# Deny bash /dev/tcp or /dev/udp socket redirection in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`/dev/(tcp|udp)/`, cmd)
	msg := sprintf("Job '%s' must not use /dev/tcp or /dev/udp in run steps", [job_name])
}

# Deny dynamic evaluation via eval inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\beval\b`, cmd)
	msg := sprintf("Job '%s' must not use 'eval' inside run steps", [job_name])
}

# Deny modifying crontabs via crontab inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bcrontab\b`, cmd)
	msg := sprintf("Job '%s' must not invoke 'crontab' inside run steps", [job_name])
}

# Deny writing into /proc/sys inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "/proc/sys")
	msg := sprintf("Job '%s' must not write into /proc/sys in run steps", [job_name])
}

# Deny modifying kernel parameters via sysctl inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bsysctl\b[^\n]*(-w\b|=)`, cmd)
	msg := sprintf("Job '%s' must not modify kernel parameters via sysctl in run steps", [job_name])
}

# Deny referencing /etc/sudoers paths inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "/etc/sudoers")
	msg := sprintf("Job '%s' must not reference /etc/sudoers in run steps", [job_name])
}

# Deny socat usage inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bsocat\b`, cmd)
	msg := sprintf("Job '%s' must not use 'socat' inside run steps", [job_name])
}

# Deny decoding base64 payloads directly into sh or bash in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bbase64\b[^\n]*(-d|--decode)\b[^\n]*\|\s*(ba)?sh\b`, cmd)
	msg := sprintf("Job '%s' must not decode base64 directly into sh or bash in run steps", [job_name])
}

# Deny redirecting or appending into /etc/passwd or /etc/shadow in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`>{1,2}\s*/etc/(passwd|shadow)\b`, cmd)
	msg := sprintf("Job '%s' must not write into /etc/passwd or /etc/shadow in run steps", [job_name])
}

# Deny sshpass usage inside run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bsshpass\b`, cmd)
	msg := sprintf("Job '%s' must not use 'sshpass' inside run steps", [job_name])
}

# Deny GITHUB_OUTPUT heredoc injection carrying sensitive keys
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	contains(cmd, "GITHUB_OUTPUT")
	contains(cmd, "<<")
	regex.match(`(?i)(token|secret|password|passwd|private_key|api_key)`, cmd)
	msg := sprintf("Job '%s' must not inject sensitive keys via GITHUB_OUTPUT heredoc", [job_name])
}

# Deny broad world-writable or all-rwx recursive chmod in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bchmod\b[^\n]*\b(a\+rwx|o\+w|0?777)\b`, cmd)
	msg := sprintf("Job '%s' must not grant broad world-writable permissions via chmod in run steps", [job_name])
}

# Deny killall or broad signal/process termination commands in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(killall|kill\s+-9\s+-1)\b`, cmd)
	msg := sprintf("Job '%s' must not run killall or kill -9 -1 in run steps", [job_name])
}

# Deny non-lease force pushes in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bgit\s+push\b[^\n]*(\s--force\b|\s-f\b)`, cmd)
	not contains(cmd, "--force-with-lease")
	msg := sprintf("Job '%s' must not use 'git push --force' or '-f' in run steps", [job_name])
}

# Deny recursive deletion targeting root or system directories in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\brm\b[^\n]*(\s-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b[^\n]*\s+(/\*|/(\s|$|;|&|\|)|/(etc|usr|var|boot|root|bin|sbin|lib|lib64|opt|srv|dev|proc|sys)(/|[\s;&|]|$))`, cmd)
	msg := sprintf("Job '%s' must not run destructive recursive rm on root or system paths", [job_name])
}

# Deny piping curl or wget directly into scripting interpreters in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(curl|wget)\b[^\n]*\|\s*(python3?|perl|node|ruby)\b`, cmd)
	msg := sprintf("Job '%s' must not pipe curl or wget directly into an interpreter", [job_name])
}

# Deny aggressive git clean commands in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bgit\s+clean\b[^\n]*-[a-zA-Z]*f[a-zA-Z]*d`, cmd)
	msg := sprintf("Job '%s' must not run 'git clean -fd' or '-fdx' in run steps", [job_name])
}

# Deny all-user setuid/setgid bit changes via chmod in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bchmod\b[^\n]*\ba\+s\b`, cmd)
	msg := sprintf("Job '%s' must not set 'a+s' via chmod in run steps", [job_name])
}

# Deny piping curl or wget directly into POSIX/Bourne shells in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|a|da|z)?sh\b`, cmd)
	msg := sprintf("Job '%s' must not pipe curl or wget directly into a shell", [job_name])
}

# Deny runuser or su privilege escalation in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(runuser|su)\b[^\n]*(\s+-|\s+[a-zA-Z0-9_-]+)`, cmd)
	not contains(cmd, "set -euo pipefail")
	msg := sprintf("Job '%s' must not invoke 'runuser' or 'su' in run steps", [job_name])
}

# Deny writing cron or systemd unit files in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`(>|tee\s+[^\n]*|cp\s+[^\n]*|mv\s+[^\n]*)\s+(/etc/cron[^\s;|&]*|/var/spool/cron[^\s;|&]*|/etc/systemd/system/[^\s;|&]*)`, cmd)
	msg := sprintf("Job '%s' must not write cron or systemd persistence paths in run steps", [job_name])
}

# Deny eval combined with command substitution in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\beval\b[^\n]*\$\(`, cmd)
	msg := sprintf("Job '%s' must not combine 'eval' with command substitution in run steps", [job_name])
}

# Deny privileged docker run or SYS_ADMIN/ALL capability additions in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bdocker\s+run\b[^\n]*(--privileged|--cap-add[=\s]+(SYS_ADMIN|ALL))\b`, cmd)
	msg := sprintf("Job '%s' must not run privileged containers or grant SYS_ADMIN/ALL capabilities", [job_name])
}

# Deny tee -a writes into GITHUB_ENV or GITHUB_PATH in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\btee\b[^\n]*-a[^\n]*\$(GITHUB_ENV|GITHUB_PATH)\b`, cmd)
	msg := sprintf("Job '%s' must not append to GITHUB_ENV or GITHUB_PATH using tee -a", [job_name])
}

# Deny raw socket or reverse-shell utilities in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(ncat|socat|telnet)\b[^\n]*\b[0-9]{1,5}\b`, cmd)
	msg := sprintf("Job '%s' must not invoke raw socket or reverse-shell utilities in run steps", [job_name])
}

# Deny interactive or shell execution via docker exec or kubectl exec in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\b(docker|kubectl)\s+exec\b[^\n]*(\s+-(it|ti)\b|--\s+(ba|a|da|z)?sh\b|\s+(ba|a|da|z)?sh$)`, cmd)
	msg := sprintf("Job '%s' must not run interactive or shell 'docker exec' / 'kubectl exec' in run steps", [job_name])
}

# Deny writing directly to block device nodes in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`(>|tee\s+[^\n]*|dd\s+[^\n]*of=)[^\n]*/dev/(sd|nvme|vd)[a-z0-9_-]*`, cmd)
	msg := sprintf("Job '%s' must not target block device nodes in run steps", [job_name])
}

# Deny unpinned or :latest docker pull/build image references in run steps
deny contains msg if {
	some job_name, job in input.jobs
	some step in job.steps
	cmd := step.run
	is_string(cmd)
	regex.match(`\bdocker\s+(pull|build)\b[^\n]*:latest\b`, cmd)
	msg := sprintf("Job '%s' must not use ':latest' in docker pull or build commands", [job_name])
}

# Deny run steps that do not enable set -euo pipefail
deny contains msg if {
	some step in input.jobs[_].steps
	cmd := step.run
	is_string(cmd)
	not contains(cmd, "set -euo pipefail")
	msg := "Shell steps must include 'set -euo pipefail'"
}

grafana_cloud_env_allowed(job_name, env_key) if {
	job_name == "artifact-risk-gate"
	env_key in {"GRAFANA_CLOUD_URL", "GRAFANA_CLOUD_USER", "GRAFANA_CLOUD_TOKEN"}
}
