package main

import future.keywords.in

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
