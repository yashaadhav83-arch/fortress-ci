package main

test_valid_workflow_allowed if {
	input := {
		"permissions": {"contents": "read"},
		"jobs": {
			"build": {
				"steps": [
					{"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"},
				],
			},
		},
	}
	count(deny) == 0 with input as input
}

test_missing_top_level_read_permissions_denied if {
	input := {
		"jobs": {
			"build": {
				"steps": [
					{"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"},
				],
			},
		},
	}
	count(deny) > 0 with input as input
}
