package main

import rego.v1

test_denies_checkout_without_persist_credentials_false if {
	bad_workflow := {
		"permissions": {"contents": "read"},
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"timeout-minutes": 15,
				"steps": [
					{
						"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
						"with": {"submodules": false},
					},
				],
			},
		},
	}
	count(deny) > 0 with input as bad_workflow
}

test_denies_checkout_without_submodules_false if {
	bad_workflow := {
		"permissions": {"contents": "read"},
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"timeout-minutes": 15,
				"steps": [
					{
						"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
						"with": {"persist-credentials": false},
					},
				],
			},
		},
	}
	count(deny) > 0 with input as bad_workflow
}

test_denies_write_all_permissions if {
	bad_workflow := {
		"permissions": "write-all",
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"timeout-minutes": 15,
				"steps": [
					{
						"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
						"with": {
							"persist-credentials": false,
							"submodules": false,
						},
					},
				],
			},
		},
	}
	count(deny) > 0 with input as bad_workflow
}

test_denies_read_all_permissions if {
	bad_workflow := {
		"permissions": "read-all",
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"timeout-minutes": 15,
				"steps": [
					{
						"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
						"with": {
							"persist-credentials": false,
							"submodules": false,
						},
					},
				],
			},
		},
	}
	count(deny) > 0 with input as bad_workflow
}

test_denies_unpinned_docker_step if {
	bad_workflow := {
		"permissions": {"contents": "read"},
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"timeout-minutes": 15,
				"steps": [
					{
						"uses": "docker://alpine:latest",
					},
				],
			},
		},
	}
	count(deny) > 0 with input as bad_workflow
}

test_denies_job_missing_timeout if {
	bad_workflow := {
		"permissions": {"contents": "read"},
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"steps": [
					{
						"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
						"with": {
							"persist-credentials": false,
							"submodules": false,
						},
					},
				],
			},
		},
	}
	count(deny) > 0 with input as bad_workflow
}

test_allows_hardened_checkout if {
	good_workflow := {
		"permissions": {"contents": "read"},
		"on": {"push": {"branches": ["main"]}},
		"jobs": {
			"build": {
				"timeout-minutes": 15,
				"steps": [
					{
						"uses": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
						"with": {
							"persist-credentials": false,
							"submodules": false,
						},
					},
				],
			},
		},
	}
	count(deny) == 0 with input as good_workflow
}
