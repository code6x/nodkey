package client

// The tests of nodkey ssh-agent do not run on macOS yet: the agent does not
// (issue #35). TestMain needs these names.
const (
	childAgent     = "NODKEY_TEST_CHILD_AGENT"
	agentClientArg = "nodkey-test-agent-client"
)

func childSSHAgent([]string) int { return 2 }

func agentClient([]string) int { return 2 }
