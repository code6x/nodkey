package client

// The tests of sealtap ssh-agent do not run on macOS yet: the agent does not
// (issue #35). TestMain needs these names.
const (
	childAgent     = "SEALTAP_TEST_CHILD_AGENT"
	agentClientArg = "sealtap-test-agent-client"
)

func childSSHAgent([]string) int { return 2 }

func agentClient([]string) int { return 2 }
