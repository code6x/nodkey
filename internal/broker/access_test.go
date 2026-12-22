package broker

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
)

// The [access.*] blocks of issue #264 on project secrets: the message and
// the audit entry name the block, and a [secret.*] entry with the ID of
// a project secret replaces the project's rows for that ID.

var (
	ciLaptop = config.Access{Name: "laptop", Clients: []string{"laptop"},
		Rule: config.Rule{Ask: config.AskWindow, Window: 15 * time.Minute}}
	ciOther = config.Access{Name: "ci-box", Clients: []string{"ci"}, Rule: config.Rule{Ask: config.AskAlways}}
)

// blockProject gives [project.ci] the block laptop in place of the old form.
func blockProject(c *config.Broker) {
	c.Access = map[string]config.Access{ciLaptop.Name: ciLaptop, ciOther.Name: ciOther}
	p := c.Projects["ci"]
	p.Clients, p.Rule, p.Access = nil, config.Rule{}, []config.Access{ciLaptop}
	c.Projects["ci"] = p
}

// TestAccessProjectSecret: the message names the project and the block,
// and the audit entry names the block.
func TestAccessProjectSecret(t *testing.T) {
	e := projectEnv(t, blockProject, envOptions{})
	approveProject(t, e, 1, "ci/GITHUB_TOKEN", "ci/GITHUB_TOKEN (project ci, access laptop, ID …0000a001)",
		audit.AnswerApproveOnce)
	req, ok := e.audit.all()[0].(audit.Request)
	if !ok || !slices.Equal(req.Access, []audit.AccessUse{{Name: "ci/GITHUB_TOKEN", Access: "laptop"}}) {
		t.Errorf("the request entry is %+v; want the block laptop", e.audit.all()[0])
	}
}

// TestAccessProjectEntryWins: a [secret.*] entry with the ID of a project
// secret replaces the project's rows for that ID: the laptop, which only
// the project lists, is refused, and the message of the entry names the
// entry and its block.
func TestAccessProjectEntryWins(t *testing.T) {
	entry := func(blocks ...config.Access) func(*config.Broker) {
		return func(c *config.Broker) {
			blockProject(c)
			c.Secrets["ci-one"] = config.Secret{Name: "ci-one", Store: "main", ID: idCI1, Access: blocks}
		}
	}
	t.Run("the entry has no row for the client", func(t *testing.T) {
		e := projectEnv(t, entry(ciOther), envOptions{})
		res := e.post(t.Context(), e.httpClient("laptop"), api.PathSecrets, secretsRequest("GH_TOKEN", "ci/GITHUB_TOKEN"))
		mustStatus(t, res, http.StatusForbidden)
		if len(e.approver.Asked()) != 0 || e.main.fetched() != 0 {
			t.Error("a message or a value")
		}
	})
	t.Run("the entry's row", func(t *testing.T) {
		always := ciLaptop
		always.Name, always.Rule = "laptop-always", config.Rule{Ask: config.AskAlways}
		e := projectEnv(t, entry(always), envOptions{})
		approveProject(t, e, 1, "ci/GITHUB_TOKEN",
			"ci/GITHUB_TOKEN (rule of secret ci-one, access laptop-always, ID …0000a001)", audit.AnswerApproveOnce)
	})
}
