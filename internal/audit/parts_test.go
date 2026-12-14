package audit

// Tests of the fields of issue #263: the part of a decision, and the
// request of a refused press on one part.

import "testing"

func TestForeignTapPartFields(t *testing.T) {
	ok := []ForeignTap{
		{UserID: 1, Cause: TapNotApprover},
		{UserID: 1, Cause: TapNotApprover, Client: "laptop", Access: "team", Part: 2},
		{UserID: 1, Cause: TapNotAllowed, Client: "laptop", Access: "a,b-2"},
	}
	for _, e := range ok {
		if err := e.validate(); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	bad := []ForeignTap{
		{UserID: 1, Access: "team"},
		{UserID: 1, Part: 1},
		{UserID: 1, Client: "laptop", Part: -1},
		{UserID: 1, Client: "laptop", Part: 33},
		{UserID: 1, Client: "bad name"},
		{UserID: 1, Client: "laptop", Access: "a,,b"},
		{UserID: 1, Client: "laptop", Access: "a b"},
		{UserID: 1, Client: "laptop", Access: ","},
	}
	for _, e := range bad {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
}
