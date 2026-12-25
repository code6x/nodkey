package audit

// Tests of the entries of a request for a strong key (issue #304).

import (
	"slices"
	"strings"
	"testing"
)

func strongSubject() Subject {
	s := secretsSubject()
	s.Strong = slices.Clone(s.Secrets[:1])
	return s
}

func TestFirstTapEntry(t *testing.T) {
	const at = "2026-10-12T12:00:00Z"
	s := strongSubject()
	for _, e := range []FirstTap{
		{Subject: s, UserID: 1, TappedAt: at},
		{Subject: s, UserID: 1, ChatID: -1001234567890, TappedAt: at, Part: 2, Parts: 2},
	} {
		if err := e.validate(); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	_, body, err := encodeEvent(FirstTap{Subject: s, UserID: 1, TappedAt: at})
	if err != nil || !strings.Contains(string(body), `"strong":["`+s.Strong[0]+`"],"user_id":1,"tapped_at":"`+at+`"`) {
		t.Errorf("entry %s, %v", body, err)
	}
	other := s
	other.Strong = []string{"not-of-the-request"}
	for _, e := range []FirstTap{
		{Subject: secretsSubject(), UserID: 1, TappedAt: at}, // not strong
		{Subject: other, UserID: 1, TappedAt: at},
		{Subject: s, TappedAt: at},
		{Subject: s, UserID: 1},
		{Subject: s, UserID: 1, TappedAt: "2026-10-12T14:00:00+02:00"},
		{Subject: s, UserID: 1, TappedAt: "noon"},
		{Subject: s, UserID: 1, TappedAt: at, ChatID: 5},
		{Subject: s, UserID: 1, TappedAt: at, Part: 1},
		{Subject: s, UserID: 1, TappedAt: at, Part: 3, Parts: 2},
	} {
		if err := e.validate(); err == nil {
			t.Errorf("%+v is valid", e)
		}
	}
	if err := (Decision{Subject: other, UserID: 1, Answer: AnswerDeny}).validate(); err == nil {
		t.Error("a decision with a strong name that is not of the request is valid")
	}
}
