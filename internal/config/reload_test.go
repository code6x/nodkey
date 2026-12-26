package config

import (
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"
)

func reloadBase() *Broker {
	return &Broker{
		Telegram: Telegram{UserID: 1, Timeout: time.Minute},
		Clients:  map[string]Client{"laptop": {Name: "laptop", Pin: Pin{1}}, "ci": {Name: "ci", Pin: Pin{2}}},
		Stores:   map[string]Store{"main": {Name: "main", Type: StoreBWS}},
		Secrets: map[string]Secret{"token": {Name: "token", Store: "main", ID: "a", Clients: []string{"laptop"},
			Rule: Rule{Ask: AskWindow, Window: time.Minute}}},
		Keys: map[string]Key{"deploy": {Name: "deploy", File: "/k", Clients: []string{"laptop"}, Hosts: []string{"web-1"},
			Rule: Rule{Ask: AskAlways}}},
	}
}

func reloadCopy(b *Broker) *Broker {
	n := *b
	n.Clients, n.Stores, n.Secrets, n.Keys = maps.Clone(b.Clients), maps.Clone(b.Stores), maps.Clone(b.Secrets), maps.Clone(b.Keys)
	return &n
}

// TestReloadFixed: a reload refuses a change of each part that needs a
// restart, and takes changes of clients, secrets and keys.
func TestReloadFixed(t *testing.T) {
	old := reloadBase()
	for name, change := range map[string]func(*Broker){
		"tls_key":      func(b *Broker) { b.TLSKey = "/other" },
		"audit_log":    func(b *Broker) { b.AuditLog = "/other" },
		"[telegram]":   func(b *Broker) { b.Telegram.UserID = 2 },
		"[ntfy]":       func(b *Broker) { b.Ntfy = &Ntfy{} },
		"[updates]":    func(b *Broker) { b.Updates.Check = true },
		"[preapprove]": func(b *Broker) { b.Preapprove.MaxUses = 9 },
		"[standing]":   func(b *Broker) { b.Standing.Enabled = true },
		"[store.*]":    func(b *Broker) { b.Stores["main"] = Store{Name: "main", Type: StoreBWS, Program: "/x"} },
	} {
		next := reloadCopy(old)
		change(next)
		if err := old.ReloadFixed(next); err == nil || !strings.HasPrefix(err.Error(), name+": is changed") {
			t.Errorf("%s: %v", name, err)
		}
	}
	next := reloadCopy(old)
	delete(next.Secrets, "token")
	delete(next.Keys, "deploy")
	next.Clients["new"] = Client{Name: "new", Pin: Pin{3}}
	if err := old.ReloadFixed(next); err != nil {
		t.Errorf("clients, secrets and keys: %v", err)
	}
}

// TestReloadFixedTimeouts: a reload takes a new timeout and ssh_timeout of
// the approval channel, longer or shorter, and nothing else of it: each
// other field is refused, alone and together with a new time. The test
// goes over the fields of the types, so a field that is added later is
// refused until someone decides otherwise. ReloadFixed changes neither
// config.
func TestReloadFixedTimeouts(t *testing.T) {
	times := []string{"Timeout", "SSHTimeout"}
	for _, ch := range []struct {
		name    string
		base    func() *Broker
		section func(*Broker) reflect.Value
	}{
		{"[telegram]", func() *Broker {
			b := reloadBase()
			b.Telegram = Telegram{TokenFile: "/t", UserID: 1, NoticeChatID: 1, Timeout: 2 * time.Minute, SSHTimeout: 90 * time.Second}
			return b
		}, func(b *Broker) reflect.Value { return reflect.ValueOf(&b.Telegram).Elem() }},
		{"[ntfy]", func() *Broker {
			b := reloadBase()
			b.Telegram = Telegram{}
			b.Ntfy = &Ntfy{Server: "https://ntfy.example.com", RequestTopic: "r", AnswerTopic: "a", TokenFile: "/t",
				Timeout: 2 * time.Minute, SSHTimeout: 90 * time.Second}
			return b
		}, func(b *Broker) reflect.Value { return reflect.ValueOf(b.Ntfy).Elem() }},
	} {
		for _, d := range []time.Duration{15 * time.Second, 10 * time.Minute} {
			for _, set := range [][]string{times[:1], times[1:], times} {
				old, next := ch.base(), ch.base()
				for _, f := range set {
					ch.section(next).FieldByName(f).SetInt(int64(d))
				}
				want := reflect.ValueOf(ch.section(next).Interface())
				if err := old.ReloadFixed(next); err != nil {
					t.Errorf("%s %v to %s: %v", ch.name, set, d, err)
				}
				if !reflect.DeepEqual(old, ch.base()) || !reflect.DeepEqual(ch.section(next).Interface(), want.Interface()) {
					t.Errorf("%s %v: ReloadFixed changed a config", ch.name, set)
				}
			}
		}
		typ := ch.section(ch.base()).Type()
		others := 0
		for i := range typ.NumField() {
			name := typ.Field(i).Name
			if name == times[0] || name == times[1] {
				continue
			}
			others++
			for _, withTime := range []bool{false, true} {
				old, next := ch.base(), ch.base()
				f := ch.section(next).Field(i)
				switch f.Kind() {
				case reflect.String:
					f.SetString(f.String() + "x")
				case reflect.Int64:
					f.SetInt(f.Int() + 1)
				case reflect.Bool:
					f.SetBool(!f.Bool())
				case reflect.Pointer:
					f.Set(reflect.New(f.Type().Elem()))
				default:
					t.Fatalf("%s %s: the test cannot change a %s; add it here", ch.name, name, f.Kind())
				}
				if withTime {
					ch.section(next).FieldByName("Timeout").SetInt(int64(10 * time.Minute))
				}
				if err := old.ReloadFixed(next); err == nil || !strings.HasPrefix(err.Error(), ch.name+": is changed") {
					t.Errorf("%s %s (with a new timeout: %t): %v", ch.name, name, withTime, err)
				}
			}
		}
		if others < 4 {
			t.Errorf("%s: only %d other fields checked", ch.name, others)
		}
	}
	// A change inside the list of approvers, with a new time.
	list := func(ids []int64, a, b string) *Broker {
		n := reloadBase()
		n.Telegram.List = &ApproverList{UserIDs: ids, Names: map[int64]string{1: a, 2: b}}
		return n
	}
	for name, next := range map[string]*Broker{
		"another second approver": list([]int64{1, 3}, "Ana", "Bea"),
		"a third approver":        list([]int64{1, 2, 3}, "Ana", "Bea"),
		"a removed approver":      list([]int64{1}, "Ana", "Bea"),
		"another order":           list([]int64{2, 1}, "Ana", "Bea"),
		"another name":            list([]int64{1, 2}, "Ana", "Eva"),
		"swapped names":           list([]int64{1, 2}, "Bea", "Ana"),
	} {
		next.Telegram.Timeout = 10 * time.Minute
		if err := list([]int64{1, 2}, "Ana", "Bea").ReloadFixed(next); err == nil || !strings.HasPrefix(err.Error(), "[telegram]: is changed") {
			t.Errorf("%s: %v", name, err)
		}
	}
	same := list([]int64{1, 2}, "Ana", "Bea")
	same.Telegram.Timeout = 10 * time.Minute
	if err := list([]int64{1, 2}, "Ana", "Bea").ReloadFixed(same); err != nil {
		t.Errorf("the same approvers with a new time: %v", err)
	}
	// Another channel is refused, whatever its times are.
	tg, nt := reloadBase(), reloadBase()
	nt.Telegram, nt.Ntfy = Telegram{}, &Ntfy{Timeout: tg.Telegram.Timeout}
	for _, p := range [][2]*Broker{{tg, nt}, {nt, tg}} {
		if err := p[0].ReloadFixed(p[1]); err == nil || !strings.Contains(err.Error(), "is changed") {
			t.Errorf("another channel: %v", err)
		}
	}
}

// TestReloadSame: SameSecret and SameKey are true only for the same client
// with the same pin, still in the list, and the same section in all else.
func TestReloadSame(t *testing.T) {
	old := reloadBase()
	if !old.SameSecret(reloadCopy(old), "token", "laptop") || !old.SameKey(reloadCopy(old), "deploy", "laptop") {
		t.Fatal("the same config is not the same")
	}
	if old.SameSecret(reloadCopy(old), "token", "ci") || old.SameKey(reloadCopy(old), "deploy", "ci") {
		t.Error("a client that is not in the list")
	}
	type tc struct {
		name   string
		change func(*Broker)
		secret bool // the change keeps the secret
		key    bool // the change keeps the key
	}
	for _, c := range []tc{
		{"a new pin", func(b *Broker) { b.Clients["laptop"] = Client{Name: "laptop", Pin: Pin{9}} }, false, false},
		{"no client", func(b *Broker) { delete(b.Clients, "laptop") }, false, false},
		{"another client added", func(b *Broker) {
			s := b.Secrets["token"]
			s.Clients = []string{"laptop", "ci"}
			b.Secrets["token"] = s
			k := b.Keys["deploy"]
			k.Clients = []string{"ci", "laptop"}
			b.Keys["deploy"] = k
		}, true, true},
		{"another item", func(b *Broker) { s := b.Secrets["token"]; s.ID = "b"; b.Secrets["token"] = s }, false, true},
		{"another store", func(b *Broker) { s := b.Secrets["token"]; s.Store = "x"; b.Secrets["token"] = s }, false, true},
		{"a longer window", func(b *Broker) {
			s := b.Secrets["token"]
			s.Rule.Window = time.Hour
			b.Secrets["token"] = s
		}, false, true},
		{"the client removed", func(b *Broker) {
			s := b.Secrets["token"]
			s.Clients = []string{"ci"}
			b.Secrets["token"] = s
			k := b.Keys["deploy"]
			k.Clients = nil
			b.Keys["deploy"] = k
		}, false, false},
		{"another key file", func(b *Broker) { k := b.Keys["deploy"]; k.File = "/j"; b.Keys["deploy"] = k }, true, false},
		{"other hosts", func(b *Broker) { k := b.Keys["deploy"]; k.Hosts = nil; b.Keys["deploy"] = k }, true, true},
		{"gone", func(b *Broker) { delete(b.Secrets, "token"); delete(b.Keys, "deploy") }, false, false},
	} {
		next := reloadCopy(old)
		c.change(next)
		if got := old.SameSecret(next, "token", "laptop"); got != c.secret {
			t.Errorf("%s: SameSecret %v", c.name, got)
		}
		if got := old.SameKey(next, "deploy", "laptop"); got != c.key {
			t.Errorf("%s: SameKey %v", c.name, got)
		}
	}
}
