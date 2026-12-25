package broker

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/sshauth"
	"github.com/code6x/nodkey/internal/transport"
)

// listKeys answers the list of the keys that the client may use. It is not
// a request for a secret or a signature, so it has no audit entry.
func (rq *request) listKeys(r *http.Request) {
	_, err := transport.ReadJSON[api.KeysRequest](rq.w, r)
	rq.releaseBody()
	if err != nil {
		rq.answered = true
		return
	}
	if rq.paused() { // while the body was read
		rq.answer(statusFor(audit.CausePaused))
		return
	}
	rq.answerJSON(rq.v.keysOf[rq.client])
}

// sign answers a request for the signature of one SSH login: nodkey
// ssh-agent (DESIGN.md section 6).
func (rq *request) sign(ctx context.Context, r *http.Request) {
	req, err := transport.ReadJSON[api.SignRequest](rq.w, r)
	if err != nil {
		rq.deniedBody()
		return
	}
	cl := approval.Claim{Command: sshCommands(req.Commands), Reason: freeText(req.Reason, maxReasonRunes)}
	rq.pre = audit.Subject{Command: cl.Command, Reason: cl.Reason}
	rq.releaseBody()
	// The key is the one with exactly these bytes, among the keys this
	// client may use. Otherwise there is no message.
	key, ok := rq.v.keyFor(rq.client, req.PublicKey)
	if !ok {
		rq.deny(rq.pre, audit.CauseNotAllowed, "", http.StatusForbidden)
		return
	}
	rq.pre.Key = key.Name()
	// The checks of the data to sign and the session-bind come before any
	// message or place in a queue. A Login holds only checked data.
	login, err := key.Check(sshauth.Request{
		Key: req.PublicKey, Data: req.Data, Flags: agent.SignatureFlags(req.Flags), Binds: req.Binds,
	}, rq.v.cfg.KnownHosts)
	if err != nil {
		rq.deny(rq.pre, audit.CauseNotAllowed, "", http.StatusForbidden)
		// The errors of sshauth are fixed texts, without data from the
		// request. An agent can send many such requests, so these lines
		// are limited per minute.
		if rq.s.refusedLines.allow() {
			rq.s.log.Info("broker: refused an SSH login request", slog.String("request_id", rq.sub.RequestID),
				slog.String("client", rq.client), slog.String("key", rq.pre.Key), slog.String("error", errorText(err)))
		}
		return
	}
	// The Login holds only checked data, for a record of a panic in the
	// core.
	rq.pre.Hosts = []string{login.Host()}
	rq.pre.HostKey, rq.pre.RemoteUser = login.HostKeyFingerprint(), login.RemoteUser()
	var res *approval.Result
	var rc receipt
	if tokens := r.Header.Values(api.GrantTokenHeader); len(tokens) > 0 {
		// A signature with a token never asks the person: one signature is
		// one use of the standing grant (DESIGN.md section 8, "An SSH key").
		res, rc, ok = rq.decideStanding(ctx, approval.StandingRequest{
			Client: rq.client, Key: login.KeyName(), HostKey: login.HostKey(), RemoteUser: login.RemoteUser(), Claim: cl,
		}, tokens)
	} else {
		res, rc, ok = rq.decide(ctx, &approval.Request{
			Client: rq.client, Kind: audit.KindSSHLogin, Key: login.KeyName(), HostKey: login.HostKey(),
			RemoteUser: login.RemoteUser(), Claim: cl,
		})
	}
	if !ok {
		return
	}
	// A standing grant has a new token now. If nothing is answered, the
	// client never gets it, so the use is undone and the old token stays
	// valid (DESIGN.md section 8).
	handed := false
	defer func() {
		if !handed {
			res.Undo()
		}
	}()
	res.StartGrants()
	// A handler stops before a signature when its context has ended.
	if ctx.Err() != nil {
		rq.cancelled()
		return
	}
	if !rq.stillAllowed(res.Config(), nil, key.Name(), login.HostKey().Marshal()) {
		return
	}
	sig, ok := rq.signLogin(rc, key, login)
	if !ok {
		return
	}
	if !rq.stillAllowed(res.Config(), nil, key.Name(), login.HostKey().Marshal()) {
		return
	}
	ans := api.SignAnswer{Format: sig.Format, Blob: sig.Blob}
	if tok, rotated := res.NewToken(); rotated {
		ans.GrantToken = api.HiddenToken(tok.Reveal())
	}
	if !rq.handOut(rc, audit.Signed{Subject: rq.usedSubject(res)}) {
		return
	}
	handed = true
	rq.answerJSON(ans)
}

// keyFor returns the key whose public key is exactly blob, among the keys
// that client may use.
func (v *view) keyFor(client string, blob []byte) (sshauth.Key, bool) {
	for _, k := range v.keysOf[client].Keys {
		if bytes.Equal(k.PublicKey, blob) {
			return v.keys[k.Name], true
		}
	}
	return sshauth.Key{}, false
}

// signLogin signs login, the Login that this request's Check returned,
// with key. It needs the receipt of the decision.
func (rq *request) signLogin(rc receipt, key sshauth.Key, login sshauth.Login) (*ssh.Signature, bool) {
	if !rc.valid() {
		rq.fail(audit.CodeSignFailed)
		return nil, false
	}
	rq.failCode = audit.CodeSignFailed
	sig, err := key.Sign(login)
	if err != nil {
		rq.s.log.Error("broker: signing failed; the request is denied", slog.String("request_id", rq.sub.RequestID),
			slog.String("error", errorText(err)))
		rq.fail(audit.CodeSignFailed)
		return nil, false
	}
	return sig, true
}

// grant answers a request for SSH grants: nodkey ssh-grant (DESIGN.md
// section 13). The broker never signs for it; an approval only starts the
// grants.
func (rq *request) grant(ctx context.Context, r *http.Request) {
	req, err := transport.ReadJSON[api.GrantRequest](rq.w, r)
	if err != nil {
		rq.deniedBody()
		return
	}
	cl := approval.Claim{Reason: freeText(req.Reason, maxReasonRunes)}
	sub, ok := rq.s.checkGrant(rq.client, req)
	sub.Reason = cl.Reason
	rq.pre = sub
	rq.releaseBody()
	if !ok {
		if w, long := rq.s.grantTooLong(rq.client, req); long {
			// Only a client that may use the key gets its window, so that
			// the person at the client sees why no prompt came (#106).
			rq.w.Header().Set(api.WindowHeader, strconv.FormatInt(int64(w/time.Second), 10))
		}
		rq.deny(sub, audit.CauseNotAllowed, "", http.StatusForbidden)
		return
	}
	res, _, ok := rq.decide(ctx, &approval.Request{
		Client: rq.client, Kind: audit.KindSSHGrant, Key: sub.Key, RemoteUser: sub.RemoteUser,
		Hosts: sub.Hosts, For: time.Duration(req.Seconds) * time.Second, Claim: cl,
	})
	if !ok {
		return
	}
	// The grants are all that an approval gives. When the client has hung
	// up, such as after SIGINT, it tells the agent that the request was
	// cancelled: then no grant starts.
	if ctx.Err() != nil {
		rq.cancelled()
		return
	}
	if rq.s.startHook != nil {
		rq.s.startHook("before")
	}
	res.StartGrants()
	if res.SkippedByReload() {
		// A reload came after the checks: no grant started (DESIGN.md
		// section 14, "Reload").
		rq.stillAllowed(nil, nil, "", nil) // denies, with its entry and log line
		return
	}
	rq.ended = true
	if rq.paused() {
		rq.denyPaused() // the pause ended the grants, or none started
		return
	}
	if !res.GrantStarted() {
		// The end came, or a Deny or a RevokeAll came after the tap: the
		// tap made no grant.
		_, _ = rq.s.append(audit.Denied{Subject: rq.sub, Cause: audit.CauseLimit})
		rq.answer(statusFor(audit.CauseLimit))
		return
	}
	rq.answerJSON(api.GrantAnswer{Minutes: res.WindowMinutes})
}

// checkGrant checks an SSH grant (DESIGN.md section 13): the key is in the
// config, allowed for client, and has the "window" rule; the remote user
// name is valid; there are 1 to api.MaxGrantHosts hosts, each in the
// broker's known_hosts, and in the key's hosts list when it has one; and
// the grants last at least one minute and at most the key's window. It
// returns the subject for the audit log with the names that passed, and
// whether every check passed.
func (s *Service) checkGrant(client string, req *api.GrantRequest) (audit.Subject, bool) {
	var sub audit.Subject
	ok := true
	k, known := s.view().cfg.Keys[req.Key]
	row, has := k.Row(client)
	if known && has {
		sub.Key = k.Name
		window := int64(row.Rule.Window / time.Second)
		if row.Rule.Ask != config.AskWindow || req.Seconds < 60 || req.Seconds > window {
			ok = false
		}
	} else {
		known, ok = false, false
	}
	if sshauth.ValidUser(req.User) {
		sub.RemoteUser = req.User
	} else {
		ok = false
	}
	ok = s.checkHosts(k, known, req.Hosts, &sub) && ok
	return sub, ok
}

// grantTooLong reports whether the SSH grant req asks for more time than
// the window of its key, when the key may be used by client and has the
// "window" rule. It returns the window then.
func (s *Service) grantTooLong(client string, req *api.GrantRequest) (time.Duration, bool) {
	k, known := s.view().cfg.Keys[req.Key]
	row, has := k.Row(client)
	if !known || !has || row.Rule.Ask != config.AskWindow {
		return 0, false
	}
	return row.Rule.Window, req.Seconds > int64(row.Rule.Window/time.Second)
}

// checkHosts checks the host names of an SSH grant or a scheduled grant:
// 1 to api.MaxGrantHosts, each in the broker's known_hosts, and in the
// hosts of the key k when it has a list, if known says that k is a key of
// the client. It adds each host that passed to sub, once.
func (s *Service) checkHosts(k config.Key, known bool, names []string, sub *audit.Subject) bool {
	ok := len(names) > 0 && len(names) <= api.MaxGrantHosts
	seen := make(map[string]bool, len(names))
	for _, h := range names {
		if seen[h] {
			continue // a host that is listed twice counts once
		}
		seen[h] = true
		if len(s.view().cfg.KnownHosts.KeysFor(h)) == 0 || (known && len(k.Hosts) > 0 && !slices.Contains(k.Hosts, h)) {
			ok = false
			continue
		}
		sub.Hosts = append(sub.Hosts, h)
	}
	return ok
}
