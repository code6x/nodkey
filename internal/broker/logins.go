package broker

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/code6x/nodkey/internal/api"
	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/audit"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/grantkey"
	"github.com/code6x/nodkey/internal/loginmatch"
	"github.com/code6x/nodkey/internal/store"
	"github.com/code6x/nodkey/internal/totp"
	"github.com/code6x/nodkey/internal/transport"
)

// Website logins (DESIGN.md section 21).

const (
	// LoginListRate is the most lists of logins that one client may ask for
	// in a minute. There is no tap for a list, so the rate is limited.
	LoginListRate = 10
	// LoginRequestRate is the most requests for a login, or for a login
	// pre-approval, that one client may make in a minute. Each one runs the
	// store (bw sync and get) before any tap.
	LoginRequestRate = 10
	// LoginTOTPNoTicketRate is the most TOTP requests without a ticket or
	// a window grant that one client may have answered with an audit entry
	// in a minute.
	LoginTOTPNoTicketRate = 10
	// LoginTOTPTime is how long a TOTP code may be asked for after an
	// approved login of the same client, item and origin. One code only.
	LoginTOTPTime = 2 * time.Minute

	// maxLoginTickets is the most tickets the broker keeps.
	maxLoginTickets = 1024
)

// itemIDPattern is a Bitwarden item ID.
var itemIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// loginTicket names the one TOTP code that an approved login allows.
type loginTicket struct {
	client, item, origin string
	// pauses is how many pauses there were when the login came
	// (pauseState.count), so a login from before a pause allows no code
	// after it.
	pauses uint64
}

// loginState holds what the broker keeps for website logins in memory.
type loginState struct {
	mu      sync.Mutex
	lists   map[string][]time.Time // when each client asked for a list
	reqs    map[string][]time.Time // when each client asked for a login
	noTotp  map[string][]time.Time // TOTP requests without a ticket
	tickets map[loginTicket]time.Time
	// remembered holds the logins of login pre-approvals, by the ID of
	// the grant (remembered.go).
	remembered map[string]*rememberedLogin
	// afterFunc starts the timer that clears a remembered login at its
	// end: time.AfterFunc when nil. Only tests set it.
	afterFunc func(d time.Duration, f func()) (stop func() bool)
}

// nowTime returns the time of the Service.
func (s *Service) nowTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now()
}

// allowIn reports whether client may do one more thing now, with at most
// limit in a minute, and counts it. The caller holds s.logins.mu.
func allowIn(m *map[string][]time.Time, now time.Time, client string, limit int) bool {
	if *m == nil {
		*m = make(map[string][]time.Time)
	}
	recent := slices.DeleteFunc((*m)[client], func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if len(recent) >= limit {
		(*m)[client] = recent
		return false
	}
	(*m)[client] = append(recent, now)
	return true
}

// allowList reports whether client may ask for one more list now, and
// counts it.
func (s *Service) allowList(client string) bool {
	now := s.nowTime()
	s.logins.mu.Lock()
	defer s.logins.mu.Unlock()
	return allowIn(&s.logins.lists, now, client, LoginListRate)
}

// allowLoginRequest is allowList for a login or a login pre-approval.
func (s *Service) allowLoginRequest(client string) bool {
	now := s.nowTime()
	s.logins.mu.Lock()
	defer s.logins.mu.Unlock()
	return allowIn(&s.logins.reqs, now, client, LoginRequestRate)
}

// allowNoTicket is allowList for a TOTP request that has no ticket.
func (s *Service) allowNoTicket(client string) bool {
	now := s.nowTime()
	s.logins.mu.Lock()
	defer s.logins.mu.Unlock()
	return allowIn(&s.logins.noTotp, now, client, LoginTOTPNoTicketRate)
}

// addTicket lets the client take one TOTP code for the login.
func (s *Service) addTicket(t loginTicket) {
	now := s.nowTime()
	s.logins.mu.Lock()
	defer s.logins.mu.Unlock()
	if s.logins.tickets == nil {
		s.logins.tickets = make(map[loginTicket]time.Time)
	}
	for k, end := range s.logins.tickets {
		if !now.Before(end) {
			delete(s.logins.tickets, k)
		}
	}
	if len(s.logins.tickets) >= maxLoginTickets {
		return // fail closed: the code is not available
	}
	s.logins.tickets[t] = now.Add(LoginTOTPTime)
}

// hasTicket reports whether a ticket for t is valid now, without using it.
func (s *Service) hasTicket(t loginTicket) bool {
	now := s.nowTime()
	s.logins.mu.Lock()
	defer s.logins.mu.Unlock()
	end, ok := s.logins.tickets[t]
	return ok && now.Before(end)
}

// takeTicket uses the ticket for t, if it is valid: it is gone after.
func (s *Service) takeTicket(t loginTicket) bool {
	now := s.nowTime()
	s.logins.mu.Lock()
	defer s.logins.mu.Unlock()
	end, ok := s.logins.tickets[t]
	delete(s.logins.tickets, t)
	return ok && now.Before(end)
}

// candidateSections returns the names of the [logins.*] sections that
// name client, in the collection's clients or in the clients of an item
// rule, in name order.
func candidateSections(cfg *config.Broker, client string) []string {
	var names []string
	for name, l := range cfg.Logins {
		if _, ok := l.Row(client); ok {
			names = append(names, name)
			continue
		}
		for _, it := range l.Items {
			if _, ok := it.Row(client); ok {
				names = append(names, name)
				break
			}
		}
	}
	sort.Strings(names)
	return names
}

// holds reports whether the collection IDs include collection.
func holds(collections []string, collection string) bool {
	return slices.ContainsFunc(collections, func(c string) bool { return strings.EqualFold(c, collection) })
}

// loginSel is an item that passed the checks of 21.3.
type loginSel struct {
	section string
	clients []string
	rule    config.Rule // with ask = always for an item with a re-prompt
	access  string      // the [access.*] block of the row, or "" for the old form
	meta    store.LoginItem
}

// checkLoginItem checks the item meta, which came from the store named
// from, for client and page against cfg (DESIGN.md section 21.3): exactly
// one configured collection, a section whose store is from, the rule of
// the item, and a URI that matches the page. It returns a fixed reason
// text for the journal when a check fails.
func checkLoginItem(cfg *config.Broker, client string, page loginmatch.Page, meta store.LoginItem, from string) (loginSel, string) {
	var sections []string
	for name, l := range cfg.Logins {
		if holds(meta.Collections, l.Collection) {
			sections = append(sections, name)
		}
	}
	switch {
	case len(sections) == 0:
		return loginSel{}, "the item is in no collection of a [logins.*] section"
	case len(sections) > 1:
		return loginSel{}, "the item is in two configured collections"
	}
	for name, other := range cfg.Logins {
		if _, has := other.Items[strings.ToLower(meta.ID)]; has && name != sections[0] {
			return loginSel{}, "another [logins.*] section has an item rule for the item"
		}
	}
	l := cfg.Logins[sections[0]]
	if l.Store != from {
		return loginSel{}, "the item came from another store than its section's"
	}
	row, ok := l.RowFor(strings.ToLower(meta.ID), client)
	if !ok || !slices.Contains(row.Clients, client) {
		return loginSel{}, "the rule of the item does not name the client"
	}
	clients, rule := row.Clients, row.Rule
	if rule.Ask != config.AskAlways && rule.Ask != config.AskWindow {
		return loginSel{}, "the rule of the item is not always or window"
	}
	if !slices.ContainsFunc(meta.URIs, func(u store.LoginURI) bool { return loginmatch.Match(page, u.URI, u.Match) }) {
		return loginSel{}, "no URI of the item matches the page"
	}
	if meta.Reprompt {
		rule.Ask = config.AskAlways
	}
	return loginSel{section: sections[0], clients: clients, rule: rule, access: row.Access, meta: meta}, ""
}

// loginStores returns the names of the stores of the sections, once each,
// in the order of the sections.
func loginStores(cfg *config.Broker, sections []string) []string {
	var names []string
	for _, s := range sections {
		if n := cfg.Logins[s].Store; !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names
}

// fetchLogin gets the login item from the stores of the sections. Its
// password and seed are in rq.values, so they are cleared on every path;
// the caller clears the returned login as soon as it can. On a failure it
// has answered the request, and ok is false.
//
// Unless forceSync is set, it reads the item as bw has it since its last
// sync, with no "bw sync": the one sync of a request comes after the tap
// (fetchApproved), where the item is checked again. Only when bw does
// not have the item, or has it in the trash, archived, not as a login or
// with no password, does it sync and look once more: bw's copy may be
// older than the item. synced reports whether the login came after a
// sync.
//
// A store that cannot find the item (bw exits with an error) is skipped
// for the next store; any other error ends the request.
func (rq *request) fetchLogin(ctx context.Context, cfg *config.Broker, sections []string, item string, sub audit.Subject, forceSync bool) (l store.Login, from string, synced, ok bool) {
	var lastErr error
	for _, name := range loginStores(cfg, sections) {
		ls, isLS := rq.s.stores[name].(store.LoginStore)
		if !isLS {
			continue
		}
		if ctx.Err() != nil {
			rq.recordDenied(sub, audit.CauseCancelled, "", false)
			rq.answer(http.StatusForbidden)
			return store.Login{}, "", false, false
		}
		var err error
		synced = forceSync
		if !forceSync {
			fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
			l, err = ls.FetchLoginNoSync(fctx, item)
			cancel()
		}
		if forceSync || (err != nil && ctx.Err() == nil && (notInStore(err) || itemRefused(err))) {
			l.Clear()
			synced = true
			fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
			l, err = ls.FetchLogin(fctx, item)
			cancel()
		}
		if err == nil {
			rq.values = append(rq.values, l.Password, l.TOTP)
			return l, name, synced, true
		}
		l.Clear()
		switch {
		case ctx.Err() != nil:
			rq.recordDenied(sub, audit.CauseCancelled, "", false)
			rq.answer(http.StatusForbidden)
			return store.Login{}, "", false, false
		case notInStore(err):
			lastErr = err
			continue
		case itemRefused(err):
			rq.refuseLogin(sub, "the item is in the trash, archived, not a login, or has no password")
			return store.Login{}, "", false, false
		}
		rq.s.log.Warn("broker: a store failed; the request is denied",
			slog.String("client", rq.client), slog.String("store", name), slog.String("error", errorText(err)))
		if errors.Is(err, store.ErrRateLimited) {
			rq.s.rateLimited(name)
		}
		rq.recordDenied(sub, audit.CauseError, audit.CodeStoreFailed, false)
		rq.answer(http.StatusServiceUnavailable)
		return store.Login{}, "", false, false
	}
	if lastErr != nil {
		rq.s.log.Warn("broker: no store has the login item, or it failed; the request is denied",
			slog.String("client", rq.client), slog.String("error", errorText(lastErr)))
	}
	rq.refuseLogin(sub, "no store has the item")
	return store.Login{}, "", false, false
}

// itemRefused reports whether err of a fetch of a login says that the
// item is in the trash, archived, not a login, or has no password.
func itemRefused(err error) bool {
	return errors.Is(err, store.ErrTrashed) || errors.Is(err, store.ErrArchived) ||
		errors.Is(err, store.ErrNotLogin) || errors.Is(err, store.ErrNoValue)
}

// notInStore reports whether err of a fetch of a login may mean that the
// store does not have the item: bw exits with an error. A logged out or
// locked store is a failure of the store.
func notInStore(err error) bool {
	return errors.Is(err, store.ErrFailed) && !errors.Is(err, store.ErrLoggedOut) && !errors.Is(err, store.ErrLocked)
}

// refuseLogin denies a request for a login that a check refused. The
// journal gets a fixed reason, never the URL or the item name.
func (rq *request) refuseLogin(sub audit.Subject, reason string) {
	rq.s.log.Info("broker: a request for a website login is denied: "+reason,
		slog.String("client", rq.client))
	rq.deny(sub, audit.CauseNotAllowed, "", http.StatusForbidden)
}

// loginInput reads the page and the item of a request: the URL must be an
// https page that loginmatch accepts, and the item an item ID in lower
// case. On a failure the request is denied.
func (rq *request) loginInput(url, item string) (loginmatch.Page, string, bool) {
	page, err := loginmatch.ParsePage(url)
	if err != nil || !itemIDPattern.MatchString(item) {
		rq.releaseBody()
		rq.s.log.Info("broker: a request for a website login is denied: the page URL or the item ID is not valid",
			slog.String("client", rq.client))
		rq.deny(audit.Subject{}, audit.CauseNotAllowed, "", http.StatusForbidden)
		return loginmatch.Page{}, "", false
	}
	return page, strings.ToLower(item), true
}

// loginScope returns the request of the core for a login.
func loginScope(sel loginSel, origin string) *approval.LoginScope {
	return &approval.LoginScope{
		Section: sel.section, Item: strings.ToLower(sel.meta.ID), Name: sel.meta.Name, Username: sel.meta.Username,
		Origin: origin, Clients: sel.clients, Rule: sel.rule, Access: sel.access,
	}
}

// loginAllowed counts a request for a login or a login pre-approval
// toward the client's limit (LoginRequestRate). Over the limit, the
// request is answered, and it returns false.
func (rq *request) loginAllowed() bool {
	if rq.s.allowLoginRequest(rq.client) {
		return true
	}
	rq.s.log.Info("broker: a request for a website login is denied: the client asks too often; wait a minute",
		slog.String("client", rq.client))
	rq.recordDenied(audit.Subject{}, audit.CauseLimit, "", true)
	rq.answer(http.StatusTooManyRequests)
	return false
}

// checkedLogin fetches the item, checks it, and clears its secrets at
// once: the secrets must not sit in memory while the person decides. It
// returns only what the item says about itself. On a failure the request
// is answered.
func (rq *request) checkedLogin(ctx context.Context, page loginmatch.Page, item string) (loginSel, bool) {
	cfg := rq.v.cfg
	sections := candidateSections(cfg, rq.client)
	rq.failCode = audit.CodeStoreFailed
	check := func(forceSync bool) (loginSel, string, bool, bool) {
		l, from, synced, ok := rq.fetchLogin(ctx, cfg, sections, item, audit.Subject{}, forceSync)
		if !ok {
			return loginSel{}, "", false, false
		}
		meta := l.LoginItem
		l.Clear()
		if !strings.EqualFold(meta.ID, item) {
			return loginSel{}, "the store answered with another item", synced, true
		}
		sel, reason := checkLoginItem(cfg, rq.client, page, meta, from)
		if reason == "" && !slices.Contains(sections, sel.section) {
			reason = "the section is not one of the client's"
		}
		return sel, reason, synced, true
	}
	sel, reason, synced, ok := check(false)
	if ok && reason != "" && !synced {
		// bw's own copy may be older than the item, such as before a URI
		// or the collection was added: sync once, and check again.
		sel, reason, _, ok = check(true)
	}
	if !ok {
		return loginSel{}, false
	}
	if reason != "" {
		rq.refuseLogin(audit.Subject{}, reason)
		return loginSel{}, false
	}
	return sel, true
}

// logins answers a request for a login: username and password (DESIGN.md
// section 21.3).
func (rq *request) logins(ctx context.Context, r *http.Request) {
	req, err := transport.ReadJSON[api.LoginRequest](rq.w, r)
	if err != nil {
		rq.deniedBody()
		return
	}
	if len(r.Header.Values(api.GrantTokenHeader)) > 0 {
		// Standing grants for logins are not built (DESIGN.md section 21.7).
		rq.releaseBody()
		rq.refuseLogin(audit.Subject{}, "a grant token is not used for logins")
		return
	}
	noTap := false
	if v := r.Header.Values(api.NoTapHeader); len(v) > 0 {
		if len(v) != 1 || v[0] != api.NoTapValue {
			rq.releaseBody()
			rq.refuseLogin(audit.Subject{}, "the no-tap header is not valid")
			return
		}
		noTap = true
	}
	page, item, ok := rq.loginInput(req.URL, req.Item)
	if !ok {
		return
	}
	rq.releaseBody()
	if !rq.loginAllowed() {
		return
	}
	origin := page.Origin()
	if rem, has := rq.s.rememberedFor(rq.client, item, origin); has {
		rq.loginRemembered(ctx, page, item, rem, noTap)
		return
	}
	if noTap && !rq.core.LoginGranted(rq.client, item) {
		// No remembered login and no window grant covers the login: deny
		// at once, with no run of the store. A pre-approval whose
		// remembered login is gone (a reload that changed [logins.*])
		// is not used with the no-tap header; a login without the header
		// can still use it (DESIGN.md section 21.7). The section of the
		// item is not known without the store, so the entry names no
		// item, as for the other checks before the store.
		rq.s.log.Info("broker: a request for a website login with no tap is denied: no pre-approval and no window grant covers it",
			slog.String("client", rq.client))
		rq.recordDenied(audit.Subject{}, audit.CauseNoTap, "", true)
		rq.answer(statusFor(audit.CauseNoTap))
		return
	}
	sel, ok := rq.checkedLogin(ctx, page, item)
	if !ok {
		return
	}
	rq.pre = audit.Subject{Logins: sel.section, Item: item, Origin: origin}
	res, rc, ok := rq.decide(ctx, &approval.Request{
		Client: rq.client, Kind: audit.KindWebLogin, Login: loginScope(sel, origin), NoTap: noTap,
	})
	if !ok {
		return
	}
	if id := res.UsedGrantID(); id != "" {
		// A pre-approval that was made while this request was checked:
		// its remembered login is not used, so it goes now.
		rq.s.forgetLogin(id)
	}
	res.StartGrants()
	rq.decided = res.Config()
	// The password is fetched again after the tap, with the one
	// "bw sync" of the request: it was cleared during the wait, and the
	// item may have changed during it, which can be minutes.
	if !rc.valid() {
		rq.fail(audit.CodeStoreFailed)
		return
	}
	if ctx.Err() != nil {
		rq.cancelled()
		return
	}
	rq.failCode = audit.CodeStoreFailed
	l, from, ok := rq.fetchApproved(ctx, item)
	if !ok {
		return
	}
	defer l.Clear()
	rq.handOutLogin(ctx, rc, page, item, sel, l, from)
}

// loginRemembered answers a request for a login that a login
// pre-approval may cover: the broker keeps the login of that
// pre-approval (remembered.go). It runs every check of a login against
// the config of now, with the item as the broker fetched it at the tap,
// and then asks the core. When the core allows the request by the
// pre-approval, the remembered login is the answer, and no store runs.
// When something else allowed it (a tap, a window grant), the item is
// fetched as after any tap, with the one "bw sync" of the request.
func (rq *request) loginRemembered(ctx context.Context, page loginmatch.Page, item string, rem rememberedMeta, noTap bool) {
	cfg := rq.v.cfg
	origin := page.Origin()
	sel, reason := checkLoginItem(cfg, rq.client, page, rem.sel.meta, rem.from)
	if reason == "" && (!slices.Contains(candidateSections(cfg, rq.client), sel.section) || !sameSel(sel, rem.sel)) {
		reason = "the config changed after the pre-approval"
	}
	if reason != "" {
		// The remembered login can no longer pass the checks: it goes now,
		// not at the end of its grant.
		rq.s.forgetLoginsFor(rq.client, item, origin)
		rq.refuseLogin(audit.Subject{Logins: rem.sel.section, Item: item, Origin: origin}, reason)
		return
	}
	rq.pre = audit.Subject{Logins: sel.section, Item: item, Origin: origin}
	res, rc, ok := rq.decide(ctx, &approval.Request{
		Client: rq.client, Kind: audit.KindWebLogin, Login: loginScope(sel, origin), NoTap: noTap,
	})
	if !ok {
		return
	}
	// The remembered login is taken first, before any path below can
	// return: its use is spent, and it is cleared when this request ends,
	// on every path.
	var kept store.Login
	took := false
	if id := res.UsedGrantID(); id != "" {
		kept, took = rq.s.takeLogin(id, rq.client, item, origin)
	}
	defer kept.Clear()
	if took {
		rq.values = append(rq.values, kept.Password)
	}
	res.StartGrants()
	rq.decided = res.Config()
	if !rc.valid() {
		rq.fail(audit.CodeStoreFailed)
		return
	}
	if ctx.Err() != nil {
		rq.cancelled()
		return
	}
	rq.failCode = audit.CodeStoreFailed
	l, from := kept, rem.from
	if !took {
		l, from, ok = rq.fetchApproved(ctx, item)
		if !ok {
			return
		}
		defer l.Clear()
	}
	rq.handOutLogin(ctx, rc, page, item, sel, l, from)
}

// sameSel reports whether two checks of the same item found the same
// section, clients and rule.
func sameSel(a, b loginSel) bool {
	return a.section == b.section && slices.Equal(a.clients, b.clients) && reflect.DeepEqual(a.rule, b.rule) &&
		a.access == b.access
}

// sameLogin checks the login l, which came from the store from, against
// the config of now, and against sel, what the checks found before the
// tap. It reports false when something changed.
func (rq *request) sameLogin(page loginmatch.Page, item string, sel loginSel, l store.Login, from string) bool {
	again, reason := checkLoginItem(rq.s.view().cfg, rq.client, page, l.LoginItem, from)
	return reason == "" && again.section == sel.section && l.Username == sel.meta.Username &&
		l.Name == sel.meta.Name && l.Reprompt == sel.meta.Reprompt && reflect.DeepEqual(again.rule, sel.rule) &&
		again.access == sel.access &&
		strings.EqualFold(l.ID, item)
}

// handOutLogin checks the approved login l once more against the config
// of now, and hands out its username and password. On a failure the
// request is answered.
func (rq *request) handOutLogin(ctx context.Context, rc receipt, page loginmatch.Page, item string, sel loginSel, l store.Login, from string) {
	if ok, answered := rq.loginStillSame(page, item, sel, l, from, func() {}); !ok {
		if answered {
			return // the reload check has written the one denied entry
		}
		rq.s.log.Warn("broker: the login item changed while the request waited; the request is denied",
			slog.String("request_id", rq.sub.RequestID), slog.String("client", rq.client))
		rq.ended = true
		_, _ = rq.s.append(audit.Denied{Subject: rq.sub, Cause: audit.CauseNotAllowed})
		rq.answer(http.StatusForbidden)
		return
	}
	ans := api.LoginAnswer{Username: l.Username, Password: l.Password.Bytes()}
	body, err := ans.Encode()
	defer clear(body)
	if err != nil {
		rq.s.log.Warn("broker: a login value is longer than the broker hands out; the request is denied",
			slog.String("request_id", rq.sub.RequestID))
		rq.fail(audit.CodeStoreFailed)
		return
	}
	if ctx.Err() != nil {
		rq.cancelled()
		return
	}
	if !rq.handOut(rc, audit.SecretSent{Subject: rq.sub}) {
		return
	}
	// One TOTP code may follow this login.
	rq.s.addTicket(loginTicket{client: rq.client, item: item, origin: page.Origin(), pauses: rq.pauses})
	if rq.paused() { // while it waited for the lock of the tickets
		rq.denyPaused()
		return
	}
	rq.answered = true
	if err := transport.WriteJSONBody(rq.w, http.StatusOK, body); err != nil {
		rq.s.log.Warn("broker: cannot write the answer; the client may not have it",
			slog.String("request_id", rq.sub.RequestID), slog.String("client", rq.client))
	}
}

// fetchApproved gets the item of an approved request again, after
// "bw sync": this is the one sync of the request. The stores are those of
// the current config's sections. On a failure the request has its end
// entries and its answer.
func (rq *request) fetchApproved(ctx context.Context, item string) (store.Login, string, bool) {
	cfg := rq.s.view().cfg
	for _, name := range loginStores(cfg, candidateSections(cfg, rq.client)) {
		ls, isLS := rq.s.stores[name].(store.LoginStore)
		if !isLS {
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		l, err := ls.FetchLogin(fctx, item)
		cancel()
		if err == nil {
			rq.values = append(rq.values, l.Password, l.TOTP)
			return l, name, true
		}
		l.Clear()
		if ctx.Err() != nil {
			rq.cancelled()
			return store.Login{}, "", false
		}
		if notInStore(err) {
			continue // not in this store
		}
		rq.s.log.Warn("broker: a store failed; the request is denied",
			slog.String("request_id", rq.sub.RequestID), slog.String("store", name), slog.String("error", errorText(err)))
		if errors.Is(err, store.ErrRateLimited) {
			rq.s.rateLimited(name)
		}
		rq.fail(audit.CodeStoreFailed)
		return store.Login{}, "", false
	}
	rq.fail(audit.CodeStoreFailed)
	return store.Login{}, "", false
}

// loginStillSame runs sameLogin and then stillAllowedLogin. ok is false
// when either fails. answered is true when the reload check denied the
// request: it has written the one denied entry and answered, so the
// caller must not write a second entry (#220). When ok is false and
// answered is false, the caller writes the entry and answers.
func (rq *request) loginStillSame(page loginmatch.Page, item string, sel loginSel, l store.Login, from string, beforeDeny func()) (ok, answered bool) {
	if !rq.sameLogin(page, item, sel, l, from) {
		return false, false
	}
	return rq.stillAllowedLogin(sel, item, beforeDeny)
}

// stillAllowedLogin checks, after the tap, that a reload did not take away
// what the request uses: the client and its pin, and the rule of the item.
// When a reload took the client or its pin away, it runs beforeDeny, then
// denies the request and answers, and answered is true. When only the
// rule changed, ok and answered are both false: the caller denies.
func (rq *request) stillAllowedLogin(sel loginSel, item string, beforeDeny func()) (ok, answered bool) {
	if !rq.allowedNow(rq.decided, nil, "", nil) {
		beforeDeny()
		rq.denyReloaded()
		return false, true
	}
	l, found := rq.s.view().cfg.Logins[sel.section]
	if !found {
		return false, false
	}
	row, found := l.RowFor(item, rq.client)
	rule := row.Rule
	if sel.meta.Reprompt {
		rule.Ask = config.AskAlways // as in checkLoginItem
	}
	return found && slices.Equal(row.Clients, sel.clients) && slices.Contains(row.Clients, rq.client) &&
		reflect.DeepEqual(rule, sel.rule) && row.Access == sel.access, false
}

// listLogins answers a request for the list of logins of a page. It needs
// no tap, so it never holds a password, and it is limited per client.
func (rq *request) listLogins(ctx context.Context, r *http.Request) {
	req, err := transport.ReadJSON[api.ListLoginsRequest](rq.w, r)
	if err != nil {
		return // ReadJSON has answered
	}
	rq.releaseBody()
	// refuse writes the one entry of a refused list, limited per minute so
	// that a client cannot fill the disk with them, then answers.
	refuse := func(cause audit.ListCause, origin string, status int) {
		if rq.s.refusedAllowed(rq.client) {
			if _, err := rq.s.append(audit.LoginList{Client: rq.client, Origin: origin, Cause: cause}); err != nil {
				status = http.StatusServiceUnavailable
			}
		}
		rq.answer(status)
	}
	page, err := loginmatch.ParsePage(req.URL)
	if err != nil {
		rq.s.log.Info("broker: a request for a list of logins is denied: the page URL is not valid",
			slog.String("client", rq.client))
		refuse(audit.ListBadURL, "", http.StatusForbidden)
		return
	}
	if !rq.s.allowList(rq.client) {
		rq.s.log.Info("broker: a request for a list of logins is denied: the client asks too often; wait a minute",
			slog.String("client", rq.client))
		refuse(audit.ListLimited, page.Origin(), http.StatusTooManyRequests)
		return
	}
	cfg := rq.v.cfg
	var entries []api.LoginEntry
	counts := make(map[string]int)
	for _, name := range candidateSections(cfg, rq.client) {
		l := cfg.Logins[name]
		ls, isLS := rq.s.stores[l.Store].(store.LoginStore)
		if !isLS {
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		items, err := ls.ListLogins(fctx, l.Collection)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				refuse(audit.ListCancelled, page.Origin(), http.StatusForbidden)
				return
			}
			rq.s.log.Warn("broker: a store failed; the list of logins is denied",
				slog.String("client", rq.client), slog.String("store", l.Store), slog.String("error", errorText(err)))
			if errors.Is(err, store.ErrRateLimited) {
				rq.s.rateLimited(l.Store)
			}
			refuse(audit.ListStore, page.Origin(), http.StatusServiceUnavailable)
			return
		}
		counts[name] = 0
		for _, it := range items {
			sel, reason := checkLoginItem(cfg, rq.client, page, it, l.Store)
			if reason != "" || sel.section != name {
				continue
			}
			entries = append(entries, api.LoginEntry{Logins: name, ID: strings.ToLower(it.ID), Name: it.Name, Username: it.Username})
			counts[name]++
		}
	}
	if len(entries) > api.MaxLoginEntries {
		refuse(audit.ListStore, page.Origin(), http.StatusServiceUnavailable)
		return
	}
	if rq.paused() {
		refuse(audit.ListPaused, page.Origin(), statusFor(audit.CausePaused))
		return
	}
	// The entries come before the answer; no entry, no list. A section
	// with no match gets an entry with a count of 0.
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		if _, err := rq.s.append(audit.LoginList{Client: rq.client, Logins: name, Origin: page.Origin(), Count: counts[name]}); err != nil {
			rq.answer(http.StatusServiceUnavailable)
			return
		}
	}
	if rq.paused() { // while the entries were written
		refuse(audit.ListPaused, page.Origin(), statusFor(audit.CausePaused))
		return
	}
	rq.answerJSON(api.ListLoginsAnswer{Logins: entries})
}

// loginTOTP answers a request for the current TOTP code of a login. The
// seed never leaves the broker (DESIGN.md section 21.3).
func (rq *request) loginTOTP(ctx context.Context, r *http.Request) {
	req, err := transport.ReadJSON[api.TOTPRequest](rq.w, r)
	if err != nil {
		return
	}
	rq.releaseBody()
	deny := func(cause audit.TOTPCause, status int, sub audit.Subject) {
		ev := audit.LoginTOTP{Client: rq.client, Logins: sub.Logins, Item: sub.Item, Origin: sub.Origin, Cause: cause}
		if _, err := rq.s.append(ev); err != nil {
			status = http.StatusServiceUnavailable
		}
		rq.answer(status)
	}
	page, item, ok := func() (loginmatch.Page, string, bool) {
		p, err := loginmatch.ParsePage(req.URL)
		if err != nil || !itemIDPattern.MatchString(req.Item) {
			return p, "", false
		}
		return p, strings.ToLower(req.Item), true
	}()
	if !ok {
		// A bad request needs no ticket: it shares the cap of the requests
		// with no ticket, so a loop cannot fill the audit log.
		if !rq.s.allowNoTicket(rq.client) {
			rq.answer(http.StatusTooManyRequests)
			return
		}
		deny(audit.TOTPBadItem, http.StatusForbidden, audit.Subject{})
		return
	}
	origin := page.Origin()
	ticket := loginTicket{client: rq.client, item: item, origin: origin, pauses: rq.pauses}
	// Cheap check first: no ticket and no window grant, no fetch.
	if !rq.s.hasTicket(ticket) && !rq.core.LoginGranted(rq.client, item) {
		if !rq.s.allowNoTicket(rq.client) {
			// Limited: no entry, as for other refused requests over the cap.
			rq.s.log.Info("broker: a request for a TOTP code is denied: the client asks too often without a login; wait a minute",
				slog.String("client", rq.client))
			rq.answer(http.StatusTooManyRequests)
			return
		}
		deny(audit.TOTPNoGrant, http.StatusForbidden, audit.Subject{Logins: "", Item: item, Origin: origin})
		return
	}
	cfg := rq.v.cfg
	sections := candidateSections(cfg, rq.client)
	rq.failCode = ""
	l, from, kind := rq.fetchLoginForTOTP(ctx, cfg, sections, item)
	switch kind {
	case totpFetchStore:
		deny(audit.TOTPStoreFail, http.StatusServiceUnavailable, audit.Subject{})
		return
	case totpFetchRefused:
		deny(audit.TOTPBadItem, http.StatusForbidden, audit.Subject{})
		return
	}
	defer l.Clear()
	sel, reason := checkLoginItem(cfg, rq.client, page, l.LoginItem, from)
	sub := audit.Subject{Logins: sel.section, Item: item, Origin: origin}
	if reason != "" || !strings.EqualFold(l.ID, item) {
		rq.s.log.Info("broker: a request for a TOTP code is denied: "+reason, slog.String("client", rq.client))
		deny(audit.TOTPBadItem, http.StatusForbidden, audit.Subject{})
		return
	}
	if len(l.TOTP.Bytes()) == 0 {
		rq.s.log.Info("broker: the login item has no TOTP seed; ask for a code only for an item that has one",
			slog.String("client", rq.client))
		deny(audit.TOTPNoSeed, http.StatusForbidden, sub)
		return
	}
	key, err := totp.Parse(l.TOTP.Bytes())
	if err != nil {
		rq.s.log.Warn("broker: the TOTP seed of a login item is not in a form nodkey knows; see DESIGN.md section 21.5",
			slog.String("client", rq.client))
		deny(audit.TOTPBadSeed, http.StatusForbidden, sub)
		return
	}
	defer key.Clear()
	if rq.paused() { // the pause ended the grants, so say this first
		deny(audit.TOTPPaused, statusFor(audit.CausePaused), sub)
		return
	}
	// A window grant covers codes while the rule is a window rule and the
	// item has no re-prompt; else a ticket of an approved login is needed.
	byGrant := sel.rule.Ask == config.AskWindow && !sel.meta.Reprompt && rq.core.LoginGranted(rq.client, item)
	if !byGrant && !rq.s.takeTicket(ticket) {
		deny(audit.TOTPNoGrant, http.StatusForbidden, sub)
		return
	}
	code, err := key.Code(rq.s.nowTime())
	if err != nil {
		deny(audit.TOTPBadSeed, http.StatusForbidden, sub)
		return
	}
	ev := audit.LoginTOTP{Client: rq.client, Logins: sub.Logins, Item: item, Origin: origin, Allowed: true}
	if _, err := rq.s.append(ev); err != nil {
		rq.answer(http.StatusServiceUnavailable)
		return
	}
	if rq.paused() { // while the entry was written
		deny(audit.TOTPPaused, statusFor(audit.CausePaused), sub)
		return
	}
	rq.answerJSON(struct {
		Code string `json:"code"`
	}{Code: code})
}

// totpFetch says how fetchLoginForTOTP ended.
type totpFetch int

const (
	totpFetched      totpFetch = iota // the login is returned
	totpFetchRefused                  // no store has the item, or it was cancelled
	totpFetchStore                    // a store failed
)

// fetchLoginForTOTP is fetchLogin for a request that has no audit subject
// of the core: it does not answer; it says how the fetch ended.
func (rq *request) fetchLoginForTOTP(ctx context.Context, cfg *config.Broker, sections []string, item string) (store.Login, string, totpFetch) {
	for _, name := range loginStores(cfg, sections) {
		ls, isLS := rq.s.stores[name].(store.LoginStore)
		if !isLS {
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		l, err := ls.FetchLogin(fctx, item)
		cancel()
		if err == nil {
			rq.values = append(rq.values, l.Password, l.TOTP)
			return l, name, totpFetched
		}
		l.Clear()
		if ctx.Err() == nil && errors.Is(err, store.ErrFailed) && !errors.Is(err, store.ErrLoggedOut) && !errors.Is(err, store.ErrLocked) {
			continue
		}
		rq.s.log.Warn("broker: a store failed or refused the item; the request for a TOTP code is denied",
			slog.String("client", rq.client), slog.String("store", name), slog.String("error", errorText(err)))
		if errors.Is(err, store.ErrRateLimited) {
			rq.s.rateLimited(name)
		}
		if ctx.Err() != nil || errors.Is(err, store.ErrTrashed) || errors.Is(err, store.ErrArchived) ||
			errors.Is(err, store.ErrNotLogin) || errors.Is(err, store.ErrNoValue) {
			return store.Login{}, "", totpFetchRefused
		}
		return store.Login{}, "", totpFetchStore
	}
	return store.Login{}, "", totpFetchRefused
}

// preapproveLogin answers a request for a one-use pre-approval of a login
// (DESIGN.md section 21.3): one login, in the 60 s after the tap. The
// item is checked as for a login, and its secrets are cleared at once.
// After the tap, the broker fetches the item again, checks it again, and
// keeps the login in memory for the one login that the pre-approval
// covers (remembered.go). Without that login, no grant starts.
func (rq *request) preapproveLogin(ctx context.Context, req *api.PreapproveRequest) {
	if req.Login == "" || req.URL == "" || len(req.Secrets) > 0 || req.Key != "" || req.User != "" ||
		len(req.Hosts) > 0 || req.From != "" || req.Until != "" || req.Uses != 1 || req.Windows != nil {
		rq.releaseBody()
		rq.s.log.Info("broker: a request for a login pre-approval is denied: it must give a login, a URL and one use, and nothing else",
			slog.String("client", rq.client))
		rq.deny(audit.Subject{}, audit.CauseNotAllowed, "", http.StatusForbidden)
		return
	}
	cl := approval.Claim{Reason: freeText(req.Reason, maxReasonRunes)}
	page, item, ok := rq.loginInput(req.URL, req.Login)
	if !ok {
		return
	}
	rq.releaseBody()
	if !rq.loginAllowed() {
		return
	}
	sel, ok := rq.checkedLogin(ctx, page, item)
	if !ok {
		return
	}
	origin := page.Origin()
	rq.pre = audit.Subject{Logins: sel.section, Item: item, Origin: origin, Reason: cl.Reason}
	res, rc, ok := rq.decide(ctx, &approval.Request{
		Client: rq.client, Kind: audit.KindPreapprove, Uses: 1, Login: loginScope(sel, origin), Claim: cl,
	})
	if !ok {
		return
	}
	if !rc.valid() {
		rq.fail(audit.CodeStoreFailed)
		return
	}
	rq.decided = res.Config()
	if ctx.Err() != nil {
		rq.cancelled()
		return
	}
	// The item as it is now: the person may have taken long to tap. This
	// is the one fetch of the login; the login itself runs no store.
	rq.failCode = audit.CodeStoreFailed
	l, from, ok := rq.fetchApproved(ctx, item)
	if !ok {
		return
	}
	defer l.Clear()
	// The core ends the grant LoginPreapproveTime after the tap, on its
	// monotonic clock; the remembered login ends no later than that. The
	// time since the tap includes the fetch.
	end := rq.s.nowTime().Add(approval.LoginPreapproveTime - res.SinceTap())
	// Clear the copy of the request before any answer, as below.
	if ok, answered := rq.loginStillSame(page, item, sel, l, from, l.Clear); !ok {
		l.Clear()
		if answered {
			return // the reload check has written the one denied entry
		}
		rq.s.log.Warn("broker: the login item changed while the request waited; the pre-approval is denied",
			slog.String("request_id", rq.sub.RequestID), slog.String("client", rq.client))
		rq.ended = true
		_, _ = rq.s.append(audit.Denied{Subject: rq.sub, Cause: audit.CauseNotAllowed})
		rq.answer(http.StatusForbidden)
		return
	}
	sel.meta = l.LoginItem // the item as the login will see it
	rem := rememberedLogin{client: rq.client, item: item, origin: origin, from: from, sel: sel, end: end}
	why := rq.s.remember(res.GrantID, rem, l)
	// remember keeps its own copy. Clear this one now, before the answer
	// goes out, not after it: once the client has the answer, the broker
	// holds only the copy that the login uses or that its end clears.
	l.Clear()
	if why != "" {
		rq.s.log.Warn("broker: the login of a pre-approval cannot be kept, so the pre-approval is denied: "+string(why),
			slog.String("request_id", rq.sub.RequestID), slog.String("client", rq.client))
		if why == keptNothingStop {
			// As for any request that the stop meets after the tap.
			rq.fail(audit.CodeApproverFailed)
			return
		}
		rq.ended = true
		_, _ = rq.s.append(audit.Denied{Subject: rq.sub, Cause: audit.CauseLimit})
		rq.answer(statusFor(audit.CauseLimit))
		return
	}
	if !rq.startedGrant(ctx, res, false, grantkey.Token{}) {
		rq.s.forgetLogin(res.GrantID)
	}
}
