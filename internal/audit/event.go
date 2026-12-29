package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"sealtap.dev/sealtap/internal/version"
)

// Event is the content of one audit entry: what happened. The events are
// the types of this package that have the Event methods, and no others:
// Append refuses any other type, also a type of another package that
// embeds an event to get its methods. So an entry can never hold a field
// that is not listed here, such as a secret value, a signature, or the
// data that was signed (DESIGN.md section 9).
//
// Pass an event as a value, such as audit.Signed{...}, not as a pointer.
type Event interface {
	// eventName returns the value of the entry's "event" field.
	eventName() string
	// validate checks the fields. Append refuses an event that fails.
	validate() error
}

// Kind says what a request asks for.
type Kind string

// The kinds of request (DESIGN.md sections 5, 6 and 13).
const (
	KindSecrets  Kind = "secrets"   // sealtap run: secrets for one command
	KindSSHLogin Kind = "ssh_login" // sealtap ssh-agent: one SSH signature
	KindSSHGrant Kind = "ssh_grant" // sealtap ssh-grant: a pre-approval for listed hosts
	// KindPreapprove is sealtap preapprove: a scheduled grant for later
	// (DESIGN.md section 8).
	KindPreapprove Kind = "preapprove"
	// KindStanding is sealtap preapprove with daily or weekly windows: a
	// standing grant (DESIGN.md section 8).
	KindStanding Kind = "standing"
	// KindWebLogin is a website login: a username and a password from a
	// Bitwarden collection (DESIGN.md section 21).
	KindWebLogin Kind = "web_login"
	// KindPair is a new client that asks to be paired (DESIGN.md section
	// 10, "Pairing a new client"). Its client is not in the config yet.
	KindPair Kind = "pair"
)

// Answer is the button the approver pressed.
type Answer string

// The answers (DESIGN.md section 7).
const (
	AnswerApproveOnce   Answer = "approve_once"
	AnswerApproveWindow Answer = "approve_window"
	AnswerDeny          Answer = "deny"
	// AnswerRevoke is the Revoke button of a scheduled grant. It never
	// has a decision entry: its result is a grant_ended entry with cause
	// revoked.
	AnswerRevoke Answer = "revoke"
	// AnswerRenew is the Renew button of the warning before the end of a
	// standing grant (DESIGN.md section 8). Its decision entry has the
	// Subject of the new grant, and RenewOf names the old one.
	AnswerRenew Answer = "renew"
)

// Via says what allowed a request without a tap.
type Via string

// What can allow a request without a tap (DESIGN.md sections 8 and 12).
const (
	ViaGrant     Via = "grant"      // a grant from an "Approve N min" tap or from sealtap ssh-grant
	ViaNeverRule Via = "never_rule" // a rule with ask = "never"
	ViaScheduled Via = "scheduled"  // a scheduled grant from sealtap preapprove
	ViaStanding  Via = "standing"   // a standing grant from sealtap preapprove with windows
)

// Cause says why a request was denied.
type Cause string

// The causes of a deny.
const (
	CauseApprover   Cause = "approver"    // the approver pressed Deny
	CauseExpired    Cause = "expired"     // no answer in time
	CauseCancelled  Cause = "cancelled"   // the client hung up
	CauseNotAllowed Cause = "not_allowed" // a check failed: an unknown name, a name this client may not use, bad input
	CauseLimit      Cause = "limit"       // a limit per client, the queue, the pause after a Deny, or a limit of the approver itself (DESIGN.md section 8)
	CauseError      Cause = "error"       // a failure; an error entry says which
	// CauseConfigChanged: a reload changed the approvers of a row of the
	// request while it waited (DESIGN.md section 14, "Reload").
	CauseConfigChanged Cause = "config_changed"
	// CauseNoTap: the client asked for no tap (api.NoTapHeader), and no
	// grant or pre-approval covered the request (DESIGN.md section 21.10).
	CauseNoTap Cause = "no_tap"
	// CausePaused: an approver paused the broker (DESIGN.md section 8, "The
	// pause").
	CausePaused Cause = "paused"
)

// EndCause says why a scheduled grant ended (DESIGN.md section 8).
type EndCause string

// The causes of a grant_ended entry.
const (
	EndUsedUp    EndCause = "used_up"   // the last use was taken
	EndEnded     EndCause = "ended"     // the end time came
	EndCancelled EndCause = "cancelled" // the client cancelled it
	EndDenied    EndCause = "denied"    // the person denied a later request for it
	EndStopped   EndCause = "stopped"   // the broker stopped
	EndRevoked   EndCause = "revoked"   // the person pressed Revoke
	EndAlarm     EndCause = "alarm"     // a standing grant met an old token or too many uses (DESIGN.md section 8)
	EndRenewed   EndCause = "renewed"   // a standing grant was replaced by its renewal
	// EndConfig: a reload of the config took away what the grant allowed
	// (DESIGN.md section 14, "Reload").
	EndConfig EndCause = "config_changed"
)

// TapCause says why a button press did not count (DESIGN.md section 7).
// It tells a forged button apart from a person's second tap.
type TapCause string

// The causes of a foreign_tap entry.
const (
	TapOtherUser      TapCause = "other_user"      // not from the approver
	TapOtherChat      TapCause = "other_chat"      // not in the private chat with the approver
	TapInlineMessage  TapCause = "inline_message"  // on an inline message
	TapNoMessage      TapCause = "no_message"      // the press names no message, or one that Telegram no longer shows
	TapBadData        TapCause = "bad_data"        // the button data is not valid
	TapEditedMessage  TapCause = "edited_message"  // the message is not as the broker sent it: someone else changed it
	TapUnknownRequest TapCause = "unknown_request" // no request waits for an answer on it: a late or second tap, or one from before a restart
	TapExpired        TapCause = "expired"         // its request has expired
	TapWrongMessage   TapCause = "wrong_message"   // not on the message of its request, such as a copy
	TapNotAllowed     TapCause = "not_allowed"     // its request does not offer this button
	TapRefused        TapCause = "refused"         // the approval core refused it for another reason
	// TapNotApprover: from an approver of the broker, but not one of the
	// approvers of the rows of the request ([access.*] approvers).
	TapNotApprover TapCause = "not_approver"
	// TapForwarded: on a forwarded copy of a message. The broker never
	// forwards its messages.
	TapForwarded TapCause = "forwarded_message"
	// TapBot: from a bot. A bot never approves.
	TapBot TapCause = "bot"
)

// Code says what failed. It is a fixed code, never an error message,
// because an error message can hold text from a store program or from the
// client.
type Code string

// The codes of a failure.
const (
	CodeStoreFailed    Code = "store_failed"    // a store program failed
	CodeSignFailed     Code = "sign_failed"     // signing failed
	CodeApproverFailed Code = "approver_failed" // the approver could not be asked or told, such as when Telegram is down
	CodePollConflict   Code = "poll_conflict"   // another program polls with the bot token (DESIGN.md section 7)
)

// Subject names one request. Each event about a request holds it, so an
// entry can be read on its own (DESIGN.md section 9).
//
// Command and Reason hold text from the client. RemoteUser is chosen by
// the client too, but it must match a strict pattern. Every other field
// holds checked data: the request ID that the broker made, and names from
// the broker's own config and known_hosts file. A name that failed the
// broker's checks is left out, so a denied request may have no names.
// ProjectSecret is the ID of a secret of a [project.*] section that a
// request named as SECTION/KEY (DESIGN.md section 14, "Projects").
type ProjectSecret struct {
	Name string `json:"name"` // SECTION/KEY
	ID   string `json:"id"`   // the secret's ID, in lower case
}

// AccessUse names the [access.*] block that gave the row of one name of
// a subject: a secret of Secrets, the key, or the logins section (DESIGN.md
// section 8, "Access blocks"). A name from a section in the old form has
// none.
type AccessUse struct {
	Name   string `json:"name"`   // a name of Secrets, the Key, or the Logins section
	Access string `json:"access"` // the name of the [access.*] block
}

type Subject struct {
	// RequestID is the request's random ID: 16 bytes in base64url without
	// padding (22 characters). It is required.
	RequestID string `json:"request_id,omitempty"`
	// Client is the client name from the config. The broker knows it from
	// the client's pinned TLS key. It is required.
	Client string `json:"client,omitempty"`
	// Kind says what the request asks for. It is required.
	Kind Kind `json:"kind,omitempty"`
	// Secrets are secret names from the config, for KindSecrets.
	Secrets []string `json:"secrets,omitempty"`
	// ProjectSecrets are the IDs of the names in Secrets of the form
	// SECTION/KEY: secrets of a [project.*] section.
	ProjectSecrets []ProjectSecret `json:"project_secrets,omitempty"`
	// Key is the key name from the config, for an SSH request.
	Key string `json:"key,omitempty"`
	// Hosts are host names from the broker's known_hosts file: the one host
	// of an SSH login, or the hosts of sealtap ssh-grant.
	Hosts []string `json:"hosts,omitempty"`
	// HostKey is the SHA256 fingerprint of the host key of an SSH login,
	// such as "SHA256:" and 43 base64 characters.
	HostKey string `json:"host_key,omitempty"`
	// RemoteUser is the remote user name of an SSH request. The client
	// chooses it; the broker checks it against the pattern of DESIGN.md
	// section 6.
	RemoteUser string `json:"remote_user,omitempty"`
	// Command is the claimed command line, cleaned and masked as in
	// DESIGN.md section 7. The client writes it; it is not checked.
	Command string `json:"command,omitempty"`
	// Reason is the claimed reason, cleaned and masked as in DESIGN.md
	// section 7. The client writes it; it is not checked.
	Reason string `json:"reason,omitempty"`
	// GrantID is the ID of a scheduled grant: in the entries of a
	// preapprove request that was approved, in grant_used for a use of it
	// and in grant_ended. The broker makes it: 16 random bytes in base64url
	// without padding.
	GrantID string `json:"grant_id,omitempty"`
	// Uses, NotBefore and NotAfter are the number of uses and the time
	// span that a KindPreapprove request asks for. The times are in UTC,
	// in RFC 3339 form, such as "2026-10-28T01:00:00Z".
	Uses      int    `json:"uses,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	// Windows are the windows of a KindStanding request, such as
	// "daily 03:00-05:00" or "mon,thu 03:00-05:00", in the broker's local
	// time. Uses is then the number of uses in each window.
	Windows []string `json:"windows,omitempty"`
	// Logins is the [logins.NAME] section of a website login, a login
	// pre-approval, or the list of logins.
	Logins string `json:"logins,omitempty"`
	// Item is the Bitwarden item ID (a UUID) of a website login. The
	// broker read it from its own store.
	Item string `json:"item,omitempty"`
	// Origin is the https origin of the page, as the client claimed it
	// (THREAT-MODEL.md T43). It holds no path, no user name and no
	// password.
	Origin string `json:"origin,omitempty"`
	// Access names the [access.*] block of each name above whose row came
	// from a block, in the order of the names.
	Access []AccessUse `json:"access,omitempty"`
	// Strong are the names above that the config marks as strong
	// (DESIGN.md section 8, "Strong keys"): the message had a warning, and
	// each approver tapped twice.
	Strong []string `json:"strong,omitempty"`
	// ClientPin is the pin of the key of a KindPair request.
	ClientPin string `json:"client_pin,omitempty"`
}

// IsPreapprove reports whether k is a request for a grant that sealtap
// preapprove makes: a scheduled grant or a standing grant.
func (k Kind) IsPreapprove() bool { return k == KindPreapprove || k == KindStanding }

// maxWindowEntries is the most windows in a standing request (api.MaxWindows).
const maxWindowEntries = 7

// BrokerStarted is the first entry of each broker run.
type BrokerStarted struct {
	// Version is the sealtap version, such as "1.2.0" or "dev".
	Version string `json:"version"`
}

// BrokerStopped is the last entry of a broker run that ends cleanly.
type BrokerStopped struct{}

// ResetCause says why no grant from before an entry may be rebuilt: the
// broker refused the log at start (DESIGN.md section 8, "Grants after a
// restart"), or the person ended every grant.
type ResetCause string

// The causes of a grants_reset entry.
const (
	ResetChain  ResetCause = "chain"  // the chain of the log does not verify
	ResetHead   ResetCause = "head"   // the log does not match the head file
	ResetClock  ResetCause = "clock"  // the wall clock is earlier than the last entry
	ResetFormat ResetCause = "format" // an entry does not decode
	// ResetBroken: a write to the log failed in the run before, so the log
	// may miss the end of a grant.
	ResetBroken ResetCause = "broken"
	// ResetRevoked: the person ended every grant ("Revoke all"). It is no
	// fault of the log.
	ResetRevoked ResetCause = "revoked"
)

// GrantsReset is a barrier: the broker refused to rebuild grants from the
// log, or the person ended every grant. A later rebuild reads only the entries after the last one, so the
// entries before it never make a grant again (DESIGN.md section 9).
type GrantsReset struct {
	// Cause says why.
	Cause ResetCause `json:"cause"`
}

// RequestsPaused records that an approver paused the broker with /pause:
// it ended every grant, and refuses every request until RequestsResumed,
// also after a restart (DESIGN.md section 8, "The pause"). The pause file
// is the pause, not this entry.
type RequestsPaused struct {
	// UserID is the Telegram user ID of the approver.
	UserID int64 `json:"user_id"`
}

// RequestsResumed records that the first approver ended the pause.
type RequestsResumed struct {
	// UserID is the Telegram user ID of the approver.
	UserID int64 `json:"user_id"`
}

// ConfigReloaded records a reload of the broker config that the broker
// took (DESIGN.md section 14, "Reload"). A refused reload has no entry:
// nothing changed.
type ConfigReloaded struct {
	// ConfigSHA256 is the SHA-256 of the new config file, in hex.
	ConfigSHA256 string `json:"config_sha256"`
	// GrantsEnded is how many grants the reload ended, of every kind. The
	// scheduled and standing ones among them also have a grant_ended
	// entry each, with cause config_changed.
	GrantsEnded int `json:"grants_ended"`
}

// Request records a new request, after the broker's checks.
type Request struct {
	Subject
	// Message is the exact message text the approver saw. Its claimed part
	// is built from text of the client, cleaned and masked as in DESIGN.md
	// section 7. It is empty when no message was sent: a grant or a "never
	// ask" rule allowed the request, or a check denied it first.
	Message string `json:"message,omitempty"`
}

// Decision records the approver's answer. It is on disk before the broker
// fetches a value or signs. It does not show that anything was handed out:
// the request is still denied if a later step fails, even the sync or the
// journal write of this entry. Only SecretSent and Signed show that.
type Decision struct {
	Subject
	// UserID is the Telegram user ID that answered.
	// With ntfy it is 0, and Channel says where the answer came from.
	UserID int64 `json:"user_id"`
	// Channel is "ntfy:" and the answer topic, for an answer through ntfy.
	// It is empty for Telegram.
	Channel string `json:"channel,omitempty"`
	// ChatID is the Telegram group chat ([access.*] request_chat_id) of
	// the message that the answer was on. It is 0 for a private chat.
	ChatID int64 `json:"chat_id,omitempty"`
	// Answer is the button that was pressed.
	Answer Answer `json:"answer"`
	// WindowMinutes is the length of the grant, for AnswerApproveWindow
	// only.
	WindowMinutes int `json:"window_minutes,omitempty"`
	// RenewOf is the ID of the standing grant that a renewal replaces, for
	// AnswerRenew only.
	RenewOf string `json:"renew_of,omitempty"`
	// MessageID names the message that was answered, as the approver
	// named it: for Telegram the chat and the message number, for ntfy
	// the message ID. For a request in parts, only the entry of part 1
	// has it. A rebuilt grant uses it for its Revoke button.
	MessageID string `json:"message_id,omitempty"`
	// TokenHash is the SHA-256 hash of the first token of a standing
	// grant, in hex, for an approved KindStanding request only. Never the
	// token itself.
	TokenHash string `json:"token_hash,omitempty"`
	// ScopeSHA256 is the SHA-256, in hex, of what the names of the grant
	// mean at the approval: the client's TLS key, the store items, the SSH
	// key and the host keys. It is set on an approval of a KindPreapprove
	// or KindStanding request and on a Renew. After a restart, only a grant
	// whose names mean the same opens again. It holds no secret value.
	ScopeSHA256 string `json:"scope_sha256,omitempty"`
	// Part and Parts are set for a request in parts (DESIGN.md section 7,
	// "Approvers of a block"): the part that the answer was on, from 1,
	// and the number of parts. The secrets are those of the part. Both
	// are 0 for a request in one part.
	Part  int `json:"part,omitempty"`
	Parts int `json:"parts,omitempty"`
	// RequiredApprovals and ApprovedBy are set on the approval of a
	// request, or of a part, that needs taps by more than one approver
	// ([access.*] required_approvals, DESIGN.md section 7, "N of M
	// approvals"): the number of approvals it needs, and the user ID of
	// every approver who approved, in order. UserID is then the last of
	// them, and Answer and WindowMinutes are what all the approvals give.
	// Each approval also has its own approval entry.
	RequiredApprovals int     `json:"required_approvals,omitempty"`
	ApprovedBy        []int64 `json:"approved_by,omitempty"`
}

// Approval records one approval that counted on a request, or a part of
// one, that needs taps by more than one approver (DESIGN.md section 7,
// "N of M approvals"), or one Renew tap on a standing grant that needs
// them. The broker writes these entries before the decision entry of the
// request; a Renew tap counts only when its entry is on disk.
type Approval struct {
	Subject
	// UserID is the Telegram user ID that tapped.
	UserID int64 `json:"user_id"`
	// ChatID is the Telegram group chat of the message, or 0 for a
	// private chat.
	ChatID int64 `json:"chat_id,omitempty"`
	// Answer is the button: approve_once, approve_window or renew.
	Answer Answer `json:"answer"`
	// WindowMinutes is the N of an approve_window tap.
	WindowMinutes int `json:"window_minutes,omitempty"`
	// RenewOf is the ID of the standing grant of a Renew tap.
	RenewOf string `json:"renew_of,omitempty"`
	// Count is the number of this approval, from 1, and
	// RequiredApprovals the number that the request or the part needs.
	Count             int `json:"approval"`
	RequiredApprovals int `json:"required_approvals"`
	// Part and Parts are as in Decision.
	Part  int `json:"part,omitempty"`
	Parts int `json:"parts,omitempty"`
}

// FirstTap records the first of the two taps of an approver on a request
// for a strong key (DESIGN.md section 8, "Strong keys"). It approves
// nothing. The second tap is the decision entry, or the approval entry on
// a request that needs more than one approver. The broker writes it when
// the request has ended, also when no second tap came.
type FirstTap struct {
	Subject
	// UserID is the Telegram user ID that tapped, and ChatID the group
	// chat of the message, or 0 for a private chat.
	UserID int64 `json:"user_id"`
	ChatID int64 `json:"chat_id,omitempty"`
	// TappedAt is when the tap came: UTC, in RFC 3339.
	TappedAt string `json:"tapped_at"`
	// Part and Parts are as in Decision.
	Part  int `json:"part,omitempty"`
	Parts int `json:"parts,omitempty"`
}

// GrantUsed records a request that a grant or a "never ask" rule allowed
// without a tap.
type GrantUsed struct {
	Subject
	// Via says what allowed it.
	Via Via `json:"via"`
	// NewTokenHash is the SHA-256 hash of the new token of a standing
	// grant, in hex, for Via standing only. Never the token itself.
	NewTokenHash string `json:"new_token_hash,omitempty"`
}

// AlarmCause says why a standing grant raised an alarm (DESIGN.md section
// 8).
type AlarmCause string

// The causes of a grant_alarm entry.
const (
	AlarmOldToken      AlarmCause = "old_token"      // a token that was replaced came again
	AlarmOverUses      AlarmCause = "over_uses"      // more uses in a window than allowed
	AlarmOutsideWindow AlarmCause = "outside_window" // a valid token outside the windows
	AlarmUnknownToken  AlarmCause = "unknown_token"  // a token that no grant of the client has
	AlarmMissedWindow  AlarmCause = "missed_window"  // a window ended with no use
)

// GrantAlarm records an alarm of a standing grant. Subject is that of the
// request, with the GrantID of the grant. For an unknown token there is no
// grant, so no GrantID.
type GrantAlarm struct {
	Subject
	// Cause says why.
	Cause AlarmCause `json:"cause"`
}

// GrantStarted records that the grant of an approved request for a
// scheduled or standing grant started. The broker writes it before the
// client gets its answer. After a restart, only a grant with this entry
// opens again (approval.Core.Restore). Subject is that of the request,
// with its GrantID.
type GrantStarted struct {
	Subject
}

// GrantEnded records the end of a scheduled grant. Subject is that of the
// preapprove request that made the grant, with its GrantID. A grant that
// was never used and ran out has UsesLeft as it asked.
type GrantEnded struct {
	Subject
	// Cause says why it ended.
	Cause EndCause `json:"cause"`
	// UsesLeft is how many uses were left.
	UsesLeft int `json:"uses_left"`
	// UserID is the Telegram user ID of the approver who tapped Revoke,
	// for cause revoked on [telegram]. It is 0 for every other cause, and
	// on ntfy, where a tap does not say who tapped.
	UserID int64 `json:"user_id,omitempty"`
	// ChatID is the Telegram group chat ([access.*] request_chat_id) of
	// the message where Revoke was tapped, for cause revoked; 0 for a
	// private chat.
	ChatID int64 `json:"chat_id,omitempty"`
}

// SecretSent records that the broker sent the values of the secrets
// named in Subject. It never holds a value.
type SecretSent struct {
	Subject
}

// Signed records that the broker signed an SSH login. It never holds the
// signature or the data that was signed.
type Signed struct {
	Subject
}

// Denied records the end of a request that was not allowed.
type Denied struct {
	Subject
	// Cause says why.
	Cause Cause `json:"cause"`
}

// ForeignTap records a button press that the broker refused: from another
// user or chat, on another message, or for a request ID that is not
// waiting (DESIGN.md section 7). Cause says which. Two presses that counted
// are recorded too: a Deny, or a Revoke all, on a message that someone else
// changed, with cause edited_message. Then the entry shows the edit, next
// to the decision entry of the Deny, or the ends of the grants.
type ForeignTap struct {
	// UserID is the Telegram user ID that pressed the button.
	UserID int64 `json:"user_id"`
	// ChatID is the chat of the message.
	ChatID int64 `json:"chat_id"`
	// MessageID is the message with the button.
	MessageID int64 `json:"message_id"`
	// Data is the button data as Telegram sent it, at most 64 bytes.
	// Anyone who has the bot token can write it (THREAT-MODEL.md T6).
	Data string `json:"data"`
	// Cause says why the press did not count, or for a Deny or a Revoke all
	// that counted, that someone else changed its message. It is empty only for an
	// approver that does not say why.
	Cause TapCause `json:"cause,omitempty"`
	// Client, Access and Part name the request of a press that the core
	// refused on one part of it ([access.*] approvers, issue #263): its
	// client, the [access.*] blocks of the part joined with ",", and the
	// part, from 1 (0 for a request in one part). They are empty for any
	// other press. Access is one string, so that the entry stays
	// comparable.
	Client string `json:"client,omitempty"`
	Access string `json:"access,omitempty"`
	Part   int    `json:"part,omitempty"`
}

// Failure is an "error" entry: something failed. Subject is empty when the
// failure is not about one request.
type Failure struct {
	Subject
	// Code says what failed.
	Code Code `json:"code"`
	// UserID is set when the message of the request could not be sent to
	// one approver of [telegram] user_ids (code approver_failed), while it
	// went out to another: the Telegram user ID of that approver.
	UserID int64 `json:"user_id,omitempty"`
}

// LoginList records a list of website logins for a page (DESIGN.md
// section 21.3). There is no tap. It holds no item names and no user
// names.
type LoginList struct {
	// Client is the client that asked.
	Client string `json:"client"`
	// Logins is the [logins.NAME] section that was listed.
	Logins string `json:"logins"`
	// Origin is the claimed origin of the page.
	Origin string `json:"origin"`
	// Count is how many items matched.
	Count int `json:"count"`
	// Cause is set when the list was refused; then Logins and Origin may
	// be empty and Count is 0.
	Cause ListCause `json:"cause,omitempty"`
}

// ListCause says why a list of logins was refused.
type ListCause string

const (
	ListLimited   ListCause = "limit"     // the client asked too often
	ListBadURL    ListCause = "bad_url"   // the page URL is not valid
	ListCancelled ListCause = "cancelled" // the client went away while the store ran
	ListStore     ListCause = "store"     // a store failed
	ListPaused    ListCause = "paused"    // an approver paused the broker while the store ran
)

// LoginTOTP records a request for a TOTP code of a website login. It
// never holds the code or the seed.
type LoginTOTP struct {
	Client string `json:"client"`
	Logins string `json:"logins,omitempty"`
	Item   string `json:"item,omitempty"`
	Origin string `json:"origin,omitempty"`
	// Allowed says whether the broker made a code.
	Allowed bool `json:"allowed"`
	// Cause says why not, when it is not allowed: a fixed word.
	Cause TOTPCause `json:"cause,omitempty"`
}

// TOTPCause says why a TOTP code was refused.
type TOTPCause string

// The causes of a refused code.
const (
	TOTPNoGrant   TOTPCause = "no_login" // no approved login, ticket or window grant covers it
	TOTPNoSeed    TOTPCause = "no_totp"  // the item has no TOTP seed
	TOTPBadSeed   TOTPCause = "bad_totp" // the seed is not in a form sealtap knows
	TOTPBadItem   TOTPCause = "bad_item" // the item failed a check
	TOTPStoreFail TOTPCause = "store"    // the store failed
	TOTPPaused    TOTPCause = "paused"   // an approver paused the broker while the store ran
)

// logRecovered records a torn last line that Open found. Only Open writes
// it, because only Open knows the torn bytes; so it is not exported.
type logRecovered struct {
	// TornLength is the length of the torn bytes.
	TornLength int `json:"torn_length"`
	// TornSHA256 is the SHA-256 of the torn bytes, in hex.
	TornSHA256 string `json:"torn_sha256"`
}

// The values of the "event" field.
const (
	eventBrokerStarted = "broker_started"
	eventBrokerStopped = "broker_stopped"
	eventGrantsReset   = "grants_reset"
	eventConfigReload  = "config_reloaded"
	eventPaused        = "requests_paused"
	eventResumed       = "requests_resumed"
	eventRequest       = "request"
	eventDecision      = "decision"
	eventApproval      = "approval"
	eventFirstTap      = "first_tap"
	eventGrantUsed     = "grant_used"
	eventGrantStarted  = "grant_started"
	eventGrantEnded    = "grant_ended"
	eventGrantAlarm    = "grant_alarm"
	eventSecretSent    = "secret_sent"
	eventSigned        = "signed"
	eventDenied        = "denied"
	eventForeignTap    = "foreign_tap"
	eventError         = "error"
	eventLogRecovered  = "log_recovered"
	eventLoginList     = "login_list"
	eventLoginTOTP     = "login_totp"
)

func (FirstTap) eventName() string        { return eventFirstTap }
func (LoginList) eventName() string       { return eventLoginList }
func (LoginTOTP) eventName() string       { return eventLoginTOTP }
func (BrokerStarted) eventName() string   { return eventBrokerStarted }
func (BrokerStopped) eventName() string   { return eventBrokerStopped }
func (GrantsReset) eventName() string     { return eventGrantsReset }
func (ConfigReloaded) eventName() string  { return eventConfigReload }
func (RequestsPaused) eventName() string  { return eventPaused }
func (RequestsResumed) eventName() string { return eventResumed }
func (Request) eventName() string         { return eventRequest }
func (Decision) eventName() string        { return eventDecision }
func (Approval) eventName() string        { return eventApproval }
func (GrantUsed) eventName() string       { return eventGrantUsed }
func (GrantStarted) eventName() string    { return eventGrantStarted }
func (GrantEnded) eventName() string      { return eventGrantEnded }
func (GrantAlarm) eventName() string      { return eventGrantAlarm }
func (SecretSent) eventName() string      { return eventSecretSent }
func (Signed) eventName() string          { return eventSigned }
func (Denied) eventName() string          { return eventDenied }
func (ForeignTap) eventName() string      { return eventForeignTap }
func (Failure) eventName() string         { return eventError }
func (logRecovered) eventName() string    { return eventLogRecovered }

// Patterns for the checked fields.
var (
	// requestIDPattern: 16 bytes in base64url without padding.
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	// namePattern is the name rule of DESIGN.md section 14, for clients,
	// secrets, keys and known hosts.
	namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// projectNamePattern is SECTION/KEY: a secret of a [project.*]
	// section, each part by the name rule.
	projectNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// secretIDPattern is the ID of a project secret, in lower case.
	secretIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	// windowPattern is the form of a window in a standing request:
	// "daily 03:00-05:00" or "mon,thu 03:00-05:00".
	windowPattern = regexp.MustCompile(`^(daily|(mon|tue|wed|thu|fri|sat|sun)(,(mon|tue|wed|thu|fri|sat|sun)){0,6}) ([01][0-9]|2[0-3]):[0-5][0-9]-([01][0-9]|2[0-3]):[0-5][0-9]$`)
	// remoteUserPattern is the rule for remote user names in DESIGN.md
	// section 6.
	remoteUserPattern = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$`)
	// pinPattern is the pin of a TLS key (config.Pin).
	pinPattern = regexp.MustCompile(`^sha256:[A-Za-z0-9+/]{43}$`)
	// hostKeyPattern is an OpenSSH SHA256 fingerprint.
	hostKeyPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

// maxTapData is the most bytes of button data that Telegram allows.
const maxTapData = 64

// maxWindowMinutes is the longest window: 8 hours (DESIGN.md section 8).
const maxWindowMinutes = 8 * 60

// validate checks a Subject. A request event needs the request ID, the
// client and the kind; a failure may be about no request at all. The
// other fields are optional, but a field that is set must have the form
// of checked data.
func (s *Subject) validate(needRequest bool) error {
	if !needRequest && reflect.ValueOf(*s).IsZero() {
		return nil
	}
	if !requestIDPattern.MatchString(s.RequestID) {
		return errors.New("request_id must be 16 bytes in base64url without padding")
	}
	if !namePattern.MatchString(s.Client) {
		return errors.New("client must be a name from the config")
	}
	switch s.Kind {
	case KindSecrets:
		if s.Key != "" || len(s.Hosts) > 0 || s.HostKey != "" || s.RemoteUser != "" {
			return errors.New("a secrets request has no key, host or remote user")
		}
	case KindSSHLogin:
		if len(s.Secrets) > 0 || len(s.Hosts) > 1 {
			return errors.New("an SSH login has no secret names and at most one host")
		}
	case KindSSHGrant:
		if len(s.Secrets) > 0 || s.HostKey != "" {
			return errors.New("an SSH grant has no secret names and no single host key")
		}
	case KindWebLogin:
		// A request that a check denied before the item was known has none
		// of the three; else it has all.
		set := 0
		for _, f := range []string{s.Logins, s.Item, s.Origin} {
			if f != "" {
				set++
			}
		}
		if (set != 0 && set != 3) || (set == 3 && !strings.HasPrefix(s.Origin, "https://")) ||
			len(s.Secrets) > 0 || s.Key != "" || len(s.Hosts) > 0 || s.HostKey != "" || s.RemoteUser != "" {
			return errors.New("a website login has logins, item and an https origin, or none of them, and no secrets, key, host or remote user")
		}
	case KindPreapprove:
		if s.HostKey != "" || (len(s.Secrets) > 0 && s.Key != "") {
			return errors.New("a preapprove request names secrets or one key, not both, and has no single host key")
		}
		if s.Logins != "" || s.Item != "" || s.Origin != "" {
			if s.Logins == "" || s.Item == "" || !strings.HasPrefix(s.Origin, "https://") ||
				len(s.Secrets) > 0 || s.Key != "" || len(s.Hosts) > 0 || s.RemoteUser != "" {
				return errors.New("a login pre-approval needs logins, item and an https origin, and has no secrets, key or hosts")
			}
		}
	case KindStanding:
		// A denied request may name only the parts that passed, so the
		// subject may be partial; it never names both forms.
		if s.HostKey != "" || (len(s.Secrets) > 0 && (s.Key != "" || len(s.Hosts) > 0 || s.RemoteUser != "")) {
			return errors.New("a standing request names secrets or one key, not both, and has no single host key")
		}
	case KindPair:
		if !pinPattern.MatchString(s.ClientPin) || len(s.Secrets) > 0 || s.Key != "" || len(s.Hosts) > 0 ||
			s.HostKey != "" || s.RemoteUser != "" || s.GrantID != "" {
			return errors.New("a pairing has the pin of the client, and no secrets, key, host, remote user or grant")
		}
	default:
		return errors.New("kind is not known")
	}
	if s.Kind != KindPair && s.ClientPin != "" {
		return errors.New("only a pairing has the pin of the client")
	}
	if !s.Kind.IsPreapprove() && (s.Uses != 0 || s.NotBefore != "" || s.NotAfter != "") {
		return errors.New("only a preapprove request has uses and a time span")
	}
	if s.Kind != KindWebLogin && s.Kind != KindPreapprove && (s.Logins != "" || s.Item != "" || s.Origin != "") {
		return errors.New("only a website login and a login pre-approval have logins, item and origin")
	}
	if err := s.validateLogin(); err != nil {
		return err
	}
	if s.Kind != KindStanding && len(s.Windows) > 0 {
		return errors.New("only a standing request has windows")
	}
	if len(s.Windows) > maxWindowEntries {
		return errors.New("too many windows")
	}
	for _, w := range s.Windows {
		if !windowPattern.MatchString(w) {
			return errors.New("a window must look like \"daily 03:00-05:00\"")
		}
	}
	if s.GrantID != "" && !requestIDPattern.MatchString(s.GrantID) {
		return errors.New("grant_id must be 16 bytes in base64url without padding")
	}
	for _, t := range []string{s.NotBefore, s.NotAfter} {
		if t == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, t); err != nil {
			return errors.New("not_before and not_after must be times in RFC 3339 form")
		}
	}
	if s.Uses < 0 {
		return errors.New("uses must not be negative")
	}
	for _, name := range s.Secrets {
		if !namePattern.MatchString(name) && !projectNamePattern.MatchString(name) {
			return errors.New("secrets must be names from the config, or SECTION/KEY of a project")
		}
	}
	for _, ps := range s.ProjectSecrets {
		if !projectNamePattern.MatchString(ps.Name) || !slices.Contains(s.Secrets, ps.Name) || !secretIDPattern.MatchString(ps.ID) {
			return errors.New("project_secrets must name a secret SECTION/KEY of secrets, with an ID in lower case")
		}
	}
	if s.Key != "" && !namePattern.MatchString(s.Key) {
		return errors.New("key must be a name from the config")
	}
	for _, a := range s.Access {
		named := slices.Contains(s.Secrets, a.Name) || (a.Name != "" && (a.Name == s.Key || a.Name == s.Logins))
		if !namePattern.MatchString(a.Access) || !named {
			return errors.New("access must name a block from the config, for a name of secrets, key or logins")
		}
	}
	for _, name := range s.Strong {
		if name == "" || (!slices.Contains(s.Secrets, name) && name != s.Key && name != s.Logins) {
			return errors.New("strong must name a secret of secrets, the key or the logins section")
		}
	}
	for _, name := range s.Hosts {
		if !namePattern.MatchString(name) {
			return errors.New("hosts must be names from the broker's known_hosts file")
		}
	}
	if s.HostKey != "" && !hostKeyPattern.MatchString(s.HostKey) {
		return errors.New("host_key must be a SHA256 fingerprint")
	}
	if s.RemoteUser != "" && !remoteUserPattern.MatchString(s.RemoteUser) {
		return errors.New("remote_user does not follow the rule for remote user names")
	}
	return nil
}

// validateLogin checks the form of logins, item and origin.
func (s *Subject) validateLogin() error {
	if s.Logins != "" && !namePattern.MatchString(s.Logins) {
		return errors.New("logins must be a section name from the config")
	}
	if s.Item != "" && !uuidLower.MatchString(s.Item) {
		return errors.New("item must be an item ID in lower case")
	}
	if s.Origin != "" && !originPattern.MatchString(s.Origin) {
		return errors.New("origin must be an https origin: a host name and perhaps a port, no path")
	}
	return nil
}

var (
	uuidLower     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	originPattern = regexp.MustCompile(`^https://[a-z0-9][a-z0-9.-]{0,252}(:[0-9]{1,5})?$|^https://\[[0-9a-f:]{2,45}\](:[0-9]{1,5})?$`)
)

func (e BrokerStarted) validate() error {
	if !version.Valid(e.Version) {
		return errors.New("version must be a version such as 1.2.0 or dev")
	}
	return nil
}

func (BrokerStopped) validate() error { return nil }

func (e GrantsReset) validate() error {
	switch e.Cause {
	case ResetChain, ResetHead, ResetClock, ResetFormat, ResetBroken, ResetRevoked:
		return nil
	}
	return errors.New("cause must be chain, head, clock, format, broken or revoked")
}

func (e ConfigReloaded) validate() error {
	if !sha256Hex.MatchString(e.ConfigSHA256) || e.GrantsEnded < 0 {
		return errors.New("it needs the SHA-256 of the config in hex and a number of grants that is not negative")
	}
	return nil
}

func (e RequestsPaused) validate() error  { return validPauser(e.UserID) }
func (e RequestsResumed) validate() error { return validPauser(e.UserID) }

// validPauser checks the user_id of a pause or of its end.
func validPauser(id int64) error {
	if id <= 0 {
		return errors.New("user_id must be a Telegram user ID")
	}
	return nil
}

// sha256Hex is a SHA-256 in lower-case hex.
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (e LoginList) validate() error {
	if !namePattern.MatchString(e.Client) {
		return errors.New("client must be a name from the config")
	}
	switch e.Cause {
	case "":
		if !namePattern.MatchString(e.Logins) || !originPattern.MatchString(e.Origin) || e.Count < 0 {
			return errors.New("it needs a logins section, an https origin and a count that is not negative")
		}
	case ListLimited, ListBadURL, ListStore, ListCancelled, ListPaused:
		if e.Count != 0 || (e.Logins != "" && !namePattern.MatchString(e.Logins)) ||
			(e.Origin != "" && !originPattern.MatchString(e.Origin)) {
			return errors.New("a refused list has a count of 0, and a section name and an https origin only if it has them")
		}
	default:
		return errors.New("cause must be limit, bad_url, cancelled, store or paused")
	}
	return nil
}

func (e LoginTOTP) validate() error {
	s := Subject{Client: e.Client, Logins: e.Logins, Item: e.Item, Origin: e.Origin}
	if !namePattern.MatchString(e.Client) {
		return errors.New("client must be a name from the config")
	}
	if err := s.validateLogin(); err != nil {
		return err
	}
	if e.Allowed != (e.Cause == "") {
		return errors.New("a refused code needs a cause, and an allowed one has none")
	}
	switch e.Cause {
	case "", TOTPNoGrant, TOTPNoSeed, TOTPBadSeed, TOTPBadItem, TOTPStoreFail, TOTPPaused:
		return nil
	}
	return errors.New("cause is not known")
}

func (e Request) validate() error    { return e.Subject.validate(true) }
func (e SecretSent) validate() error { return e.Subject.validate(true) }
func (e Signed) validate() error     { return e.Subject.validate(true) }

// ChannelNtfyPrefix starts the Channel of a Decision that came through
// ntfy.
const ChannelNtfyPrefix = "ntfy:"

var channelPattern = regexp.MustCompile(`^ntfy:[A-Za-z0-9_-]{1,64}$`)

// messageIDPattern is the form of approval.MessageID: "CHAT:MESSAGE" in
// decimal for Telegram (a chat can be negative), the message ID for ntfy.
var messageIDPattern = regexp.MustCompile(`^[A-Za-z0-9_:-]{1,64}$`)

func (e Decision) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	switch {
	case e.Channel != "":
		if e.UserID != 0 || !channelPattern.MatchString(e.Channel) {
			return errors.New("channel is \"ntfy:\" and a topic name, and then user_id is 0")
		}
	case e.UserID <= 0:
		return errors.New("user_id must be a Telegram user ID")
	}
	if e.MessageID != "" && !messageIDPattern.MatchString(e.MessageID) {
		return errors.New("message_id must name a message: 1 to 64 letters, digits, \"_\", \"-\" or \":\"")
	}
	if e.TokenHash != "" && (e.Kind != KindStanding || e.Answer != AnswerApproveOnce || !isHex64(e.TokenHash)) {
		return errors.New("token_hash is for an approved standing request only, as 64 hex digits")
	}
	if e.ChatID > 0 || (e.ChatID != 0 && e.Channel != "") {
		return errors.New("chat_id must be the ID of a Telegram group chat (below 0), and only for Telegram")
	}
	if (e.Answer == AnswerRenew) != (e.RenewOf != "") {
		return errors.New("renew_of is for a renew answer, and a renew answer needs it")
	}
	switch e.Answer {
	case AnswerRenew:
		if e.Kind != KindStanding || e.WindowMinutes != 0 || !requestIDPattern.MatchString(e.GrantID) ||
			!requestIDPattern.MatchString(e.RenewOf) || e.RenewOf == e.GrantID {
			return errors.New("a renew answer needs a standing request, its new grant_id and the renew_of grant")
		}
	case AnswerApproveOnce, AnswerDeny:
		if e.WindowMinutes != 0 {
			return errors.New("window_minutes is only for approve_window")
		}
	case AnswerApproveWindow:
		if e.WindowMinutes < 1 || e.WindowMinutes > maxWindowMinutes {
			return fmt.Errorf("window_minutes must be 1 to %d", maxWindowMinutes)
		}
	default:
		return errors.New("answer is not known")
	}
	if e.ScopeSHA256 != "" && (!isHex64(e.ScopeSHA256) || !e.Kind.IsPreapprove() || (e.Answer != AnswerApproveOnce && e.Answer != AnswerRenew)) {
		return errors.New("scope_sha256 is 64 hex digits, on an approval or a Renew of a scheduled or standing grant")
	}
	if e.RequiredApprovals == 0 && e.ApprovedBy == nil {
		return nil
	}
	if e.Answer == AnswerDeny || e.Channel != "" || e.RequiredApprovals < 2 || e.RequiredApprovals > maxApprovals ||
		len(e.ApprovedBy) != e.RequiredApprovals || e.ApprovedBy[len(e.ApprovedBy)-1] != e.UserID {
		return errors.New("required_approvals is 2 to 10, on an approval through Telegram, and approved_by lists " +
			"that many user IDs, the last one the user_id")
	}
	for i, id := range e.ApprovedBy {
		if id <= 0 || slices.Index(e.ApprovedBy, id) != i {
			return errors.New("approved_by lists Telegram user IDs, each once")
		}
	}
	return nil
}

// maxApprovals is the most approvals of one request or part: the most
// approvers of a broker.
const maxApprovals = 10

func (e FirstTap) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	at, err := time.Parse(time.RFC3339, e.TappedAt)
	switch {
	case len(e.Strong) == 0:
		return errors.New("a first tap is only for a request for a strong key")
	case e.UserID <= 0:
		return errors.New("user_id must be a Telegram user ID")
	case e.ChatID > 0:
		return errors.New("chat_id must be the ID of a Telegram group chat (below 0)")
	case err != nil || at.UTC().Format(time.RFC3339) != e.TappedAt:
		return errors.New("tapped_at must be a time in UTC, in RFC 3339")
	case e.Part < 0 || e.Part > 32 || e.Parts < 0 || e.Parts > 32 || (e.Part == 0) != (e.Parts == 0) || e.Part > e.Parts:
		return errors.New("part is 1 to parts, or both are 0")
	}
	return nil
}

func (e Approval) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	switch {
	case e.UserID <= 0:
		return errors.New("user_id must be a Telegram user ID")
	case e.ChatID > 0:
		return errors.New("chat_id must be the ID of a Telegram group chat (below 0)")
	case e.RequiredApprovals < 2 || e.RequiredApprovals > maxApprovals || e.Count < 1 || e.Count > e.RequiredApprovals:
		return errors.New("required_approvals is 2 to 10, and approval is 1 to required_approvals")
	case e.Part < 0 || e.Part > 32 || e.Parts < 0 || e.Parts > 32 || (e.Part == 0) != (e.Parts == 0) || e.Part > e.Parts:
		return errors.New("part is 1 to parts, or both are 0")
	case (e.Answer == AnswerRenew) != (e.RenewOf != ""):
		return errors.New("renew_of is for a renew answer, and a renew answer needs it")
	}
	switch e.Answer {
	case AnswerRenew:
		if e.Kind != KindStanding || e.WindowMinutes != 0 || !requestIDPattern.MatchString(e.RenewOf) {
			return errors.New("a renew answer needs a standing request and the renew_of grant")
		}
	case AnswerApproveOnce:
		if e.WindowMinutes != 0 {
			return errors.New("window_minutes is only for approve_window")
		}
	case AnswerApproveWindow:
		if e.WindowMinutes < 1 || e.WindowMinutes > maxWindowMinutes {
			return fmt.Errorf("window_minutes must be 1 to %d", maxWindowMinutes)
		}
	default:
		return errors.New("answer is not one that counts toward approvals")
	}
	return nil
}

func (e GrantUsed) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	switch e.Via {
	case ViaGrant, ViaNeverRule, ViaScheduled:
		if e.NewTokenHash != "" {
			return errors.New("new_token_hash is only for via standing")
		}
		return nil
	case ViaStanding:
		if !isHex64(e.NewTokenHash) {
			return errors.New("a standing use needs new_token_hash, 64 hex digits")
		}
		return nil
	}
	return errors.New("via is not known")
}

func (e GrantAlarm) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	switch e.Cause {
	case AlarmUnknownToken:
		if e.GrantID != "" {
			return errors.New("an unknown token has no grant_id")
		}
		return nil
	case AlarmOldToken, AlarmOverUses, AlarmOutsideWindow, AlarmMissedWindow:
		if e.GrantID == "" {
			return errors.New("it needs a grant_id")
		}
		return nil
	}
	return errors.New("cause is not known")
}

func (e GrantStarted) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	if !e.Kind.IsPreapprove() || e.GrantID == "" {
		return errors.New("it needs a preapprove request and a grant_id")
	}
	return nil
}

func (e GrantEnded) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	if !e.Kind.IsPreapprove() || e.GrantID == "" || e.UsesLeft < 0 {
		return errors.New("it needs a preapprove request, a grant_id and a number of uses left")
	}
	if e.ChatID > 0 || (e.ChatID != 0 && (e.Cause != EndRevoked || e.UserID == 0)) {
		return errors.New("only cause revoked with a user_id may have a chat_id, and it must be below 0")
	}
	if e.UserID < 0 || (e.UserID != 0 && e.Cause != EndRevoked) {
		return errors.New("only cause revoked may have a user_id, and it must be more than 0")
	}
	switch e.Cause {
	case EndUsedUp, EndEnded, EndCancelled, EndDenied, EndStopped, EndRevoked, EndAlarm, EndRenewed, EndConfig:
		return nil
	}
	return errors.New("cause is not known")
}

func (e Denied) validate() error {
	if err := e.Subject.validate(true); err != nil {
		return err
	}
	switch e.Cause {
	case CauseApprover, CauseExpired, CauseCancelled, CauseNotAllowed, CauseLimit, CauseError, CauseNoTap,
		CauseConfigChanged, CausePaused:
		return nil
	}
	return errors.New("cause is not known")
}

func (e ForeignTap) validate() error {
	// encoding/json writes each byte that is not UTF-8 as U+FFFD, three
	// bytes, so such data would be too long when the log is read again.
	if !utf8.ValidString(e.Data) {
		return errors.New("data is not valid UTF-8")
	}
	if len(e.Data) > maxTapData {
		return fmt.Errorf("data is longer than %d bytes", maxTapData)
	}
	if (e.Client != "" && !namePattern.MatchString(e.Client)) || e.Part < 0 || e.Part > 32 ||
		(e.Client == "" && (e.Access != "" || e.Part != 0)) || len(e.Access) > 32*65 {
		return errors.New("the client, access or part of a refused press is not valid")
	}
	if e.Access != "" {
		for _, a := range strings.Split(e.Access, ",") {
			if !namePattern.MatchString(a) {
				return errors.New("an access block of a refused press is not valid")
			}
		}
	}
	switch e.Cause {
	case "", TapOtherUser, TapOtherChat, TapInlineMessage, TapNoMessage, TapBadData, TapEditedMessage,
		TapUnknownRequest, TapExpired, TapWrongMessage, TapNotAllowed, TapRefused, TapNotApprover:
		return nil
	}
	return errors.New("cause is not known")
}

func (e Failure) validate() error {
	if err := e.Subject.validate(false); err != nil {
		return err
	}
	if e.UserID < 0 || (e.UserID != 0 && e.Code != CodeApproverFailed) {
		return errors.New("only code approver_failed may have a user_id, and it must be more than 0")
	}
	switch e.Code {
	case CodeStoreFailed, CodeSignFailed, CodeApproverFailed, CodePollConflict:
		return nil
	}
	return errors.New("code is not known")
}

func (e logRecovered) validate() error {
	if e.TornLength < 1 || e.TornLength > MaxLineSize || !isHex64(e.TornSHA256) {
		return errors.New("it does not describe a torn line")
	}
	return nil
}

// encodeEvent checks ev and returns its name and its fields as one JSON
// object. An error never holds the value of a field.
func encodeEvent(ev Event) (string, []byte, error) {
	// Only the event types of this package, as values. A type of another
	// package that embeds an event has the Event methods too, but its
	// own fields would go into the entry: a value, or a second "seq". A
	// pointer has the methods as well, and a nil pointer would panic in
	// them.
	switch ev.(type) {
	case BrokerStarted, BrokerStopped, GrantsReset, ConfigReloaded, RequestsPaused, RequestsResumed, Request, Decision, Approval, FirstTap, GrantUsed, GrantStarted, GrantEnded, GrantAlarm, SecretSent, Signed, Denied, ForeignTap, Failure,
		logRecovered, LoginList, LoginTOTP:
	default:
		return "", nil, errors.New("not an event of the audit package; pass an event such as audit.Signed{...} as a value")
	}
	name := ev.eventName()
	if err := ev.validate(); err != nil {
		return "", nil, fmt.Errorf("%s entry: %w", name, err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// The message text holds HTML; keep it readable. Newlines and other
	// control characters are always escaped, so no field can break the
	// line.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return "", nil, fmt.Errorf("%s entry: cannot encode it", name)
	}
	return name, bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// decoders are the events that DecodeEvent knows, by the value of the
// "event" field.
var decoders = map[string]func([]byte) (Event, error){
	eventBrokerStarted: decodeAs[BrokerStarted],
	eventBrokerStopped: decodeAs[BrokerStopped],
	eventGrantsReset:   decodeAs[GrantsReset],
	eventConfigReload:  decodeAs[ConfigReloaded],
	eventPaused:        decodeAs[RequestsPaused],
	eventResumed:       decodeAs[RequestsResumed],
	eventRequest:       decodeAs[Request],
	eventDecision:      decodeAs[Decision],
	eventApproval:      decodeAs[Approval],
	eventFirstTap:      decodeAs[FirstTap],
	eventGrantUsed:     decodeAs[GrantUsed],
	eventGrantStarted:  decodeAs[GrantStarted],
	eventGrantEnded:    decodeAs[GrantEnded],
	eventGrantAlarm:    decodeAs[GrantAlarm],
	eventSecretSent:    decodeAs[SecretSent],
	eventSigned:        decodeAs[Signed],
	eventDenied:        decodeAs[Denied],
	eventForeignTap:    decodeAs[ForeignTap],
	eventError:         decodeAs[Failure],
	eventLogRecovered:  decodeAs[logRecovered],
	eventLoginList:     decodeAs[LoginList],
	eventLoginTOTP:     decodeAs[LoginTOTP],
}

// errFormat ends each error of DecodeEvent: what to do about it.
const errFormat = "; the entry is not as this version of sealtap writes it, so no grant is rebuilt from this log. Check the log with \"sealtap audit verify\" (DESIGN.md section 15); a grant from before must be approved again (DESIGN.md section 8, \"Grants after a restart\")"

// DecodeEvent reads the fields of one entry: name is the value of its
// "event" field, and body is a JSON object with the fields of the event
// only, as Append wrote them after seq, time, event and prev. The body
// must be cut from the bytes of the line, never made again from a decoded
// map: a map keeps one of two equal keys, and then the check for a key
// that is there twice never sees it. The caller adds the seq of the
// entry to the error. The broker
// reads the log with it at start, to rebuild grants (DESIGN.md section 9,
// "The log is an input at start").
//
// It is strict. It refuses an unknown event name, an unknown field, a
// field that is there twice or that differs from a known field only in
// case, a field of the wrong type, a null, a field that Append would have
// left out or would have written, more data after the object, and an
// event that fails the checks of Append. So what it returns, encoded
// again, is the same JSON value as the body it read. An error never holds a value or a field
// name from the body: the body may come from a changed log.
func DecodeEvent(name string, body []byte) (Event, error) {
	decode, ok := decoders[name]
	if !ok {
		return nil, errors.New("the event name is not known" + errFormat)
	}
	ev, err := decode(body)
	if err != nil {
		return nil, fmt.Errorf("%s entry: %w%s", name, err, errFormat)
	}
	return ev, nil
}

// decodeAs decodes body as an event of type T, strictly (see DecodeEvent).
func decodeAs[T Event](body []byte) (Event, error) {
	if len(body) > MaxLineSize || tooDeep(body) {
		return nil, errors.New("the fields are too long or too deep")
	}
	if err := uniqueKeys(body); err != nil {
		return nil, err
	}
	var ev T
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		// The error of encoding/json can name a field of the body.
		return nil, errors.New("the fields do not decode: an unknown field or a field of the wrong type")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("there is more data after the fields")
	}
	if err := ev.validate(); err != nil {
		return nil, err
	}
	// encoding/json matches a field name in any case, takes a null as no
	// value, and reads a missing field as zero. Encode the event again
	// and compare: the same fields with the same values, or an error.
	_, again, err := encodeEvent(ev)
	if err != nil {
		return nil, errors.New("the event cannot be encoded again")
	}
	same, err := sameJSON(body, again)
	if err != nil || !same {
		return nil, errors.New("the fields are not as Append writes them: a field in another case, a null, a zero value that Append leaves out, or a missing field")
	}
	return ev, nil
}

// uniqueKeys refuses a JSON text in which an object has a key twice.
// encoding/json takes the last one, while other readers may take the
// first.
func uniqueKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	// keys holds the keys of each open object; nil for an open array.
	var keys []map[string]bool
	expectKey := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errors.New("the fields are not valid JSON")
		}
		inObject := len(keys) > 0 && keys[len(keys)-1] != nil
		if inObject && expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				keys = keys[:len(keys)-1]
				expectKey = len(keys) > 0 && keys[len(keys)-1] != nil
				continue
			}
			k, _ := tok.(string)
			if keys[len(keys)-1][k] {
				return errors.New("a field is there twice")
			}
			keys[len(keys)-1][k] = true
			expectKey = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			keys = append(keys, map[string]bool{})
			expectKey = true
			continue
		case json.Delim('['):
			keys = append(keys, nil)
		case json.Delim(']'):
			keys = keys[:len(keys)-1]
		}
		// After a value in an object, the next token is a key or the end.
		expectKey = len(keys) > 0 && keys[len(keys)-1] != nil
	}
}

// sameJSON reports whether a and b hold the same JSON value, with the
// same keys and numbers in the same form.
func sameJSON(a, b []byte) (bool, error) {
	var va, vb any
	for _, p := range []struct {
		raw []byte
		v   *any
	}{{a, &va}, {b, &vb}} {
		dec := json.NewDecoder(bytes.NewReader(p.raw))
		dec.UseNumber()
		if err := dec.Decode(p.v); err != nil {
			return false, err
		}
	}
	return reflect.DeepEqual(va, vb), nil
}
