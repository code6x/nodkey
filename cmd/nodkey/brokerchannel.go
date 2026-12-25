package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/code6x/nodkey/internal/approval"
	"github.com/code6x/nodkey/internal/broker"
	"github.com/code6x/nodkey/internal/config"
	"github.com/code6x/nodkey/internal/ntfy"
	"github.com/code6x/nodkey/internal/telegram"
)

// channel is the approval channel of a running broker: Telegram or ntfy,
// by the section that the config has (DESIGN.md section 7). It takes the
// place of Telegram in the start and stop order of section 15.
//
// approver is not embedded: the core looks for the optional parts of the
// approver (grant lists, alarms, warnings) in the value it gets, so it must
// get the approver itself.
type channel struct {
	approver approval.Approver
	alert    broker.AlertFunc
	inform   broker.NoticeFunc
	loud     broker.NoticeFunc
	// checkChats checks the request chats of [access.*] blocks with
	// Telegram (getChat). It is nil for ntfy, which has none.
	checkChats func(ctx context.Context, chats map[string]int64) error
	// unreached returns the approvers to whom the bot cannot write. It is
	// nil for ntfy, which has no user IDs.
	unreached func(ctx context.Context) []int64
	// setChats tells Telegram the request chats of the config in use. It
	// is nil for ntfy.
	setChats func(chats map[string]int64)
}

// useChats tells the approver the request chats of cfg, once cfg is the
// config in use.
func (c *channel) useChats(cfg *config.Broker) {
	if c.setChats != nil {
		c.setChats(cfg.RequestChats())
	}
}

// chatCheckTimeout bounds the check of the request chats at start and
// at reload.
const chatCheckTimeout = 30 * time.Second

// checkRequestChats checks each request_chat_id of cfg with Telegram, at
// start and at reload: each must be a supergroup that the bot can open.
// On an error the broker refuses the config; the error names the block
// and the key (DESIGN.md section 7, "A group chat for a block").
func (c *channel) checkRequestChats(ctx context.Context, cfg *config.Broker) error {
	chats := cfg.RequestChats()
	if len(chats) == 0 {
		return nil
	}
	if c.checkChats == nil {
		return errors.New("request_chat_id needs [telegram]; remove it from the [access.*] blocks")
	}
	ctx, cancel := context.WithTimeout(ctx, chatCheckTimeout)
	defer cancel()
	return c.checkChats(ctx, chats)
}

// newChannel makes the approver of the channel that cfg has, for svc. The
// functions of svc are for Telegram only: ntfy answers carry no sender to
// record, and ntfy has no commands, so no /grants and no /pause.
func newChannel(cfg *config.Broker, log *slog.Logger, svc *broker.Service) (*channel, error) {
	if cfg.Ntfy == nil {
		tg, err := telegram.New(cfg.Telegram, telegram.Options{
			Logger: log, ForeignTap: svc.ForeignTap,
			RevokeAll: func() (int, error) { return svc.RevokeAll("the Revoke all button in Telegram") },
			Pause:     svc.Pause, Resume: svc.Resume,
			Paused: func() (string, bool) {
				st, on := svc.Paused()
				return st.SinceText(), on
			},
		})
		if err != nil {
			return nil, err
		}
		return &channel{approver: tg, alert: tg.Alert, inform: tg.Inform, loud: tg.InformLoud,
			checkChats: tg.CheckChats, setChats: tg.SetChats, unreached: tg.Unreached}, nil
	}
	n := cfg.Ntfy
	data, err := config.ReadPrivateFile(n.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("ntfy: cannot read the access token: %w", err) // names the path, never the content
	}
	token, err := ntfy.NewToken(string(data))
	clear(data)
	if err != nil {
		return nil, err
	}
	ap, err := ntfy.New(ntfy.Config{Server: n.Server, RequestTopic: n.RequestTopic, AnswerTopic: n.AnswerTopic,
		PublishToken: token, ReadToken: token}, ntfy.Options{Logger: log})
	if err != nil {
		return nil, err
	}
	// Notices go out with a low priority; alerts and the notice about a
	// security release with a high one, as on Telegram.
	return &channel{approver: ap, alert: ap.Alert, inform: ap.Inform, loud: ap.Alert}, nil
}
