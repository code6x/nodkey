package setup

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"regexp"
	"strings"

	"github.com/code6x/nodkey/internal/claim"
	"github.com/code6x/nodkey/internal/doctor"
)

// botTokenPattern is the form of a bot token, as in package telegram.
var botTokenPattern = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{30,64}$`)

// bot is what getMe says about the bot of a token.
type bot struct {
	User string `json:"username"`
	Name string `json:"first_name"`
}

// getMe asks Telegram for the bot of the token. It changes nothing at
// Telegram, and does not disturb a broker that runs.
func (h *Host) getMe(token []byte) (bot, error) {
	var b bot
	if !botTokenPattern.Match(token) {
		return b, errors.New("it is not the form of a bot token: a number, \":\" and letters")
	}
	if err := h.callTelegram(token, "getMe", nil, &b); err != nil {
		return b, err
	}
	b.User, b.Name = claim.Line(b.User, 64), claim.Line(b.Name, 64)
	return b, nil
}

// callTelegram calls one method of the Bot API. No error holds the token
// or a text of Telegram.
func (h *Host) callTelegram(token []byte, method string, params map[string]any, result any) error {
	body := []byte("{}")
	if params != nil {
		var err error
		if body, err = json.Marshal(params); err != nil {
			return errors.New("cannot make the call " + method)
		}
	}
	status, data, err := h.Telegram(token, method, body)
	if err != nil {
		return errors.New("this machine cannot reach api.telegram.org; check its network, and HTTPS_PROXY if it needs a proxy")
	}
	switch status {
	case 200:
	case 401, 404:
		return errors.New("Telegram does not know this token") //nolint:staticcheck // ST1005: a name.
	case 409:
		return errors.New("another program reads the messages of this bot; use a bot for this one broker only")
	default:
		return fmt.Errorf("the answer of Telegram has the status %d; try again later", status)
	}
	var answer struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(data, &answer) != nil || !answer.OK || json.Unmarshal(answer.Result, result) != nil {
		return errors.New("the answer of Telegram has another form than nodkey knows")
	}
	return nil
}

// makeTelegram asks for the token of the bot when the broker has none, and
// writes the first config, with the user ID of the approver.
func (h *Host) makeTelegram(say func(string)) error {
	unit, err := h.loadedUnit()
	if err != nil {
		return err
	}
	cfg, step := h.checkConfig()
	if cfg == nil && step.State != Missing ||
		cfg != nil && (cfg.Ntfy != nil || cfg.Telegram.TokenFile != h.Doctor.CredDir+"/"+telegramTokenName) {
		return nil // the config does not load, or it needs no such token
	}
	path := defaultCredPath(telegramTokenName)
	_, files := doctor.ParseUnit(unit)
	if loadsCredential(unit, telegramTokenName) && files[telegramTokenName] != path {
		return nil // the unit has it from another place
	}
	if _, err := os.Lstat(h.Root + path); errors.Is(err, fs.ErrNotExist) {
		say("The approvals come as messages of a Telegram bot of your own. Make one with @BotFather, on the phone (docs/setup.md section 4).")
		check := func(token []byte) error {
			b, err := h.getMe(token)
			if err != nil {
				return err
			}
			ok, err := h.yes("Telegram says that this is the token of the bot @" + b.User + " (" + b.Name + "). Is this the bot for this broker?")
			if err == nil && !ok {
				err = errors.New("you said that it is another bot")
			}
			return err
		}
		stored, err := h.askToken(telegramTokenName, "Token of the Telegram bot (Enter to skip)", check, say)
		if err != nil || !stored {
			return err
		}
	}
	if cfg != nil {
		return nil
	}
	return h.makeConfig(say)
}

// brokerStopped refuses a broker that runs or starts. A second reader of the
// messages would look like a stolen token to it, and stop it
// (THREAT-MODEL.md T6).
func (h *Host) brokerStopped() error {
	if state, _, err := h.Doctor.Service(); h.systemdRuns() && (err != nil || state != "inactive" && state != "failed") {
		return errors.New("the service nodkey runs or starts, so the setup cannot read the messages of the bot; stop it as root (systemctl stop nodkey), then run the setup again")
	}
	return nil
}

// findApprover returns the user ID of the approver: the person who sends
// the bot a code that only this terminal shows. So a stranger who writes to
// the bot is never taken. It returns 0 when the person gives up.
func (h *Host) findApprover(say func(string)) (int64, error) {
	if err := h.brokerStopped(); err != nil {
		return 0, err
	}
	path := defaultCredPath(telegramTokenName)
	token, err := h.Run("systemd-creds", []string{"decrypt", "--name=" + telegramTokenName, h.Root + path, "-"}, nil)
	defer clear(token)
	if err != nil {
		return 0, stepError(h.checkCredential(telegramTokenName, path))
	}
	token = []byte(strings.TrimSpace(string(token)))
	defer clear(token)
	b, err := h.getMe(token)
	if err != nil {
		return 0, fmt.Errorf("the Telegram token in %s does not work: %w; move the file away as root and run the setup again", path, err)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(1e8))
	if err != nil {
		return 0, errors.New("cannot make a code: the system has no randomness")
	}
	code := fmt.Sprintf("%08d", n)
	say("Now the setup finds your Telegram user ID. In Telegram, open @" + b.User + ", tap Start, and send it this message: " + code)
	for range maxTries {
		a, err := h.Line("Press Enter when you sent it (or type skip): ")
		if err != nil {
			return 0, err
		}
		if strings.TrimSpace(a) == "skip" {
			return 0, nil
		}
		if err := h.brokerStopped(); err != nil { // it can have started since
			return 0, err
		}
		id, name, err := h.senderOf(token, code)
		if err != nil {
			return 0, err
		}
		if id == 0 {
			say("the bot @" + b.User + " got no message with this code yet")
			continue
		}
		ok, err := h.yes(fmt.Sprintf("The code came from %s, user ID %d. Will this person approve the requests?", name, id))
		if err != nil {
			return 0, err
		}
		if ok {
			return id, nil
		}
		return 0, nil
	}
	return 0, nil
}

// senderOf returns the user who sent the bot the code in a private chat.
func (h *Host) senderOf(token []byte, code string) (id int64, name string, err error) {
	var updates []struct {
		Message struct {
			Text string `json:"text"`
			From struct {
				ID    int64  `json:"id"`
				IsBot bool   `json:"is_bot"`
				First string `json:"first_name"`
				Last  string `json:"last_name"`
				User  string `json:"username"`
			} `json:"from"`
			Chat struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"chat"`
		} `json:"message"`
	}
	// The newest 100: many old messages of others must not hide the code.
	params := map[string]any{"offset": -100, "limit": 100, "timeout": 0, "allowed_updates": []string{"message"}}
	if err := h.callTelegram(token, "getUpdates", params, &updates); err != nil {
		return 0, "", fmt.Errorf("cannot read the messages of the bot: %w", err)
	}
	for _, u := range updates {
		m := u.Message
		if strings.TrimSpace(m.Text) != code || m.Chat.Type != "private" || m.From.ID <= 0 || m.From.ID != m.Chat.ID || m.From.IsBot {
			continue
		}
		if id != 0 && id != m.From.ID {
			return 0, "", errors.New("two people sent the code to the bot; someone else sees this terminal or your messages; find out who, then run the setup again")
		}
		id, name = m.From.ID, claim.Line(m.From.First+" "+m.From.Last, 64)
		if m.From.User != "" {
			name += " (@" + claim.Line(m.From.User, 64) + ")"
		}
	}
	return id, name, nil
}
