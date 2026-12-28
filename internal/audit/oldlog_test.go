package audit

import (
	"strings"
	"testing"
)

// oldLog is an audit log that released versions wrote: entries 1 to 4 by
// 0.1.0, and entries 5 and 6 by 0.14.0. All its data is made up.
const oldLog = `{"seq":1,"time":"2026-12-26T10:18:41.227Z","event":"broker_started","prev":"0000000000000000000000000000000000000000000000000000000000000000","version":"0.1.0"}` + "\n" +
	`{"seq":2,"time":"2026-12-26T10:18:41.232Z","event":"request","prev":"32276ae0de7468644b1a95ec868471b00b98ea3fe60d50b0ffa3e25e6e9a9570","request_id":"AQIDBAUGBwgJCgsMDQ4PEA","client":"laptop","kind":"secrets","secrets":["github-token"],"command":"gh release list","reason":"check the releases"}` + "\n" +
	`{"seq":3,"time":"2026-12-26T10:18:41.237Z","event":"decision","prev":"9f48f1110382cd8646f9a30f2845961da0ce47d22e123f997e764e887dbeddd8","request_id":"AQIDBAUGBwgJCgsMDQ4PEA","client":"laptop","kind":"secrets","secrets":["github-token"],"command":"gh release list","reason":"check the releases","user_id":123456789,"answer":"approve_once"}` + "\n" +
	`{"seq":4,"time":"2026-12-26T10:18:41.243Z","event":"secret_sent","prev":"f9f4f30aedf3d5510ae0959cf0011d41b3445a40683e9f00d6888c821adea0ae","request_id":"AQIDBAUGBwgJCgsMDQ4PEA","client":"laptop","kind":"secrets","secrets":["github-token"],"command":"gh release list","reason":"check the releases"}` + "\n" +
	`{"seq":5,"time":"2026-12-26T10:18:42.316Z","event":"broker_started","prev":"42ceb60b41db8d68d92440aa08c2cffad2d97141b7772d911d387ae61454f64d","version":"0.14.0"}` + "\n" +
	`{"seq":6,"time":"2026-12-26T10:18:42.321Z","event":"request","prev":"3e0eb81d69d142d37313984352f94b3390c99310dee7c8c7370e0d83c87f4f2d","request_id":"AQIDBAUGBwgJCgsMDQ4PEA","client":"laptop","kind":"secrets","secrets":["github-token"],"command":"gh release list","reason":"check the releases"}` + "\n"

// oldJournal is what the two versions wrote to the journal for oldLog:
// the old form of the anchor lines, then an open line and the new form.
const oldJournal = `audit anchor 1:32276ae0de7468644b1a95ec868471b00b98ea3fe60d50b0ffa3e25e6e9a9570` + "\n" +
	`audit anchor 2:9f48f1110382cd8646f9a30f2845961da0ce47d22e123f997e764e887dbeddd8` + "\n" +
	`audit anchor 3:f9f4f30aedf3d5510ae0959cf0011d41b3445a40683e9f00d6888c821adea0ae` + "\n" +
	`audit anchor 4:42ceb60b41db8d68d92440aa08c2cffad2d97141b7772d911d387ae61454f64d` + "\n" +
	`audit open 4:42ceb60b41db8d68d92440aa08c2cffad2d97141b7772d911d387ae61454f64d 32276ae0de7468644b1a95ec868471b00b98ea3fe60d50b0ffa3e25e6e9a9570` + "\n" +
	`audit anchor 5:3e0eb81d69d142d37313984352f94b3390c99310dee7c8c7370e0d83c87f4f2d 32276ae0de7468644b1a95ec868471b00b98ea3fe60d50b0ffa3e25e6e9a9570` + "\n" +
	`audit anchor 6:3480115d78fe496a80b8dc00e99b20363faa7c01c2b656c5b962fb18a931328d 32276ae0de7468644b1a95ec868471b00b98ea3fe60d50b0ffa3e25e6e9a9570` + "\n"

// TestVerifyOldLog: a log and its journal of older versions still pass.
//
// Old data must stay valid: never change these two texts, not even by a
// search and replace. A hash chain covers every byte of the log.
func TestVerifyOldLog(t *testing.T) {
	journal, err := ReadJournal(strings.NewReader(oldJournal))
	if err != nil || len(journal) != 7 {
		t.Fatalf("ReadJournal: %d lines, %v; want 7", len(journal), err)
	}
	res, err := VerifyJournal(strings.NewReader(oldLog), journal, nil, nil)
	if err != nil || res.Entries != 6 || res.Anchors != 6 {
		t.Fatalf("VerifyJournal = %+v, %v; want 6 entries with 6 anchors", res, err)
	}
}
