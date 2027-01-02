//go:build linux || darwin

package claim

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	costShort  = (MaxInput - 16) / costFactor // bytes
	costLong   = MaxInput - 16                // with "sh", "-c" and "echo ", at most MaxInput in all
	costFactor = 16

	// costLimit is how many times as much CPU time one run with the long
	// text may use as costFactor runs with the short text. Linear work
	// gives about 1, quadratic work about 16.
	costLimit = 4
)

// TestMaskCostIsLinear checks that the work of Mask and Command grows
// linearly with the length of the text, for the slowest shapes we know.
// Many keys in one shell word, as in PASS=PASS=..., took quadratic time
// and memory before the second security review on 2026-10-14: 1.4 s and
// 443 MiB for 64 KiB. The other shapes are the slowest that a search over
// pairs and mixes of short units found on 2026-10-14: about 25 ms for
// 64 KiB, without -race.
//
// checkLinear says how the time is compared. The memory is compared too:
// 64 KiB may allocate at most 64 times as much as 4 KiB, or 16 MiB. (With
// -race, regexp allocates more, because the race detector makes sync.Pool
// drop some items.)
func TestMaskCostIsLinear(t *testing.T) {
	var progs []string
	for name := range programs {
		progs = append(progs, name)
	}
	slices.Sort(progs)
	shapes := []struct{ prefix, unit string }{
		{unit: "PASS="},
		{unit: "-ppass"},
		{prefix: strings.Join(progs, " ") + " ", unit: "-x "}, // with the rules of every program
	}
	// "echo " keeps Command from hiding the whole script as one KEY=VALUE.
	run := func(s string) {
		_ = Mask(s)
		_ = Command([]string{"sh", "-c", "echo " + s}, 300)
	}
	allocated := func(s string) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		run(s)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	for _, sh := range shapes {
		short := sh.prefix + fillTo(sh.unit, costShort-len(sh.prefix))
		long := sh.prefix + fillTo(sh.unit, costLong-len(sh.prefix))

		shortMem, longMem := allocated(short), allocated(long)
		if longMem > 64*shortMem && longMem > 16<<20 {
			t.Errorf("%q: %d KiB allocated for %d bytes, %d KiB for %d bytes: not linear",
				sh.unit, shortMem>>10, len(short), longMem>>10, len(long))
		}
		if err := checkLinear(run, short, long); err != nil {
			t.Errorf("%q: %v", sh.unit, err)
		}
	}
}

// TestCheckLinear checks the check: it accepts linear work, also when each
// run with the long text stands still for a while or some of them use much
// more CPU time, and it refuses quadratic work.
func TestCheckLinear(t *testing.T) {
	short, long := strings.Repeat("x", costShort), strings.Repeat("x", costLong)
	linear := func(s string) { burn(100 * len(s)) }
	// For each 64 bytes, quadratic does one step for each byte of the text
	// from there to the end. Mask once read the rest so for each key.
	quadratic := func(s string) {
		for i := 0; i < len(s); i += 64 {
			burn(len(s) - i)
		}
	}
	if err := checkLinear(linear, short, long); err != nil {
		t.Errorf("linear work: %v", err)
	}
	paused := func(s string) {
		linear(s)
		if len(s) == costLong {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if err := checkLinear(paused, short, long); err != nil {
		t.Errorf("linear work with pauses: %v", err)
	}
	slow := 5 // so many runs with the long text use 20 times the CPU time
	slowed := func(s string) {
		linear(s)
		if len(s) == costLong && slow > 0 {
			slow--
			for range 19 {
				linear(s)
			}
		}
	}
	if err := checkLinear(slowed, short, long); err != nil {
		t.Errorf("linear work with pauses that count as CPU time: %v", err)
	}
	if err := checkLinear(quadratic, short, long); err == nil {
		t.Error("quadratic work: no error")
	}
}

// checkLinear returns an error if the work of run grows much faster than
// the length of the text. long must be costFactor times as long as short.
//
// It compares costFactor runs with short to one run with long. Linear work
// costs the same for both, so noise of the machine touches both alike. It
// counts the CPU time of the process, so a time in which the process does
// not run costs nothing. A virtual machine can still count a pause of its
// host as CPU time, so the least of several tries counts: at least 3, and
// up to 10 while the long text looks too slow.
func checkLinear(run func(string), short, long string) error {
	var shortTime, longTime time.Duration
	for try := 1; try <= 10; try++ {
		s, err := cpuTime(func() {
			for range costFactor {
				run(short)
			}
		})
		if err != nil {
			return err
		}
		l, err := cpuTime(func() { run(long) })
		if err != nil {
			return err
		}
		if try == 1 {
			shortTime, longTime = s, l
		}
		shortTime, longTime = min(shortTime, s), min(longTime, l)
		if try >= 3 && longTime <= costLimit*shortTime {
			return nil
		}
	}
	return fmt.Errorf("%v of CPU time for %d times %d bytes, %v for %d bytes: not linear",
		shortTime, costFactor, len(short), longTime, len(long))
}

// cpuTime returns the CPU time that the process uses while f runs. The
// garbage of the work before f is collected first, so f does not pay for it.
func cpuTime(f func()) (time.Duration, error) {
	used := func() (time.Duration, error) {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			return 0, fmt.Errorf("getrusage: %w", err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano()), nil
	}
	runtime.GC()
	before, err := used()
	if err != nil {
		return 0, err
	}
	f()
	after, err := used()
	return after - before, err
}

var burned uint32 // keeps the compiler from dropping the loop of burn

// burn does n steps of work.
func burn(n int) {
	x := burned | 1
	for range n {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
	}
	burned = x
}

// fillTo repeats unit up to exactly n bytes.
func fillTo(unit string, n int) string {
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}
