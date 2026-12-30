"""Reads the events of "go test -json" for scripts/release-check/stress.sh.

    go test -json ... | python3 -I stress-events.py LIST RESULTS

It prints what go test prints without -v: the whole output of each test that
failed, without its subtests that passed, and the last lines of each package.
A test that began and has no result (a panic, a timeout) counts as failed.

Then it checks that each test ran as often as it must. LIST is a file with
the lines "PACKAGE TEST"; each of them must have RESULTS results, and no
other test may have one. It exits with 1 when this is not so, or when a test
or a package failed.
"""
import collections
import json
import sys
import time


def show(text):
    # Bytes, so that no text and no locale can stop the output.
    sys.stdout.buffer.write(text.encode("utf-8", "replace"))
    sys.stdout.buffer.flush()


def main(list_file, results):
    want = collections.Counter()
    with open(list_file, encoding="utf-8") as lines:
        for line in lines:
            package, test = line.split()
            # An example runs only once, whatever -count and -cpu say
            # (go help testflag). The packages x and x_test can both have a
            # test with this name: then it has two lines.
            want[package, test] += 1 if test.startswith("Example") else results

    got = collections.Counter()
    skipped = collections.Counter()
    seconds = collections.Counter()
    wrong = not want
    running = {}  # the tests that began and have no result, in this order
    since = {}  # a test that runs now: since when
    output = collections.defaultdict(list)  # (package, test): [(test or subtest, text)]
    passed = collections.defaultdict(set)  # (package, test): its subtests that passed
    rest = collections.defaultdict(list)  # package: its output outside of tests

    def show_test(key):
        lines = output.pop(key, [])
        quiet = passed.pop(key, set())
        show(f"FAILED: {key[0]} {key[1]}\n")
        for name, text in lines:
            if name not in quiet:
                show(text)

    def stop(key):
        now = time.monotonic()
        seconds[key] += now - since.pop(key, now)

    for raw in sys.stdin.buffer:
        try:
            event = json.loads(raw)
            action = event["Action"]
        except (ValueError, TypeError, KeyError):
            # Not an event, such as a line that is cut because go was killed.
            show(raw.decode("utf-8", "replace").rstrip("\n") + "\n")
            continue
        package, name = event.get("Package", ""), event.get("Test", "")
        text = event.get("Output", "")
        key = package, name.split("/")[0]
        done = action in ("pass", "fail", "skip")
        # Also when the exit code of go test does not say so: a TestMain can
        # lose it.
        wrong = wrong or action in ("fail", "build-fail")
        if action == "output" and name:
            if not text.startswith(("=== RUN ", "=== PAUSE ", "=== CONT ", "=== NAME ")):
                output[key].append((name, text))
        elif action == "output" and package:
            rest[package].append(text)
        elif action in ("output", "build-output"):
            show(text)
        elif action in ("run", "cont") and name == key[1]:
            running[key] = True
            since[key] = time.monotonic()
        elif action == "pause" and name == key[1]:
            # t.Parallel: from here the test waits for the others.
            stop(key)
        elif done and name and name != key[1]:
            if action != "fail":
                passed[key].add(name)
        elif done and name:
            got[key] += 1
            skipped[key] += action == "skip"
            stop(key)
            running.pop(key, None)
            if action == "fail":
                show_test(key)
            output.pop(key, None)
            passed.pop(key, None)
        elif done and action == "fail":
            for test in [test for test in {**running, **output} if test[0] == package]:
                running.pop(test, None)
                show_test(test)
            show("".join(rest.pop(package, [])))
        elif done:
            last = [text for text in rest.pop(package, []) if text.startswith(("ok  \t", "?   \t"))]
            show("".join(last))
    # go test ended before these packages did.
    for test in {**running, **output}:
        show_test(test)
    for text in rest.values():
        show("".join(text))

    # The time that a test ran, with its parallel subtests: go test does not
    # count these.
    for key, time_of_test in seconds.most_common(10):
        show(f"slow: {time_of_test:.0f} s for {key[0]} {key[1]}\n")
    for key in sorted(skipped):
        if skipped[key]:
            show(f"skipped: {key[0]} {key[1]}, {skipped[key]} of {got[key]} times\n")
    # After a panic, all later tests of the package have no result. Only some
    # of them are shown, so that they do not hide the panic.
    more = collections.Counter()
    for key in sorted(want.keys() | got.keys()):
        if got[key] == want[key]:
            continue
        wrong = True
        more[key[0]] += 1
        if more[key[0]] > 5:
            continue
        if key not in want:
            show(f"FAILED: {key[0]} {key[1]} ran, but it is not a test of this part\n")
        else:
            show(f"FAILED: {key[0]} {key[1]} has {got[key]} results, want {want[key]}\n")
    for package, tests in more.items():
        if tests > 5:
            show(f"FAILED: {package} has {tests - 5} more tests with a wrong number of results\n")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], int(sys.argv[2])))
