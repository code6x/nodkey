# The rename of nodkey to sealtap

`rename.py` does the mechanical part of the rename. The pull request has a
commit with only its result, `RENAMED`. The commit before it, `PARENT`, has
this folder. Both are only in the pull request: after the squash merge,
`main` has no such parent. So review before the merge.

**Run it** on a fresh clone of `PARENT`, with git, gofmt and Python 3:

```sh
python3 -I tools/rename/rename.py
```

`-I` is needed: without it, Python could run another file of this folder. It
changes the files in place, moves paths with `git mv`, and commits nothing. It
lists the old names that stay, and the places for handwork. Exit code 1: a
person must decide what it says. The release 0.15.1 must be out before.

**Review it.** Read all of `rename.py` in `PARENT`, not only its lists:
`facts_row`, `facts_test`, `stock_unit` and `old_vars_test` write text too.
Read every other commit of the pull request. Then, in a fresh clone of its
branch, both `git diff` must print nothing:

```sh
git diff --exit-code PARENT RENAMED -- tools/rename
git checkout PARENT
python3 -I tools/rename/rename.py
git diff --exit-code RENAMED
```

**Check it without the script**, with bash and GNU tools, in the same clone.
This maps the new names back to the old ones:

```sh
files() { git ls-tree -r --format='%(objectmode) %(path)' "$1" | sed 's/sealtap/nodkey/g' | sort; }
diff <(files PARENT) <(files RENAMED)
d=$(mktemp -d)
mkdir "$d/old" "$d/new"
git archive PARENT | tar -x -C "$d/old"
git archive RENAMED | tar -x -C "$d/new"
rm -r "$d/old/tools/rename" "$d/new/tools/rename"
cd "$d/new"
find . -depth -name '*sealtap*' | while read -r p; do
  mv "$p" "${p%/*}/$(basename "$p" | sed 's/sealtap/nodkey/g')"
done
grep -rIlZi sealtap . | xargs -0 sed -i 's#sealtap\.dev/sealtap#github.com/code6x/nodkey#g
  s/sealtap/nodkey/g; s/Sealtap/Nodkey/g; s/SEALTAP/NODKEY/g'
gofmt -w .
diff -r --no-dereference ../old .
```

The first `diff` must print nothing: no file is new, is gone or has another
mode. The last one shows only the changes of PATCHES, in these 11 files:

- a new rule or text: `DESIGN.md`, `THREAT-MODEL.md`,
  `contrib/ansible/stock-units.txt`, `internal/api/api.go`,
  `internal/client/config_test.go`, `internal/client/secretfile_linux.go`,
  `scripts/release-check/facts.sh`, `scripts_linux_test.go`
- only spaces or a line break: `contrib/ansible/roles/nodkey/tasks/main.yml`,
  `internal/client/abplugin.go`, `internal/client/preapprove.go`

It also shows one line of `CHANGELOG.md`: the title of #381 had the new name
before the rename.

This check does not show where an old name stayed or had to stay. For that,
read KEEP and DECIDED, and `git grep -i nodkey RENAMED`.
