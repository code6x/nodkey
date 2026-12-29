# shellcheck shell=sh
# What the pullgate recipe must know about nodkey, the name of sealtap up to
# 0.15.x (docs/setup.md section 13, "From nodkey to sealtap"). setup.sh and
# the checks and applies of both instances source it from their own
# directory. It only looks: "sealtap setup move" is what moves a host, and
# only a person starts it. It is never run alone.

# Only the tests set NKM_ROOT: the root folder of the host that they make.
NKM_ROOT=${NKM_ROOT:-}

# nkm_nodkey prints what of nodkey is on this host and is not what the move
# leaves there: the links to sealtap, and the mask of the old unit. It fails
# when there is nothing.
nkm_nodkey() {
	nkm_found=
	for nkm_p in /usr/local/bin/nodkey /etc/nodkey /var/lib/nodkey /etc/systemd/system/nodkey.service \
		/etc/systemd/user/nodkey-ssh-agent.service; do
		[ -e "$NKM_ROOT$nkm_p" ] || [ -L "$NKM_ROOT$nkm_p" ] || continue
		case $nkm_p:$(readlink "$NKM_ROOT$nkm_p" 2>/dev/null || :) in
		*/nodkey:sealtap | *.service:/dev/null) continue ;;
		esac
		nkm_found="${nkm_found:+$nkm_found, }$nkm_p"
	done
	[ -n "$nkm_found" ] && printf '%s\n' "$nkm_found"
}

# nkm_moved passes on a host that never had nodkey, and after a move that is
# done. Else it says what is there and how to fix it, and fails: the scripts
# of this recipe work on /etc/sealtap and sealtap.service, and a host with a
# broker of nodkey is never a new, empty host. The check user cannot read
# the state of the move. It sees the old program: the move puts a link in
# its place last, and --back puts the program back first.
nkm_moved() {
	nkm_docs='docs/setup.md section 13, "From nodkey to sealtap"'
	nkm_mark=$NKM_ROOT/var/lib/sealtap-move/state.json
	if [ -e "$nkm_mark" ]; then
		nkm_phase=$(sed -n 's/^ *"phase": "\([a-z]*\)",*$/\1/p' "$nkm_mark" 2>/dev/null) || nkm_phase=
		case $nkm_phase in
		moved) ;;
		move)
			echo "the move of this host from nodkey to sealtap stopped in the middle. Fix: as root, run sealtap setup move to go on, or sealtap setup move --back to undo it ($nkm_docs)"
			return 1
			;;
		back)
			echo "the way back of this host from sealtap to nodkey stopped in the middle. Fix: as root, run sealtap setup move --back to finish it, or sealtap setup move to go to sealtap again ($nkm_docs)"
			return 1
			;;
		*)
			echo "cannot read in $nkm_mark whether the move from nodkey to sealtap is done. Fix: as root, run sealtap setup move --check, which says it ($nkm_docs)"
			return 1
			;;
		esac
		! nkm_found=$(nkm_nodkey) || {
			echo "this host was moved from nodkey to sealtap, and $nkm_found of nodkey is there again. Fix: as root, run sealtap setup move --check, which says what to do ($nkm_docs)"
			return 1
		}
		return 0
	fi
	nkm_found=$(nkm_nodkey) || return 0
	# The link is there after a move, and after the first steps of one: the
	# person removed the state of the move, or this user cannot read it.
	if [ "$(readlink "$NKM_ROOT/etc/nodkey" 2>/dev/null)" = sealtap ]; then
		echo "this host was moved from nodkey to sealtap, but not to the end, or $nkm_found of nodkey is there again. Fix: as root, run sealtap setup move --check, which says what to do ($nkm_docs)"
		return 1
	fi
	echo "this host has nodkey, the old name of sealtap ($nkm_found), and is not moved to sealtap. Fix: as root, move it with sealtap setup move, and give both pullgate instances this recipe after that ($nkm_docs, \"A broker host with pullgate\")"
	return 1
}
