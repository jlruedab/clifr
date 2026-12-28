# bash completion for clifr (packaging/completion/clifr.bash)

_clifr() {
	local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}
	local opts="-a --at -S --since -U --until --now -T --tz --summary --changes --samples --list
		-e --every -n --number -j --json -I --interactive --plain -D --data-dir --style
		-H --host --token --tls-ca --tls-fingerprint --salvage --integrity --csv-raw --seal-key --seal-anchor --verbose -v --version -h --help"
	local cmds="ps top atop iotop htop nethogs sar pstree lsof ss netstat vmstat mpstat iostat pidstat free uptime df mount findmnt date hostname uname dmesg systemctl systemd-cgls swapon lsmod lsblk lslocks ipcs lsipc lscpu lsmem lsns sysctl slabtop numastat conntrack nfsstat mountstats execsnoop tcpconnect tcpaccept tcptracer tcpretrans containers last who w nstat ip
		events life oom mounts pstore help info verify export diff tui"
	COMPREPLY=()
	case $prev in
	-D | --data-dir | --tls-ca)
		COMPREPLY=($(compgen -f -- "$cur"))
		return
		;;
	-a | --at | -S | --since | -U | --until | -T | --tz | -e | --every | -n | --number | -H | --host | --token)
		return
		;;
	--style)
		COMPREPLY=($(compgen -W "current rhel-8 rhel-9 rhel-10 ubuntu-22.04 ubuntu-24.04 debian-13 opensuse-leap-16 opensuse-tumbleweed" -- "$cur"))
		return
		;;
	esac
	if [[ $cur == -* ]]; then
		COMPREPLY=($(compgen -W "$opts" -- "$cur"))
	else
		COMPREPLY=($(compgen -W "$cmds" -- "$cur"))
	fi
}
complete -F _clifr clifr
