_clove() {
    local cur cmds
    cur="${COMP_WORDS[COMP_CWORD]}"
    cmds="status list show add remove pause resume verify priorities sequential seed-ratio completions"
    if [ "${COMP_CWORD}" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "${cmds}" -- "${cur}") )
        return 0
    fi
    case "${COMP_WORDS[1]}" in
        add)
            compopt -o filenames 2>/dev/null
            mapfile -t COMPREPLY < <(compgen -f -W "--paused --sequential" -- "${cur}")
            ;;
        completions) COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") ) ;;
        sequential) [ "${COMP_CWORD}" -eq 3 ] && COMPREPLY=( $(compgen -W "on off" -- "${cur}") ) ;;
        remove) COMPREPLY=( $(compgen -W "--all --data" -- "${cur}") ) ;;
        pause|resume|verify) COMPREPLY=( $(compgen -W "--all" -- "${cur}") ) ;;
    esac
    return 0
}
complete -F _clove clove
