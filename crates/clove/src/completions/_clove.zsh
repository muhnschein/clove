#compdef clove
_clove() {
    local -a cmds
    cmds=(status list show add remove pause resume verify priorities sequential seed-ratio completions)
    _arguments '1: :->command' '*:: :->args'
    case $state in
        command) _describe 'clove command' cmds ;;
        args)
            case $words[1] in
                add) _arguments '--paused[add it stopped]' '--sequential[pick pieces in file order]' '*:torrent file:_files' ;;
                completions) _values 'shell' bash zsh fish ;;
                sequential) [[ $CURRENT -eq 3 ]] && _values 'setting' on off ;;
                remove) _values 'flag' --all --data ;;
                pause|resume|verify) _values 'flag' --all ;;
            esac
            ;;
    esac
}
_clove "$@"
