complete -c clove -f
set -l clove_cmds status list show add remove pause resume verify priorities sequential seed-ratio completions
complete -c clove -n '__fish_use_subcommand' -a "$clove_cmds"
complete -c clove -n '__fish_seen_subcommand_from add' -F
complete -c clove -n '__fish_seen_subcommand_from add' -l paused -d 'add it stopped'
complete -c clove -n '__fish_seen_subcommand_from add' -l sequential -d 'pick pieces in file order'
complete -c clove -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish'
complete -c clove -n '__fish_seen_subcommand_from sequential' -a 'on off'
complete -c clove -n '__fish_seen_subcommand_from remove pause resume verify' -l all
complete -c clove -n '__fish_seen_subcommand_from remove' -l data
