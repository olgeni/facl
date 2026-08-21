# fish completion for facl(1). Install as
# /usr/local/share/fish/vendor_completions.d/facl.fish or ~/.config/fish/completions/facl.fish.

complete -c facl -o version -d 'Print version and exit'
complete -c facl -o mouse -d 'Enable mouse support in the TUI (m toggles it at runtime)'
complete -c facl -o set -x -a '(facl -templates 2>/dev/null | awk \'NR > 1 { print "@" $1 }\')' -d 'ACL to apply (setfacl syntax or @TEMPLATE)'
complete -c facl -o save -x -d 'Save the ACL of the first path as template NAME'
complete -c facl -o templates -d 'List saved templates'
complete -c facl -o audit -d 'Report inheritance drift under each directory (exit 3 if any)'
complete -c facl -o fix -d 'With -audit: repair the drift by propagating'
complete -c facl -o scope -x -a 'this propagate replace' -d 'With -set, on directories'
complete -c facl -o n -d 'Dry run: print the commands (or the current ACLs), change nothing'
complete -c facl -o y -d 'With -set: apply without asking'
complete -c facl -o effective -x -a '(__fish_complete_users | sed "s/^/user:/"; __fish_complete_groups | sed "s/^/group:/")' -d 'Print the effective access of user:NAME or group:NAME'
complete -c facl -o chmod -x -d 'Print the ACL a chmod to MODE would leave behind (750, u+rwX, ...)'
complete -c facl -o chown -x -a '(__fish_complete_users)' -d 'Change ownership (USER, :GROUP or USER:GROUP)'
complete -c facl -o R -d 'With -chown: also change the ownership of all descendants'
complete -c facl -o json -d 'JSON output for -n, -effective and -audit'
