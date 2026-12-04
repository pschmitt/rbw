function __fish_rbw_get_completion_name
    set -l cmd (commandline -xpc)
    set -e cmd[1] # rbw

    argparse -i folder= collection= org= f/field= full raw clipboard i/ignorecase h/help l/list-fields all -- $cmd
    set -e argv[1] # get

    # --collection/--org are passed straight through to `rbw list` itself
    # (which already knows how to resolve/filter by them), rather than
    # matched client-side here the way --folder is -- so the name
    # candidates offered are already scoped to the right collection/org.
    set -l list_args --fields name,folder,user
    set -q _flag_collection
    and set -a list_args --collection "$_flag_collection"
    set -q _flag_org
    and set -a list_args --org "$_flag_org"
    set -l candidates (command rbw list $list_args)
    # if folder is set, filter by it
    if set -q _flag_folder
        set candidates (printf '%s\n' $candidates | string match -er "^[^\t]*\t$_flag_folder\t")
    end

    switch (count $argv)
        case 0
            # print completion for NAME argument in the format of
            # NAME   (USERNAME [FOLDER])
            printf '%s\n' $candidates | while read -l line
                set --local parts (string split \t $line)

                set --local _name $parts[1]
                set --local _folder $parts[2]
                set --local _user $parts[3]

                if test -n "$_folder"
                    printf '%s\t%s [%s]\n' $_name $_user $_folder
                else
                    printf '%s\t%s\n' $_name $_user
                end
            end
        case 1
            # filter by NAME
            set candidates (printf '%s\n' $candidates | string match -er "^$argv[1]\t")
            # print completion for USER argument in the format of
            # USER   ([FOLDER])
            printf '%s\n' $candidates | while read -l line
                set --local parts (string split \t $line)

                set --local _user $parts[3]
                if test "$_user" != ""
                    # non-empty
                    set --local _folder $parts[2]
                    if test -n "$_folder"
                        printf '%s\t[%s]\n' $_user $_folder
                    else
                        printf '%s\n' $_user
                    end
                end
            end
    end
end

function __fish_rbw_get_completion_fields
    set -l cmd (commandline -xpc)
    set -e cmd[1] # rbw
    if test -z "$(commandline -xpt)"
        set -e cmd[-1] # -f/--field
    end

    argparse -i folder= collection= org= f/field= full raw clipboard i/ignorecase h/help l/list-fields all -- $cmd
    set -e argv[1] # get

    if test (count $argv) -gt 0
        command rbw get "$argv[1]" --list-fields 2>/dev/null
    end
end

complete -f -c rbw -n '__fish_seen_subcommand_from get edit' -a '(__fish_rbw_get_completion_name)'

# Complete options for `rbw get`
complete -f -c rbw -n '__fish_seen_subcommand_from get' -s i -l ignorecase -d 'Ignore case'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -s f -l field -r -d 'Field to get' -a '(__fish_rbw_get_completion_fields)'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -s l -l list-fields -r -d 'List fields in this entry'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -l folder -r -d 'Folder name to search in' -a '(command rbw list --fields folder)'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -l collection -r -d 'Only match entries in this collection' -a '(command rbw collection list --output name)'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -l org -r -d 'Only match entries in this organization' -a '(command rbw org list --output name)'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -l full -d 'Display the notes in addition to the password'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -l raw -d 'Display output as JSON'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -s c -l clipboard -d 'Copy result to clipboard'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -l all -d 'Search every unlocked account, not just the primary'
complete -f -c rbw -n '__fish_seen_subcommand_from get' -s h -l help -d 'Print help'

# `rbw config get <key>` accepts a fixed set of configuration keys. The Fish
# generator does not emit positional possible-values, so keep these candidates
# in the custom completion section.
complete -f -c rbw -n '__fish_seen_subcommand_from config; and __fish_seen_subcommand_from get' -a 'email ssoId baseUrl identityUrl uiUrl notificationsUrl clientCertPath primaryAccount agent.syncInterval agent.lockTimeout pinentry.command pinentry.timeout termux.keyAlias tui.lockTimeout hide.archived hide.trashed passwordGen.length passwordGen.noSymbols passwordGen.onlyNumbers passwordGen.nonconfusables passwordGen.diceware passwordGen.uppercase passwordGen.lowercase passwordGen.numbers passwordGen.special passwordGen.minNumbers passwordGen.minSpecial passwordGen.words passwordGen.separator passwordGen.avoidAmbiguous passwordGen.capitalize passwordGen.includeNumber clipboard'

# `rbw attachment {get,list,rm}` completions: entry name, and the
# --attachment id/filename, both resolved live against the vault since
# clap can't know either of them ahead of time.
function __fish_rbw_attachment_using_subcommand
    __fish_seen_subcommand_from attachment
    and __fish_seen_subcommand_from $argv
end

function __fish_rbw_attachment_completion_name
    set -l cmd (commandline -xpc)
    set -e cmd[1] # rbw
    set -e cmd[1] # attachment
    set -e cmd[1] # get/list/ls/rm/remove/delete

    argparse -i folder= collection= org= user= i/ignorecase e/exact attachment= o/output= j/raw yaml y/yes h/help -- $cmd

    set -l list_args --fields name,folder --with-attachments
    set -q _flag_collection
    and set -a list_args --collection "$_flag_collection"
    set -q _flag_org
    and set -a list_args --org "$_flag_org"
    set -l candidates (command rbw list $list_args)
    if set -q _flag_folder
        set candidates (printf '%s\n' $candidates | string match -er "^[^\t]*\t$_flag_folder\t")
    end

    printf '%s\n' $candidates | while read -l line
        set --local parts (string split \t $line)

        set --local _name $parts[1]
        set --local _folder $parts[2]
        if test -n "$_folder"
            printf '%s\t[%s]\n' $_name $_folder
        else
            printf '%s\n' $_name
        end
    end
end

function __fish_rbw_attachment_completion_attachment
    set -l cmd (commandline -xpc)
    set -e cmd[1] # rbw
    set -e cmd[1] # attachment
    set -e cmd[1] # get/rm
    if test -z "$(commandline -xpt)"
        set -e cmd[-1] # --attachment
    end

    argparse -i folder= collection= org= user= i/ignorecase e/exact attachment= o/output= j/raw yaml y/yes h/help -- $cmd

    if test (count $argv) -gt 0
        command rbw attachment list "$argv[1]" --output name 2>/dev/null
    end
end

complete -f -c rbw -n '__fish_rbw_attachment_using_subcommand get list ls rm remove delete' -a '(__fish_rbw_attachment_completion_name)'
complete -f -c rbw -n '__fish_rbw_attachment_using_subcommand get' -l attachment -a '(__fish_rbw_attachment_completion_attachment)'
complete -f -c rbw -n '__fish_rbw_attachment_using_subcommand rm remove delete' -l attachment -a '(__fish_rbw_attachment_completion_attachment)'

# `rbw mirror --from A --to B ...`: --collection/--org-id scope the source
# (account A), --dest-collection/--dest-org scope the destination
# (account B) -- so these complete against whichever account was already
# typed for --from/--to, not the default account. --org-id takes a raw ID
# (not resolved by name anywhere), so it's left uncompleted.
function __fish_rbw_mirror_from_account
    set -l cmd (commandline -xpc)
    argparse -i from= to= collection= org-id= dest-collection= dest-org= -- $cmd 2>/dev/null
    set -q _flag_from
    and echo $_flag_from
end

function __fish_rbw_mirror_to_account
    set -l cmd (commandline -xpc)
    argparse -i from= to= collection= org-id= dest-collection= dest-org= -- $cmd 2>/dev/null
    set -q _flag_to
    and echo $_flag_to
end

function __fish_rbw_mirror_completion_collection
    set -l acct (__fish_rbw_mirror_from_account)
    test -n "$acct"
    and command rbw --account "$acct" collection list --output name 2>/dev/null
end

function __fish_rbw_mirror_completion_dest_collection
    set -l acct (__fish_rbw_mirror_to_account)
    test -n "$acct"
    and command rbw --account "$acct" collection list --output name 2>/dev/null
end

function __fish_rbw_mirror_completion_dest_org
    set -l acct (__fish_rbw_mirror_to_account)
    test -n "$acct"
    and command rbw --account "$acct" org list --output name 2>/dev/null
end

function __fish_rbw_account_names
    command rbw account list 2>/dev/null | while read -l line
        string split -f1 \t $line | string trim -r -c '*' | string trim -r
    end
end

complete -f -c rbw -n '__fish_seen_subcommand_from mirror' -l from -r -d 'Account to copy from' -a '(__fish_rbw_account_names)'
complete -f -c rbw -n '__fish_seen_subcommand_from mirror' -l to -r -d 'Account to copy into' -a '(__fish_rbw_account_names)'
complete -f -c rbw -n '__fish_seen_subcommand_from mirror' -l collection -r -d 'Only copy entries in this collection' -a '(__fish_rbw_mirror_completion_collection)'
complete -f -c rbw -n '__fish_seen_subcommand_from mirror' -l dest-collection -r -d 'Destination collection' -a '(__fish_rbw_mirror_completion_dest_collection)'
complete -f -c rbw -n '__fish_seen_subcommand_from mirror' -l dest-org -r -d 'Destination organization' -a '(__fish_rbw_mirror_completion_dest_org)'

function __fish_rbw_send_using_subcommand
    __fish_seen_subcommand_from send
    and __fish_seen_subcommand_from $argv
end

function __fish_rbw_send_completion_name
    set -l cmd (commandline -xpc)
    set -e cmd[1] # rbw

    argparse -i a/account= y/yes c/copy t/text o/output= j/raw json yaml name= n/notes= p/password= remove-password hidden visible disable enable hide-email show-email d/days= deletion-date= expire-in= expiration-date= clear-expiration m/max-access-count= clear-max-access h/help -- $cmd 2>/dev/null

    set -l positional
    for arg in $argv
        if test "$arg" != "send" -a "$arg" != "view" -a "$arg" != "get" -a "$arg" != "show" -a "$arg" != "edit" -a "$arg" != "update" -a "$arg" != "remove" -a "$arg" != "rm" -a "$arg" != "delete" -a "$arg" != "link" -a "$arg" != "url"
            set -a positional $arg
        end
    end

    if test (count $positional) -gt 0
        return
    end

    set -l list_args send list --output name
    if set -q _flag_account
        command rbw --account "$_flag_account" $list_args 2>/dev/null
    else
        command rbw $list_args 2>/dev/null
    end
end

complete -f -c rbw -s a -l account -r -d 'Account to operate on' -a '(__fish_rbw_account_names)'

complete -f -c rbw -n '__fish_rbw_send_using_subcommand view get show edit update remove rm delete link url' -a '(__fish_rbw_send_completion_name)'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand remove rm delete' -s y -l yes -d 'Skip confirmation prompt'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand link url' -s c -l copy -d 'Copy link to clipboard'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand view get show' -s t -l text -d 'Print decrypted text directly'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand view get show' -s o -l output -r -d 'Output mode' -a 'name json yaml'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand view get show' -s j -l raw -l json -d 'Display output as JSON'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand view get show' -l yaml -d 'Display output as YAML'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand list ls' -s o -l output -r -d 'Output mode' -a 'name json yaml'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand list ls' -s j -l raw -l json -d 'Display output as JSON'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand list ls' -l yaml -d 'Display output as YAML'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s t -l text -r -d 'Text content to send'
complete -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s f -l file -r -F -d 'File to send'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -l stdin -d 'Read text content from standard input'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s n -l notes -r -d 'Optional notes'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s p -l password -r -d 'Optional password'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s d -l days -r -d 'Days until deletion'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -l expire-in -r -d 'Days until expiration'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -l deletion-date -r -d 'Explicit deletion timestamp'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -l expiration-date -r -d 'Explicit expiration timestamp'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s m -l max-access-count -r -d 'Max access count'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -l hidden -d 'Hide text by default'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -l show-email -d 'Do not hide sender email'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand create new add' -s c -l copy -d 'Copy link to clipboard'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l name -r -d 'Update name'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -s t -l text -r -d 'Update text'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -s n -l notes -r -d 'Update notes'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -s p -l password -r -d 'Set or update password'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l remove-password -d 'Remove password'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l hidden -d 'Hide text by default'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l visible -d 'Show text by default'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l disable -d 'Disable access'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l enable -d 'Enable access'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l hide-email -d 'Hide sender email'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l show-email -d 'Show sender email'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -s d -l days -r -d 'Reset deletion days'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l deletion-date -r -d 'Set deletion timestamp'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l expire-in -r -d 'Set expiration days'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l expiration-date -r -d 'Set expiration timestamp'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l clear-expiration -d 'Clear expiration date'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -s m -l max-access-count -r -d 'Max access count'
complete -f -c rbw -n '__fish_rbw_send_using_subcommand edit update' -l clear-max-access -d 'Clear max access limitation'
