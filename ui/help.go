package ui

const helpText = `facl — NFSv4 ACL editor (getfacl/setfacl front-end)

Think of the main screen as the Windows "Advanced Security Settings" dialog:
each row is one ACL entry (ACE); order matters — NFSv4 ACLs are evaluated
top to bottom and the first matching entry decides.

Main screen
  ↑/↓ j/k        move            enter / e     edit entry
  a              add entry       d / x / del   remove entry
  K / J          move entry up / down (shift+↑/↓ also works)
  u              undo last change
  b              reset to the trivial ACL implied by the mode (like setfacl -b)
  i              inheritance: convert inherited entries to explicit, or drop them
  A / ctrl+s     apply (choose scope, preview the setfacl commands, confirm)
  E              effective access: what a given user or group can do here
                 (evaluated against the ACL as currently edited)
  f              with several paths on the command line: list the selected
                 objects and whether their current ACL matches the edited one
  r              reload from disk (discards pending changes)
  ?              this help            q / ctrl+c   quit

Permission Entry editor
  Principal      owner@, group@, everyone@, user:NAME, group:NAME
  Type           Allow / Deny
  Applies to     maps to NFSv4 inheritance flags (directories only):
                   This folder only                      (no flags)
                   This folder, subfolders and files     f d
                   This folder and subfolders            d
                   This folder and files                 f
                   Subfolders and files only             f d i
                   Subfolders only                       d i
                   Files only                            f i
  "Only apply … within this container"  = no_propagate (n)
  Basic permissions (Windows-style sets): Full control = full_set,
    Modify = modify_set, Read & execute = read_set+x+s, Read = read_set+s,
    Write = write_set. Advanced permissions are the 14 NFSv4 bits.

Several paths (facl a b c…)
  The ACL of the first path is loaded and edited; applying sets it on every
  path. Regular files get it without inheritance flags (inherit-only entries
  are dropped for them). A path inside another selected directory is set
  exactly as edited, not as the outer directory's propagation would have it.

Apply scopes (directories)
  This folder only       one setfacl run on this path.
  Propagate              also refreshes the inherited (I) entries of every
                         descendant using NFSv4/ZFS inheritance rules;
                         explicit entries on descendants are kept.
  Replace                every descendant gets exactly "inherited entries +
                         trivial entries from its own mode"; explicit entries
                         on descendants are dropped (Windows "Replace all
                         child object permission entries").
  Symlinks inside the tree are never followed or modified.
  What children inherit follows the file system: on ZFS the dataset's
  aclinherit (restricted strips write_acl/write_owner from inherited allow
  entries; passthrough keeps everything; noallow/discard) and aclmode
  properties are read with zfs(8) and shown in the header; on UFS with
  nfsv4acls the generic kernel rules apply (owner@/group@/everyone@ are not
  inherited, write bits are stripped). The entry editor warns when an entry
  will not be inherited as written.

Everything is applied with setfacl -x/-a edits computed by diffing the old
and new ACL, so each file is rewritten atomically and exactly as previewed.
`
