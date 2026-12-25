include "lld/ELF/Options.td"

// Options that lld does not have. Hidden: --help prints what lld's does.
let Flags = [HelpHidden] in
defm fork: BB<"fork",
    "Free the linker's memory in a helper process after the exit (default, Linux only)",
    "Free the linker's memory before the exit">;
