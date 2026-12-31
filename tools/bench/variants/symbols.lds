/* No SECTIONS command: the default layout with symbol assignments. */
auld_abs = 0x1234;
auld_main_alias = main;
auld_expr = auld_abs * 2 + SIZEOF_HEADERS;
PROVIDE(auld_unreferenced = 0x10);
PROVIDE_HIDDEN(auld_hidden = main + 4);
HIDDEN(auld_hidden_abs = ABSOLUTE(auld_abs) | 0xf000);
ASSERT(auld_expr > auld_abs, "symbols.lds: auld_expr")
