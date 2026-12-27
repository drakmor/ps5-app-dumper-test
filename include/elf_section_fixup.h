#ifndef ELF_SECTION_FIXUP_H
#define ELF_SECTION_FIXUP_H

/* Clear section-table references when the GPU output ends before that table.
   Returns 1 if fixed, 0 if no fix was needed, or -1 on error. */
int elf_fix_missing_sections(const char *path);

#endif
