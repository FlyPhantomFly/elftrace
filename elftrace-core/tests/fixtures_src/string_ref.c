/* Fixture for data/string XREF scanning: a .rodata string reached by the
 * AArch64 adrp+add idiom (use_add), a string read in place with adrp+ldr
 * (use_ldr), and pointer words in .data.rel.ro (string_ref_tbl,
 * string_ref_ptr) that point at .rodata strings. */

__attribute__((visibility("default"), used))
const char *const string_ref_tbl[2] = {"xref table string", "xref table string 2"};

__attribute__((visibility("default"), used))
const char *string_ref_ptr = "xref pointer string";

__attribute__((visibility("hidden"), used))
char string_ref_buf[16] = "xref ldr string";

__attribute__((visibility("default"), used))
const char *use_add(void) {
    return "xref add string";
}

__attribute__((visibility("default"), used))
unsigned use_ldr(void) {
    return (unsigned char)string_ref_buf[0];
}
