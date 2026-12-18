/* ARM-mode half of the armv7 fixture: exported from .dynsym with an even
   st_value, which is what marks it as ARM code. */
int arm_entry(int x) { return x * 3 + 1; }
