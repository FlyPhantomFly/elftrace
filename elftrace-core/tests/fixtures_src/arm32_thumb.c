/* Thumb-mode half of the armv7 fixture. `thumb_local` is hidden, so it is in
   neither .dynsym nor (after stripping) .symtab: the only way to learn that it
   is Thumb is to follow the `bl` from `thumb_entry`. `arm_entry` is ARM code
   reached through `blx`, which is how the walk learns the mode switch.
   `thumb_import_probe` calls an import from Thumb code: the ARM PLT loads the
   GOT word straight into pc, so that word must carry the Thumb bit or the
   stub's `bx lr` runs as ARM and walks the zero padding after it. Its buffer
   is built at run time so the call cannot be folded into a constant. */
extern int arm_entry(int x);
extern unsigned int strlen(const char *s);

__attribute__((noinline, visibility("hidden"))) int thumb_local(int a) {
  return a * 5 - 2;
}

int thumb_entry(int x) {
  int s = 0;
  for (int i = 0; i < x; i++) s += thumb_local(i) + arm_entry(i);
  return s;
}

int thumb_import_probe(int first) {
  char buf[4];
  buf[0] = (char)first;
  buf[1] = 'x';
  buf[2] = 'y';
  buf[3] = 0;
  return (int)strlen(buf);
}
