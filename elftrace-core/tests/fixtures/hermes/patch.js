// Source of patch_v96.hbc and patch_v99.hbc:
// hermesc -O -emit-binary -out patch_v99.hbc patch.js
// isMember and isAdmin compile to the same bytes, which the compiler stores once.
function isMember(x) { return x >= 100; }
function isAdmin(x) { return x >= 100; }
function guard(s) {
  try { if (s === "x") { throw new Error("boom"); } return "body " + s; } catch (e) { return "caught " + e.message; }
}
function color(c) {
  switch (c) { case 0: return "red"; case 1: return "orange"; case 2: return "yellow"; case 3: return "green";
    case 4: return "blue"; case 5: return "indigo"; case 6: return "violet"; case 7: return "black";
    case 8: return "white"; case 9: return "gray"; case 10: return "pink"; default: return "none"; }
}
print(isMember(5), isAdmin(500), guard("y"), guard("x"), color(3));
