// Source of gate.dex, the fixture for tests/dex_patch_tests.rs. Rebuild with
//   javac --release 8 -d out Gate.java && d8 --min-api 24 --output . out/Gate.class
// and rename classes.dex to gate.dex.
public class Gate {
    static boolean licensed(int key) {
        return key * 31 % 1000 == 777;
    }

    static int limit() {
        return 300;
    }

    static long since() {
        return 1700000000000L;
    }

    static String host() {
        return "https://example.invalid/api";
    }

    static String mode(int level) {
        if (level > 2) {
            return "full";
        }
        return "trial";
    }

    static void log(String text) {
        System.out.println(text);
    }

    public static void main(String[] args) {
        log("licensed=" + licensed(5) + " limit=" + limit() + " since=" + since() + " host=" + host() + " mode=" + mode(1));
    }
}
