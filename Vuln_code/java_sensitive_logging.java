// Intentionally vulnerable scanner sample. Do not log credentials.
class JavaSensitiveLogging {
    private static final String password = "demo-only-password";

    void logPassword() {
        System.out.println(password);
    }
}
