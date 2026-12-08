// Intentionally vulnerable scanner sample. Do not execute user-controlled commands.
class JavaCommandInjection {
    void run(String userInput) throws java.io.IOException {
        Runtime.getRuntime().exec("echo " + userInput);
    }
}
