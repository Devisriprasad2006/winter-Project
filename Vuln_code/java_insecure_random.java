// Intentionally vulnerable scanner sample. Do not use for security tokens.
class JavaInsecureRandom {
    int makeResetCode() {
        java.util.Random random = new java.util.Random();
        return random.nextInt(1000000);
    }
}
