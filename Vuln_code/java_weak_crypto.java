// Intentionally vulnerable scanner sample. Do not use weak ciphers.
class JavaWeakCrypto {
    javax.crypto.Cipher createCipher() throws java.security.GeneralSecurityException {
        return javax.crypto.Cipher.getInstance("DES");
    }
}
