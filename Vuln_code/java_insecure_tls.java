// Intentionally vulnerable scanner sample. Do not trust all TLS certificates.
class JavaInsecureTls {
    void configure() {
        TrustAllCertificates trustAll = new TrustAllCertificates();
    }
}
