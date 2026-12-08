// Intentionally vulnerable scanner sample. Do not grant world-write permission.
class JavaWorldWritable {
    void loosenPermissions(java.nio.file.Path path) throws java.io.IOException {
        java.nio.file.Files.setPosixFilePermissions(
            path, java.util.EnumSet.of(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE));
    }
}
