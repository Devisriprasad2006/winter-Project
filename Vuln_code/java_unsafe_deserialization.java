// Intentionally vulnerable scanner sample. Never deserialize untrusted data.
class JavaUnsafeDeserialization {
    Object read(java.io.ObjectInputStream input) throws Exception { return input.readObject(); }
}
