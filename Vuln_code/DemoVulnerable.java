// Intentionally vulnerable examples for local scanner testing. Do not use in production.
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.SQLException;
import java.sql.Statement;

public class DemoVulnerable {
    private static final String password = "not-a-real-password";

    public static void findUser(Statement statement, String username) throws SQLException {
        statement.executeQuery("SELECT id, username FROM users WHERE username = '" + username + "'");
    }

    public static byte[] weakHash(byte[] value) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("MD5").digest(value);
    }
}
