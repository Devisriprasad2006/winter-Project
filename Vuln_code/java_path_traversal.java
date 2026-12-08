// Intentionally vulnerable scanner sample. Do not use unchecked paths.
import java.io.File;

class JavaPathTraversal {
    java.io.File openUserPath(String userInput) {
        return new File(userInput);
    }
}
