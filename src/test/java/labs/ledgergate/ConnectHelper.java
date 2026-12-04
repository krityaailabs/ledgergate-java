package labs.ledgergate;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/**
 * The lab s05 client helper, labs/s05/Connect.java, is a single-file program you run with "java". The tests
 * compile it with the JDK's own compiler and call its methods, so they test exactly the file you edit.
 */
final class ConnectHelper {

    private static Class<?> type;

    private ConnectHelper() {
    }

    static synchronized Class<?> type() throws Exception {
        if (type == null) {
            Path out = Files.createTempDirectory("lab-s05-connect");
            JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
            if (javac == null || javac.run(null, null, null, "-d", out.toString(), "labs/s05/Connect.java") != 0) {
                throw new IllegalStateException("labs/s05/Connect.java does not compile (or no JDK compiler)");
            }
            type = new URLClassLoader(new URL[] {out.toUri().toURL()}, ConnectHelper.class.getClassLoader())
                    .loadClass("Connect");
        }
        return type;
    }

    /** A static method of Connect, called with the given argument types and values. */
    static Object call(String name, Class<?>[] types, Object... args) throws Exception {
        Method method = type().getDeclaredMethod(name, types);
        method.setAccessible(true);
        try {
            return method.invoke(null, args);
        }
        catch (InvocationTargetException e) {
            throw (e.getCause() instanceof Exception cause) ? cause : e;
        }
    }

    /** A static field of Connect. */
    static Object field(String name) throws Exception {
        Field field = type().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(null);
    }
}
